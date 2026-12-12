#!/usr/bin/env node

// 
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);
'use strict';
// my_memory_router v2.3 —— 字节预算内的分层记忆注入路由器
//
// v2.3 修（真实运行定位，前 3 轮都修错了层）:
//   ⑤ 根因：pin 层独占 budget。3 条长约束实测 1123B，budget=1200 -> REMAIN=77B
//      -> recallCap=77B -> 任何条目(几百 B)都 continue -> 带 query 也恒 recall:0,
//      default 模式 recent 同样恒空。改为 pin 条目超 PIN_SLIM_AT(220B) 就 slimPin()
//      精简：丢掉「承诺：…」段（agent 自己的表态，约束力在「要求/禁止」段）+ 截断，
//      pin 字节降到 ~400B，检索层拿回 600B+ 预算；pin 层仍与 budget 解耦（pinMax 不变，
//      约束永不因预算被裁），判据未变：ok=执行完毕 / pass=无 DANGER 且 selfCheck 全绿。
//
// v2.2 修（均由真实数据定位）:
//   ① readLedger 只认数组 / .items，landlord-memory.json 顶层是
//      {consensus:6, recentDecisions:12, archived:3, coreProfile:{...}, sessions:8}
//      -> 直接返回 []，errOp=ledger_not_found。改为多形状识别 + coreProfile 展开。
//   ② normalize 只认 topic/title/name + summary/claim/text，不认 consensus 的
//      demand/commitment 与 recentDecisions 的 userSummary/decision。改为 kind-aware 映射。
//   ③ tokenize('的了是 the a an') 实测 ['的了','了是']，两字皆停用词的 bigram 未剔除，
//      stopword_filtered 自检恒失败。改为双字停用即丢弃。
//   ④ scoreOf 零 token 命中时仍可能拿到 BM25 分，噪声 query 漏进 recall。改为零命中即 0。
//
// ok = 工具正常执行完毕；pass = 业务判定（无 DANGER、selfCheck 全绿）
//
// 用法:
//   node my_memory_router.cjs '{"query":"长效记忆 落盘 提炼","budget":1500}'
//   node my_memory_router.cjs '{"ledgers":["/a/beliefs.json","/b/kb.json"],"budget":900}'
//   node my_memory_router.cjs '{"dir":"./fixtures","budget":1500}'
//   node my_memory_router.cjs

const fs = require('node:fs');
const path = require('node:path');

// v2.7 起 SCHEMA 随行为递增：旧版停在 2.3 而代码已到 2.7，调用方无法从 schema
// 判断自己拿到的是「会静默丢条目」的旧行为还是「带 dropped 明细」的新行为。
const SCHEMA = 'memory-router/2.9';
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 64;
const DEFAULT_LEDGER = (process.env.AUDITKIT_LEDGER || './ledger.json');
const RET_PATH = (process.env.AUDITKIT_RETRIEVAL || './retrieval.cjs');

const FLOOR_ABS = 0.12;
const FLOOR_REL = 0.35;
const COVER_MIN = 0.34;

// v2.3: pin 层不再独占预算。3 条长约束实测 1123B / budget 1200 ->
// REMAIN=77B -> recallCap=77B -> 任何条目都装不进 -> 带 query 也恒 recall 0（前 3 轮修错层）。
// 做法：pin 条目超 PIN_SLIM_AT 就精简（丢「承诺：」段 + 截断），既保住约束力又给检索层留出空间。
const PIN_SLIM_AT = 220;
const PIN_SLIM_MAX = 240;

const PIN_EXEMPT = /论文|arXiv|推荐|转载|参考阅读|不必执行|无需照做/;
const PIN_STRONG = /绝对禁止|永不|永远不要|一律不得|硬性|红线|零容忍/;
const PIN_WEAK = /禁止|不许|不允许|必须|一定要|不得|严禁|务必/;

const ARRAY_KEYS = ['items', 'cards', 'notes', 'beliefs', 'knowledge', 'entries',
  'records', 'list', 'consensus', 'recentDecisions', 'archived', 'activeTodos',
  'sessions', 'deadEnds', 'openLoops', 'digests'];

const KIND_LABEL = {
  consensus: '硬约束', recentDecisions: '会话决策', archived: '已归档',
  activeTodos: '未完成待办', sessions: '会话轨迹', coreProfile: '核心档案',
  items: '条目', cards: '卡片', beliefs: '信念', knowledge: '知识卡',
};

let RET = null;
let RET_TRIED = false;
function getRet() {
  if (RET_TRIED) return RET;
  RET_TRIED = true;
  try { RET = require(RET_PATH); } catch (e) { RET = null; }
  return RET;
}

const B = (s) => Buffer.byteLength(String(s == null ? '' : s), 'utf8');
const str = (v) => (typeof v === 'string' ? v.trim() : '');

/* ---------------- 1. 入参 ---------------- */
// @smoke: {"query":"deepseek","budget":1200}
function parseArg(argv2) {
  const raw = String(argv2 == null ? '' : argv2).trim();
  if (!raw) return { __empty: true };
  let a;
  try { a = JSON.parse(raw); } catch (e) { return { query: raw, __bare: true }; }
  if (typeof a === 'string') return { query: a, __bare: true };
  if (Array.isArray(a)) return { ledgers: a, __bare: true };
  if (a && typeof a === 'object') {
    // 宿主 run_my_tool 会包一层 {query:"<我的JSON字符串>"}，拆开才能让 budget 生效
    if (typeof a.query === 'string' && /^\s*[{[]/.test(a.query)) {
      try {
        const inner = JSON.parse(a.query);
        if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
          const merged = Object.assign({}, inner);
          Object.keys(a).forEach((k) => { if (k !== 'query' && merged[k] === undefined) merged[k] = a[k]; });
          if (typeof inner.query === 'string') merged.query = inner.query;
          return merged;
        }
      } catch (e) { /* 不是内嵌 JSON，按普通 query 处理 */ }
    }
    return a;
  }
  return { query: raw, __bare: true };
}

/* ---------------- 2. pin 判定 ---------------- */
function classifyPin(e) {
  const raw = (e && e.raw) || {};
  const demand = str(raw.demand) || str(raw.constraint);
  if (!demand) return null;
  if (raw.pinned === true) return 'explicit';
  if (PIN_EXEMPT.test(demand)) return null;
  if (PIN_STRONG.test(demand)) return 'strong';
  if (PIN_WEAK.test(demand) && demand.length <= 200) return 'weak';
  return null;
}

/* ---------------- 3. 账本读取（多形状） ---------------- */
function mark(o, k) {
  if (!o || typeof o !== 'object') return null;
  const c = Object.assign({}, o);
  c.__kind = k;
  return c;
}

function readLedger(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > MAX_FILE_BYTES) return { items: [], why: 'skip_size_or_type' };
    const txt = fs.readFileSync(p, 'utf8');
    let v;
    try { v = JSON.parse(txt); } catch (e) {
      // JSONL 兜底：逐行解析
      const rows = txt.split('\n').map((s) => s.trim()).filter(Boolean);
      const bag = [];
      const bad = [];
      rows.forEach((r, i) => {
        try {
          const o = mark(JSON.parse(r), 'jsonl');
          if (o) bag.push(o); else bad.push(i + 1);
        } catch (x) { bad.push(i + 1); }
      });
      // ★ 2026-11-24 修静默失败审计 P0（silent-fail-audit my_memory_router.cjs:134）：
      //   旧实现 catch (x) { } 把每一行坏 JSONL 整条吞掉，上层只看到 {why:null,shape:'jsonl'}，
      //   无法区分「账本本来就是空」与「解析失败静默丢了 N 行」。
      //   现在外露 lineCount/badLineCount/badLines（前 20 行号），有坏行时 why=partial_jsonl
      //   交给主流程 warnings 记账，而不是无声降级。
      const base = { shape: 'jsonl', lineCount: rows.length, badLineCount: bad.length,
        badLines: bad.slice(0, 20) };
      if (bag.length) {
        return Object.assign({ items: bag.filter(Boolean), why: bad.length ? 'partial_jsonl' : null }, base);
      }
      return Object.assign({ items: [], why: 'bad_json' }, base);
    }
    if (Array.isArray(v)) {
      // v2.9: 旧版 v.map(mark).filter(Boolean) 把 null / 数字 / 字符串等非对象条目静默删掉，
      // 调用方只看到 items 变小、why=null，无法知道「账本里本来就没有」还是「5 条被筛掉 2 条」。
      const kept = v.map((o) => mark(o, 'array')).filter(Boolean);
      const dropped = v.length - kept.length;
      const o2 = { items: kept, why: null, shape: 'array' };
      if (dropped) { o2.droppedCount = dropped; o2.why = kept.length ? 'partial_nonobject' : 'bad_json'; }
      return o2;
    }
    if (!v || typeof v !== 'object') return { items: [], why: 'not_container' };
    if (Array.isArray(v.items)) {
      const kept = v.items.map((o) => mark(o, 'items')).filter(Boolean);
      const dropped = v.items.length - kept.length;
      const o3 = { items: kept, why: null, shape: 'items' };
      if (dropped) { o3.droppedCount = dropped; o3.why = kept.length ? 'partial_nonobject' : 'bad_json'; }
      return o3;
    }
    const bag = [];
    const used = [];
    for (let i = 0; i < ARRAY_KEYS.length; i++) {
      const k = ARRAY_KEYS[i];
      if (Array.isArray(v[k]) && v[k].length) {
        v[k].forEach((o) => { const m = mark(o, k); if (m) bag.push(m); });
        used.push(k + ':' + v[k].length);
      }
    }
    const cp = v.coreProfile;
    if (cp && typeof cp === 'object') {
      if (str(cp.origin)) bag.push(mark({ topic: '出身与演进路径', summary: str(cp.origin) }, 'coreProfile'));
      if (Array.isArray(cp.constraints)) {
        cp.constraints.forEach((c, i) => {
          const s = str(c);
          if (s) bag.push(mark({ topic: '硬约束 #' + (i + 1), summary: s }, 'coreProfile'));
        });
      }
      if (str(cp.agreedShortTermGoal)) {
        bag.push(mark({ topic: '当前约定目标', summary: str(cp.agreedShortTermGoal) }, 'coreProfile'));
      }
      used.push('coreProfile');
    }
    if (!bag.length) {
      return { items: [], why: 'no_known_array_field', shape: 'object', keys: Object.keys(v).slice(0, 20) };
    }
    return { items: bag, why: null, shape: 'object', used: used };
  } catch (e) {
    return { items: [], why: 'read_fail:' + ((e && e.code) || 'ERR') };
  }
}

function expandLedgers(arg) {
  const list = [];
  const add = (p) => {
    const s = String(p || '').trim();
    if (s && list.indexOf(s) < 0 && list.length < MAX_FILES) list.push(s);
  };
  if (Array.isArray(arg.ledgers)) arg.ledgers.forEach(add);
  if (typeof arg.file === 'string') add(arg.file);
  if (typeof arg.dir === 'string') {
    let names = [];
    try { names = fs.readdirSync(arg.dir); } catch (e) { names = []; }
    names.filter((n) => /\.(json|jsonl)$/i.test(n)).sort().forEach((n) => add(path.join(arg.dir, n)));
  }
  if (!list.length) add(DEFAULT_LEDGER);
  return list;
}

/* ---------------- 3b. 归一化（kind-aware 字段映射） ---------------- */
function bodyOf(c, kind) {
  if (kind === 'consensus') {
    const d = str(c.demand), m = str(c.commitment);
    return [d ? '要求：' + d : '', m ? '承诺：' + m : ''].filter(Boolean).join('｜');
  }
  if (kind === 'recentDecisions') {
    const u = str(c.userSummary), d = str(c.decision);
    return [u ? '摘要：' + u : '', d ? '决策：' + d : ''].filter(Boolean).join('｜');
  }
  if (kind === 'archived') {
    const d = str(c.demand), m = str(c.commitment), r = str(c.archivedReason);
    return [d ? '要求：' + d : '', m ? '承诺：' + m : '', r ? '归档原因：' + r : '']
      .filter(Boolean).join('｜');
  }
  if (kind === 'activeTodos') {
    return [str(c.demand), str(c.text), str(c.content), str(c.task)].filter(Boolean).join('｜');
  }
  if (kind === 'sessions') {
    const t = Array.isArray(c.topics) ? c.topics.map(str).filter(Boolean).join(' / ') : '';
    return t ? '议题：' + t : '';
  }
  return str(c.summary) || str(c.claim) || str(c.text) || str(c.content) || str(c.value);
}

function normalize(src, ledgerPath) {
  const out = [];
  const arr = Array.isArray(src) ? src : (src && typeof src === 'object' ? [src] : []);
  arr.forEach((c, i) => {
    if (!c || typeof c !== 'object') return;
    const kind = c.__kind || 'array';
    const topicRaw = str(c.topic) || str(c.title) || str(c.name);
    const label = KIND_LABEL[kind] || '条目';
    const stamp = str(c.date) || (Number(c.ts) > 0 ? String(c.ts) : '');
    const topic = topicRaw || (label + (stamp ? ' ' + stamp : ' #' + (i + 1)));
    const summary = bodyOf(c, kind);
    if (!topic && !summary) return;
    const text = (topic ? '[' + label + '] ' + topic + '：' : '[' + label + '] ') + summary;
    let ts = Number(c.ts || c.updatedAt || c.updated_at || c.verifiedAt || c.archivedAt || 0);
    if (!Number.isFinite(ts) || ts <= 0) {
      const d = Date.parse(String(c.ts || c.updatedAt || c.updated_at || c.date || ''));
      ts = Number.isFinite(d) ? d : 0;
    }
    out.push({
      id: String(c.id || (path.basename(ledgerPath) + '#' + i)),
      src: ledgerPath,
      text: text,
      ts: ts,
      kind: kind,
      raw: c,
      card: { topic: topic, summary: summary, tags: c.tags || [], source: ledgerPath },
    });
  });
  return out;
}

/* ---------------- 4. 分词与打分 ---------------- */
const STOP_EN = new Set(['the', 'a', 'an', 'and', 'or', 'of', 'to', 'in', 'is', 'for', 'on',
  'with', 'as', 'by', 'at', 'be', 'it', 'this', 'that', 'was', 'are', 'from', 'but', 'not',
  'we', 'you', 'do', 'does', 'did', 'can', 'will']);
const STOP_ZH = new Set(['的', '了', '是', '在', '和', '与', '就', '都', '而', '及', '或', '也',
  '被', '把', '个', '有', '我', '你', '他', '们', '这', '那', '吗', '呢', '吧', '啊', '着',
  '过', '很', '会', '要', '不', '没', '之', '其', '以', '为', '对', '从', '到', '上', '下',
  '一个', '我们', '你们', '他们', '这个', '那个', '什么', '怎么', '如何', '可以', '需要',
  '进行', '通过', '以及', '因此', '但是', '如果', '时候', '现在', '已经', '没有', '这些',
  '那些', '不是', '还是', '就是', '只是', '这样', '那样']);

function tokenize(s) {
  const t = String(s == null ? '' : s).toLowerCase();
  const out = [];
  const latin = t.match(/[a-z][a-z0-9_.-]+/g) || [];
  for (let i = 0; i < latin.length; i++) if (!STOP_EN.has(latin[i])) out.push(latin[i]);
  const runs = t.match(/[\u4e00-\u9fa5]+/g) || [];
  for (let r = 0; r < runs.length; r++) {
    const run = runs[r];
    if (run.length === 1) { if (!STOP_ZH.has(run)) out.push(run); continue; }
    for (let i = 0; i < run.length - 1; i++) {
      const bg = run.slice(i, i + 2);
      if (STOP_ZH.has(bg)) continue;
      // 两字皆停用词的 bigram（「的了」「了是」）一并丢弃
      if (STOP_ZH.has(bg.charAt(0)) && STOP_ZH.has(bg.charAt(1))) continue;
      out.push(bg);
    }
  }
  return out;
}

function coverage(q, text) {
  const qt = new Set(tokenize(q));
  if (!qt.size) return 0;
  const tt = new Set(tokenize(text));
  let hit = 0;
  for (const t of qt) if (tt.has(t)) hit++;
  return hit / qt.size;
}

function fallbackScore(q, text) { return coverage(q, text); }

function scoreOf(e, q) {
  const query = String(q == null ? '' : q);
  if (!query) return 0;
  const qt = tokenize(query);
  if (!qt.length) return 0;
  const tt = new Set(tokenize(e.text));
  let hit = 0;
  for (let i = 0; i < qt.length; i++) if (tt.has(qt[i])) hit++;
  if (!hit) return 0;                       // 零命中一律无关，不给任何分
  const cov = hit / qt.length;
  const r = getRet();
  if (r && typeof r.scoreKnowledgeCard === 'function') {
    try {
      const s = r.scoreKnowledgeCard(query, e.card);
      if (Number.isFinite(s) && s > 0) return s + cov * 0.5;
    } catch (x) { /* 落到兜底 */ }
  }
  return cov >= COVER_MIN ? cov : 0;
}

/* ---------------- 5. 跨类型去重 ---------------- */
function idents(t) {
  return new Set(String(t || '').toLowerCase()
    .match(/[a-z][a-z0-9_-]{4,}|tailscale|付费云|虚拟内存|swap|红线/g) || []);
}
function jaccard(a, b) {
  const A = idents(a), Bs = idents(b);
  if (!A.size || !Bs.size) return 0;
  let inter = 0;
  for (const x of A) if (Bs.has(x)) inter++;
  return inter / (A.size + Bs.size - inter);
}

/* ---------------- 6. 分层打包 ---------------- */
// pin 精简：约束力在「要求/禁止…」段；「承诺：」是 agent 自己的表态，每轮注入性价比极低
function slimPin(text) {
  const t = String(text == null ? '' : text);
  if (B(t) <= PIN_SLIM_AT) return t;
  let s = t;
  const parts = s.split('｜');
  const keep = parts.filter((p) => !/^\s*承诺[:：]/.test(p));
  if (keep.length && keep.length < parts.length) s = keep.join('｜');
  if (B(s) > PIN_SLIM_MAX) {
    let cut = s;
    while (cut.length > 1 && B(cut) > PIN_SLIM_MAX - 3) cut = cut.slice(0, -1);
    s = cut + '…';
  }
  return s;
}

function dedupPins(arr, warnings) {
  const kept = [];
  for (const e of arr) {
    const dup = kept.find((k) => jaccard(k.text, e.text) >= 0.5);
    if (dup) {
      warnings.push('deduped_pin:' + e.id);
      if (B(e.text) < B(dup.text)) kept[kept.indexOf(dup)] = e;
      continue;
    }
    kept.push(e);
  }
  return kept;
}

function pack(items, opts, q) {
  const query = String(q == null ? '' : q);
  const warnings = [];
  const budget = opts.budget, recallK = opts.recallK, recentK = opts.recentK, pinMax = opts.pinMax;
  items.forEach((e) => { e.pin = classifyPin(e); });

  const pins = dedupPins(items.filter((e) => e.pin), warnings);
  const pinSet = new Set(pins.map((e) => e.id + '@' + e.src));
  const rest = items.filter((e) => !(e.pin && pinSet.has(e.id + '@' + e.src)));

  // 字节口径统一走精简后的文本（recall/recent 无 slimText 时自动回落到 text）
  const bytesOf = (e) => B(e.slimText != null ? e.slimText : e.text);
  pins.forEach((e) => { e.slimText = slimPin(e.text); });

  // pin 层容量与 BUDGET 解耦：约束不该由当轮对话预算决定
  const pinSorted = pins.slice().sort((a, b) => bytesOf(a) - bytesOf(b));
  const pinLayer = [];
  const droppedPins = [];
  let pinBytes = 0;
  for (const e of pinSorted) {
    const n = bytesOf(e);
    if (pinBytes + n > pinMax && pinBytes > 0) { droppedPins.push(e); continue; }
    pinLayer.push(e); pinBytes += n;
  }
  if (droppedPins.length) {
    warnings.push('DANGER pin_overflow: constraints exceed ' + pinMax + 'B, dropped [' +
      droppedPins.map((e) => e.id).join(',') + '] -- raise pinMax or split long constraints');
  }

  // v2.6 修（低预算静默饿死 + cap 算术超配，均由真实 stdout 定位）:
  //   ① 旧式 Math.max(a, Math.min(REMAIN, b)) 会让 recallCap+recentCap > REMAIN：
  //      实测 REMAIN=100 -> recallCap=100、recentCap=100，两 cap 合计 200 > 100。
  //   ② budget<=pinBytes 时 REMAIN=0，两个 cap 都是 0，带 query 也恒 recall:0，
  //      输出里只剩一个 counts.recall=0 的分母，没有任何告警 —— 检索层被静默饿死。
  // 改为：先按 0.7/0.3 切分且严格保证 recallCap+recentCap<=CAP_TOTAL；query 非空
  // 且 REMAIN 装不下最小条目时，授予 RETRIEVAL_FLOOR 保底并显式告警。
  const REMAIN = Math.max(0, budget - pinBytes);
  const RETRIEVAL_FLOOR = 320;
  const hasQuery = String(query).trim().length > 0;
  const starved = REMAIN < 120;
  const CAP_TOTAL = (starved && hasQuery) ? Math.max(REMAIN, RETRIEVAL_FLOOR) : REMAIN;
  let recallCap = Math.floor(CAP_TOTAL * 0.7);
  let recentCap = CAP_TOTAL - recallCap;
  if (hasQuery && recallCap < 120 && CAP_TOTAL >= 120) {
    recallCap = Math.min(CAP_TOTAL, 160);
    recentCap = CAP_TOTAL - recallCap;
  }
  if (starved) {
    warnings.push('retrieval_starved: budget ' + budget + 'B - pin ' + pinBytes + 'B = ' + REMAIN +
      'B, below 120B; ' + (hasQuery
        ? 'granted RETRIEVAL_FLOOR ' + CAP_TOTAL + 'B so recall is not silently empty'
        : 'no query given, retrieval layer stays empty by design'));
  }

  const scoredAll = rest.map((e) => ({ e: e, s: scoreOf(e, query) }))
    .filter((o) => o.s > 0).sort((a, b) => b.s - a.s);
  const maxS = scoredAll.length ? scoredAll[0].s : 0;

  const scored = query ? scoredAll.filter((o) =>
    o.s >= FLOOR_ABS && o.s >= maxS * FLOOR_REL) : [];
  const gatedOut = scoredAll.length - scored.length;
  if (gatedOut > 0) warnings.push('relevance_gate: dropped ' + gatedOut + ' below floor');
  if (query && !scored.length) warnings.push('no_relevant: recall empty');

  const used = new Set(pinLayer.map((e) => e.id + '@' + e.src));
  const keyOf = (e) => e.id + '@' + e.src;

  // v2.7 修（静默拒收，真实账本逐档实测定位）:
  //   旧 L428/L439/L459 三处 `continue` 只因字节 cap 装不下就丢弃条目，既不进 gatedOut
  //   （那个只统计相关性门控 L414），也不产生任何 warning。调用方读 counts.recall=1
  //   无法区分「库里只有 1 条相关」与「6 条相关、5 条被 recallCap 拒收」。
  //   实测 budget=1200 时 usedBytes=1191/1200：裁剪是「谁先来谁进」，高分段大条目
  //   会被后面小条目挤出，而输出里没有任何痕迹。
  // 改为逐条记因（计数 + 采样 + 丢失字节），并在有拒收时显式告警。
  const dropped = {
    recallCapCount: 0, recallCapBytes: 0, recallCapSamples: [],
    recentCapCount: 0, recentCapBytes: 0, recentCapSamples: [],
    backfillCapCount: 0, backfillCapBytes: 0, backfillCapSamples: [],
    pinDupCount: 0, capTotal: 0,
  };

  const recallLayer = [];
  let recallBytes = 0;
  for (const o of scored) {
    if (recallLayer.length >= recallK) break;
    if (used.has(keyOf(o.e))) continue;
    if (pinLayer.some((p) => jaccard(p.text, o.e.text) >= 0.5)) {
      used.add(keyOf(o.e)); dropped.pinDupCount++; continue;
    }
    const n = B(o.e.text);
    if (recallBytes + n > recallCap) {
      dropped.recallCapCount++; dropped.recallCapBytes += n;
      if (dropped.recallCapSamples.length < 8) {
        dropped.recallCapSamples.push({ id: o.e.id, score: +o.s.toFixed(3), bytes: n, cap: recallCap });
      }
      continue;
    }
    recallLayer.push(o.e); used.add(keyOf(o.e)); recallBytes += n;
  }

  const recentLayer = [];
  let recentBytes = 0;
  for (const e of rest.slice().sort((a, b) => (b.ts || 0) - (a.ts || 0))) {
    if (recentLayer.length >= recentK) break;
    if (used.has(keyOf(e))) continue;
    if (pinLayer.some((p) => jaccard(p.text, e.text) >= 0.5)) {
      dropped.pinDupCount++; continue;
    }
    const n = B(e.text);
    if (recentBytes + n > recentCap) {
      dropped.recentCapCount++; dropped.recentCapBytes += n;
      if (dropped.recentCapSamples.length < 8) {
        dropped.recentCapSamples.push({ id: e.id, bytes: n, cap: recentCap });
      }
      continue;
    }
    recentLayer.push(e); used.add(keyOf(e)); recentBytes += n;
  }

  const sumText = (arr) => arr.reduce((a, e) => a + bytesOf(e), 0);
  let filled = 0;
  for (const o of scored) {
    if (used.has(keyOf(o.e))) continue;
    if (recallLayer.length >= recallK * 3) break;
    if (pinLayer.some((p) => jaccard(p.text, o.e.text) >= 0.5)) { used.add(keyOf(o.e)); continue; }
    const n = bytesOf(o.e);
    // v2.5 修（backfill 双计 + 基数错，实测定位）:
    //   旧 = sumText(pin)+sumText(recall)+sumText(recent)+filled
    //   ① sumText(recallLayer) 已含此前 backfill 推入的条目（下一行就 push 进 recallLayer），
    //      再加 filled 是同一批字节省了两次 -> 每轮虚高 filled，第 2 条起即被误判超支而停。
    //   ② 基数是 budget，但 pin 层按设计豁免预算（L368），backfill 等于在偷 pin 的份额，
    //      与 L407 的 recallCap 准入口径也不一致。
    //   改为只算检索层实际占用 vs REMAIN(=budget-pinBytes)。分项 recallCap/recentCap 管准入，
    //   REMAIN 管总量兜底，两者不再互相打架。
    const usedNow = sumText(recallLayer) + sumText(recentLayer);
    if (usedNow + n > REMAIN) {
      dropped.backfillCapCount++; dropped.backfillCapBytes += n;
      if (dropped.backfillCapSamples.length < 8) {
        dropped.backfillCapSamples.push({ id: o.e.id, bytes: n, remain: REMAIN, usedNow: usedNow });
      }
      continue;
    }
    recallLayer.push(o.e); used.add(keyOf(o.e)); filled += n;
  }
  if (filled) warnings.push('backfill: ' + filled + 'B into recall layer');

  // v2.7: 把「相关性够了但字节装不下」这件事显式化 —— 旧版这是完全静默的
  dropped.capTotal = dropped.recallCapCount + dropped.recentCapCount + dropped.backfillCapCount;
  if (dropped.capTotal > 0) {
    warnings.push('cap_rejected: ' + dropped.capTotal + ' item(s) passed relevance gate but exceeded byte cap' +
      ' (recall ' + dropped.recallCapCount + '/' + dropped.recallCapBytes + 'B, recent ' +
      dropped.recentCapCount + '/' + dropped.recentCapBytes + 'B, backfill ' +
      dropped.backfillCapCount + '/' + dropped.backfillCapBytes + 'B) -- raise budget/recallK or accept truncation');
  }

  return {
    pinLayer: pinLayer, recallLayer: recallLayer, recentLayer: recentLayer,
    warnings: warnings, scoredCount: scored.length, gatedOut: gatedOut, maxScore: maxS,
    droppedPins: droppedPins.map((e) => e.id),
    pinBytes: sumText(pinLayer), recallBytes: sumText(recallLayer),
    recentBytes: sumText(recentLayer), backfilledBytes: filled,
    dropped: dropped,
  };
}

/* ---------------- 7. 自检 ---------------- */
function selfCheck() {
  const T = [];
  const ck = (name, fn) => {
    let pass = false, detail = '';
    try { const r = fn(); pass = (r === true); detail = pass ? '' : '返回 ' + JSON.stringify(r); }
    catch (e) { detail = 'ERR:' + ((e && e.message) || e); }
    T.push({ name: name, pass: pass, detail: detail });
  };

  ck('parseArg_empty', function () { return parseArg('').__empty === true; });
  ck('parseArg_bare_query', function () { return parseArg('长效记忆').query === '长效记忆'; });
  ck('parseArg_host_wrapped', function () {
    const a = parseArg('{"query":"{\\"query\\":\\"落盘\\",\\"budget\\":600}"}');
    return a.query === '落盘' && Number(a.budget) === 600;
  });

  ck('pin_explicit', function () {
    return classifyPin({ raw: { demand: '随便写点长的东西', pinned: true } }) === 'explicit';
  });
  ck('pin_strong', function () {
    return classifyPin({ raw: { demand: '绝对禁止删除任何数据' } }) === 'strong';
  });
  ck('pin_weak_short', function () {
    return classifyPin({ raw: { demand: '禁止删除数据' } }) === 'weak';
  });
  ck('pin_exempt_report', function () {
    return classifyPin({ raw: { demand: '推荐论文 arXiv 严禁转载' } }) === null;
  });
  ck('pin_non_landlord_voice', function () {
    return classifyPin({ raw: { topic: 'kb card', summary: '严禁随意删除' } }) === null;
  });

  ck('normalize_array', function () {
    const it = normalize([{ topic: 'a', summary: 'b' }], '/x.json');
    return it.length === 1 && it[0].src === '/x.json' && it[0].text.indexOf('b') > 0;
  });
  ck('normalize_consensus', function () {
    const it = normalize([{ __kind: 'consensus', id: 'c1', date: '11-15',
      demand: '不要再刷分', commitment: '改为建设记忆' }], '/x.json');
    return it.length === 1 && it[0].text.indexOf('不要再刷分') > 0 &&
      it[0].text.indexOf('改为建设记忆') > 0 && it[0].kind === 'consensus';
  });
  ck('normalize_recent_decision', function () {
    const it = normalize([{ __kind: 'recentDecisions', ts: 1794900000000,
      userSummary: '用户问记忆', decision: '先修账本映射' }], '/x.json');
    return it.length === 1 && it[0].text.indexOf('先修账本映射') > 0 && it[0].ts === 1794900000000;
  });
  ck('read_ledger_multi_shape', function () {
    const r = readLedger(DEFAULT_LEDGER);
    return r.items.length > 0 && (r.shape === 'object' || r.shape === 'array');
  });
  ck('read_ledger_sees_consensus', function () {
    const r = readLedger(DEFAULT_LEDGER);
    const it = normalize(r.items, DEFAULT_LEDGER);
    return it.some((e) => e.kind === 'consensus');
  });

  ck('cjk_bigram_tokenize', function () {
    const t = tokenize('长效记忆是怎么落盘的');
    return t.length > 3 && t.indexOf('长效') >= 0 && t.indexOf('落盘') >= 0;
  });
  ck('stopword_filtered', function () {
    return tokenize('的了是 the a an').length === 0;
  });
  ck('cjk_substring_hit', function () {
    const text = '实测 memory.db 提炼率与 think 落盘缺口：events 439 行';
    return fallbackScore('提炼', text) > 0.9 && fallbackScore('落盘', text) > 0.9;
  });
  ck('noise_query_scores_zero', function () {
    const e = { text: '实测 memory.db 提炼率与 think 落盘缺口', card: { topic: 'x', summary: 'y' } };
    return scoreOf(e, '完全不相干xyz') === 0;
  });

  ck('jaccard_dup_detect', function () {
    return jaccard('tailscale ddns 配置', 'tailscale ddns 配置 说明') > 0.4;
  });
  ck('pack_respects_budget', function () {
    const items = [];
    for (let i = 0; i < 50; i++) items.push({ id: 'p' + i, src: '/x', text: '条目' + i + ' 记忆落盘', ts: i });
    const r = pack(items, { budget: 300, recallK: 12, recentK: 3, pinMax: 2000 }, '记忆');
    // v2.5: 检索层（recall+recent）必须落在 budget-pinBytes 之内。
    // 旧断言用「三层求和 + backfilledBytes <= budget+100」，本身就把 backfill 双计了，
    // 所以旧版 backfill 恒停（虚高即超支）也照样判绿，缺陷被自检吞掉。
    const retrieval = r.recallBytes + r.recentBytes;
    const cap = Math.max(0, 300 - r.pinBytes);
    return retrieval <= cap && r.backfilledBytes <= retrieval;
  });
  ck('pack_pin_first', function () {
    const items = [
      { id: 'k1', src: '/x', text: '约束：绝对禁止删除数据', ts: 1, raw: { demand: '绝对禁止删除数据' } },
      { id: 'n1', src: '/x', text: '闲话 记忆', ts: 2 },
    ];
    const r = pack(items, { budget: 1200, recallK: 12, recentK: 3, pinMax: 2000 }, '记忆');
    return r.pinLayer.length === 1 && r.pinLayer[0].id === 'k1';
  });

  // v2.7 自检（前 22 项里没有任何一项触碰 cap 拒收，等于新逻辑裸奔）:
  //   旧版只测「预算内不超支」，从不测「超支被谁丢弃、丢了多少」。
  //   这条用例强行制造 recallCap 装不下的情形，断言逐条记因确实发生。
  ck('cap_reject_recorded', function () {
    const big = (ch) => '落盘 落盘 ' + ch.repeat(400);
    const items = [
      { id: 'r1', src: '/x', text: big('A'), ts: 1 },
      { id: 'r2', src: '/x', text: big('B'), ts: 2 },
      { id: 'r3', src: '/x', text: big('C'), ts: 3 },
    ];
    const r = pack(items, { budget: 400, recallK: 12, recentK: 3, pinMax: 2000 }, '落盘');
    const d = r.dropped;
    const hasSamples = d.recallCapSamples.length + d.recentCapSamples.length > 0;
    const sampleOk = [].concat(d.recallCapSamples, d.recentCapSamples)
      .every((s) => typeof s.id === 'string' && s.bytes > 0);
    return d.capTotal > 0 && hasSamples && sampleOk && d.recallCapBytes + d.recentCapBytes > 0;
  });
  ck('cap_reject_clean_when_roomy', function () {
    const r = pack([{ id: 'q1', src: '/x', text: '落盘 记忆 提炼', ts: 1 }],
      { budget: 5000, recallK: 12, recentK: 3, pinMax: 2000 }, '落盘');
    const d = r.dropped;
    return d.capTotal === 0 && d.recallCapCount === 0 && d.recentCapCount === 0;
  });
  ck('cap_reject_keys_complete', function () {
    const r = pack([], { budget: 500, recallK: 12, recentK: 3, pinMax: 2000 }, '');
    const d = r.dropped;
    return ['recallCapCount', 'recallCapBytes', 'recallCapSamples',
      'recentCapCount', 'recentCapBytes', 'recentCapSamples',
      'backfillCapCount', 'backfillCapBytes', 'backfillCapSamples',
      'pinDupCount', 'capTotal'].every((k) => k in d);
  });

  ck('pin_slim_keeps_demand', function () {
    const s = slimPin('绝对禁止删库' + 'A'.repeat(240) + '｜承诺：' + 'B'.repeat(240));
    return B(s) <= PIN_SLIM_MAX && s.indexOf('承诺') < 0 && s.indexOf('绝对禁止删库') === 0;
  });
  ck('pin_slim_frees_recall', function () {
    const d = '绝对禁止越权' + 'A'.repeat(240);
    const items = [
      { id: 'p1', src: '/x', text: d + '｜承诺：' + 'B'.repeat(240), ts: 1, raw: { demand: d } },
      { id: 'k1', src: '/x', text: '长效记忆 落盘 提炼 闭环', ts: 2 },
    ];
    const r = pack(items, { budget: 1200, recallK: 12, recentK: 3, pinMax: 2000 }, '落盘');
    return r.pinLayer.length === 1 && r.recallLayer.length > 0;
  });

  const failures = T.filter((t) => !t.pass).map((t) => t.name);
  return { total: T.length, passed: T.length - failures.length, failures: failures, detail: T };
}

/* ---------------- 8. 主流程 ---------------- */
function main() {
  if (__CBAD) { try { process.stdout.write(JSON.stringify({ schema: SCHEMA, ok: true, pass: false, errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }) + '\n'); } catch {} return; }

  const t0 = Date.now();
  const arg = parseArg(process.argv[2]);
  const query = String(arg.query || '').trim();
  const BUDGET = Math.max(200, Number(arg.budget || 1200) || 1200);
  const RECALL_K = Math.max(0, Number(arg.recallK || 12) || 12);
  const RECENT_K = Math.max(0, Number(arg.recentK || 3) || 3);
  const PIN_MAX = Math.max(200, Number(arg.pinMax || 2000) || 2000);

  const sc = selfCheck();
  const scBrief = { total: sc.total, passed: sc.passed, failures: sc.failures };
  let out;
  try {
    const ledgers = expandLedgers(arg);
    let items = [];
    const loaded = [];
    const warnings = [];
    for (const p of ledgers) {
      const r = readLedger(p);
      const it = normalize(r.items, p);
      if (r.why) warnings.push('ledger_skip:' + p + ':' + r.why);
      // v2.8: readLedger 现在能看到坏行了，但光有 why 不够——调用方要知道丢了几行、从哪丢的。
      // 旧版 loaded 只有 {items,why,shape}，partial_jsonl 时 items 变少却看不出原因。
      const meta = { path: p, items: it.length, why: r.why || null, shape: r.shape || null,
        used: r.used || null };
      if (r.lineCount != null) {
        meta.lineCount = r.lineCount;
        meta.badLineCount = r.badLineCount || 0;
        if (r.badLineCount) {
          meta.badLines = r.badLines;
          warnings.push('DANGER:ledger_badlines:' + p + ': dropped ' + r.badLineCount + '/' + r.lineCount +
            ' lines (first L' + (r.badLines && r.badLines[0]) + ')');
        }
      }
      // v2.9: array/items 形状里被 mark() 筛掉的非对象条目同样要记账，否则静默缩水。
      if (r.droppedCount) {
        meta.droppedCount = r.droppedCount;
        warnings.push('DANGER:ledger_dropped:' + p + ': ' + r.droppedCount + ' non-object entries discarded');
      }
      loaded.push(meta);
      items = items.concat(it);
    }
    if (!items.length) {
      out = {
        schema: SCHEMA, ok: true, pass: false, errOp: 'ledger_not_found',
        ts: Date.now(), mode: arg.__empty ? 'default' : 'read', query: query,
        counts: { pin: 0, recall: 0, recent: 0 }, usedBytes: 0, budget: BUDGET,
        ledgers: loaded,
        notes: warnings.concat(['no_items: 提供的账本均无可解析条目']),
        selfCheck: scBrief, ms: 0,
      };
    } else {
      const r = pack(items, { budget: BUDGET, recallK: RECALL_K, recentK: RECENT_K, pinMax: PIN_MAX }, query);
      // v2.4 修（双计）：backfill 循环 push 的条目已经计入 recallBytes（L439 sumText(recallLayer)），
      // 旧口径 usedBytes = pin + recall + recent + backfilledBytes 把它们算了两遍。
      // 实测 budget=1500 时报告 1703（超 203），按 layers 实际求和只有 1494 —— 在预算内。
      // 超预算是假象，统计口径错才是真缺陷。
      const usedBytes = r.pinBytes + r.recallBytes + r.recentBytes;
      // 预算实际约束的是「可裁剪的检索层」；pin 层按设计豁免（约束不该由当轮预算决定）。
      const retrievalBytes = r.recallBytes + r.recentBytes;
      const retrievalBudget = Math.max(0, BUDGET - r.pinBytes);
      // v2.5 修（静默超支）：pin 豁免预算时 usedBytes 可以合法超过 budget（实测 budget=200
      // 时 usedBytes=600，3.0×），但旧版既不告警也不在 metrics 里解释，调用方只看到一个
      // 无法自证的数字。现在显式给 signal，并说明哪一部分是不可裁的。
      if (usedBytes > BUDGET) {
        warnings.push('budget_exceeded_by_pins: usedBytes ' + usedBytes + 'B > budget ' + BUDGET +
          'B, of which pin ' + r.pinBytes + 'B is exempt (uncuttable constraints); ' +
          'retrieval layer ' + retrievalBytes + 'B within its own ' + retrievalBudget + 'B');
      }
      // v2.9 修（pass 绿但数据已丢）：hasDanger 原先只看 r.warnings（router 内部层），
      // 而 ledger_badlines 是主流程 warnings 里的——两层分离导致坏行丢 1/3 行时 pass 仍为 true。
      const hasDanger = r.warnings.some((w) => w.indexOf('DANGER') === 0) ||
        warnings.some((w) => w.indexOf('DANGER') === 0);
      out = {
        schema: SCHEMA, ok: true,
        pass: !hasDanger && sc.failures.length === 0,
        ts: Date.now(), mode: arg.__empty ? 'default' : 'read', query: query, budget: BUDGET,
        counts: { pin: r.pinLayer.length, recall: r.recallLayer.length, recent: r.recentLayer.length },
        // v2.7: 与 counts 同层暴露。旧版只放在 metrics.countsAreLowerBound，
        // 而 counts 在顶层 —— 调用方拿到 counts.recall=1 时不会想到下钻 metrics，
        // 等于把「这个数字是下界」这个关键限定藏了一层。
        countsAreLowerBound: r.dropped.capTotal > 0,
        usedBytes: usedBytes,
        metrics: {
          pinBytes: r.pinBytes, recallBytes: r.recallBytes, recentBytes: r.recentBytes,
          backfilledBytes: r.backfilledBytes, scoredCount: r.scoredCount,
          gatedOut: r.gatedOut, maxScore: +Number(r.maxScore || 0).toFixed(3),
          pinOverflow: r.droppedPins.length > 0, droppedPins: r.droppedPins,
          itemsTotal: items.length,
          // v2.5: 把「预算到底约束了谁」显式化，调用方不必自己反推
          retrievalBytes: retrievalBytes, retrievalBudget: retrievalBudget,
          overBudget: usedBytes > BUDGET, overBudgetBy: Math.max(0, usedBytes - BUDGET),
          // v2.7: 字节 cap 拒收明细 —— 旧版这些条目既不进 gatedOut 也无 warning，
          // 调用方无法区分「无相关」与「有相关但装不下」。capTotal>0 时 counts 是下界。
          dropped: r.dropped,
          countsAreLowerBound: r.dropped.capTotal > 0,
        },
        ledgers: loaded,
        warnings: warnings.concat(r.warnings),
        layers: {
          pin: r.pinLayer.map((e) => ({ id: e.id, src: e.src, kind: e.kind, why: e.pin, bytes: B(e.slimText != null ? e.slimText : e.text), text: (e.slimText != null ? e.slimText : e.text) })),
          recall: r.recallLayer.map((e) => ({ id: e.id, src: e.src, kind: e.kind, score: +scoreOf(e, query).toFixed(3), bytes: B(e.text), text: e.text })),
          recent: r.recentLayer.map((e) => ({ id: e.id, src: e.src, kind: e.kind, date: e.ts || 0, bytes: B(e.text), text: e.text })),
        },
        promptFragment: [].concat(
          r.pinLayer.map((e) => '[PIN] ' + (e.slimText != null ? e.slimText : e.text)),
          r.recallLayer.map((e) => '[RECALL] ' + e.text),
          r.recentLayer.map((e) => '[RECENT] ' + e.text)
        ).join('\n'),
        selfCheck: scBrief,
        ms: 0,
      };
    }
  } catch (e) {
    out = {
      schema: SCHEMA, ok: true, pass: false, fatal: String((e && e.message) || e),
      ts: Date.now(), query: query, counts: { pin: 0, recall: 0, recent: 0 },
      usedBytes: 0, budget: BUDGET, notes: ['exception: 见 fatal'],
      selfCheck: scBrief, ms: 0,
    };
  }
  out.ms = Date.now() - t0;
  process.stdout.write(JSON.stringify(out) + '\n');
}

module.exports = {
  SCHEMA: SCHEMA, parseArg: parseArg, classifyPin: classifyPin, readLedger: readLedger,
  expandLedgers: expandLedgers, normalize: normalize, tokenize: tokenize,
  coverage: coverage, fallbackScore: fallbackScore, scoreOf: scoreOf,
  jaccard: jaccard, dedupPins: dedupPins, slimPin: slimPin, pack: pack, selfCheck: selfCheck, main: main,
};

if (require.main === module) main();

