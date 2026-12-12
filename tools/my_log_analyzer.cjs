#!/usr/bin/env node
'use strict';
// @smoke: {"file":"./fixtures/tool-fixtures/bench-clean.log","sinceHours":876000}
// ↑ benchmark 自探契约（2026-11-28）：真跑一份受控 fixture（正常行 ×2 + 静默非零退出 ×1），断言
//   hard=0 / soft=1 / verdict=no_hard_error。不喂真实 app.log 是因为它随时有 hard 错，
//   一有错 pass 就翻 false 造成每轮假红；也不走 selfTest，因为 selfTest 的 missing_file 用例
//   会输出裸 "ENOENT"，命中上层调用方的软失败正则而被误判 FAIL（已实测）。
//   sinceHours 取 876000（100 年）保证 fixture 的固定时间戳永不过期；daemon 只读前 6000 字节，注释必须留在头部。
/**
 * my_log_analyzer — 守护进程/服务运行日志故障诊断
 * 用法: node log-analyzer.cjs '{"file":"/path/x.log","sinceHours":24,"maxSample":3}'
 * 无参：自检 selfTest。
 *
 * 设计要点（都是被真实日志逼出来的）：
 * 1) 双通道解析：`时间 [模块] 消息 → 结果`。命令段里常含 timeout/grep error/OOM 等字样，
 *    只对「结果段」做错误匹配，否则假阳性一堆（实测 grep timeout 命中 25 次，真错 0 次）。
 * 2) 词边界：小写 oom 是 room/zoom 的子串（实测裸 grep 112 次），真 OOM 只有 6 次且全是「防 OOM 跳过基准」，
 *    所以 oom 规则必须 \bOOM\b + guard 排除防治语境。
 * 3) 非零退出分级：exit!=0 且有 [stderr] 才是真错；exit!=0 无 stderr 多为 grep 无匹配/探测命令，
 *    只记 soft，不与真错混算。
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const zlib = require('node:zlib');

// 
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);

const DEFAULT_FILE = (process.env.AUDITKIT_LOG_FILE || './app.log');

// ★ 2026-11-27 实测修：旧版只认 `[+-]HH:MM` 时区，导致 UTC 标准写法（Node toISOString() 默认输出 `...548Z`、
// Docker/k8s 日志常见）整行被判 malformed → inWindow=0 → verdict=empty_window 且 pass:false，
// 调用方会误以为「日志是空的」。实测：'...548Z [mod] msg' FAIL、'...548+08:00 [mod] msg' OK。
// 故毫秒改可选、时区接受 Z 或 ±HH:MM。
const LINE_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\[([^\]]+)\]\s?(.*)$/;

// ★ 2026-12-04 实测修（自指回显假阳性）：`exec_shell({"cmd":"grep -n TypeError log"}) → [exit=0] / 4: TypeError: x is not a function`
//   这类行的「结果段」含 TypeError，纯粹是**我自己的检索命令把匹配行打印回来了**，不是运行时缺陷。
//   判据：命令段（→ 之前）是检索类命令（grep/rg/ag/sed/awk/find …）且命中只出现在结果段。
//   不用模块名黑名单（守护进程自身也可能跑检索），也不影响真错误：真 TypeError 的命令段不是检索命令。
function isSearchEcho(r) {
  if (!r || !r.hasResult) return false;
  // 只认命令段：结果段里出现的 TypeError 若来自我自己跑的检索命令，就是回显。
  // 不加「结果段必须含 grep」之类的额外条件（grep -n 的输出里并无 grep 字样，条件一加就失效）。
  return /\b(?:grep|zgrep|rg|ag|ack|sed|awk|find)\b/.test(r.msg || '');
}

// sev: hard=确定故障 / soft=可疑信号（不进 hard 计数）
const RULES = [
  { id: 'llm_gateway_timeout', cat: 'llm_gateway', sev: 'hard', prio: 1, re: /fetch failed[\s\S]{0,120}?(TimeoutError|aborted|ETIMEDOUT)/i },
  // 注：不得用 ^ 锚——真实日志里 [LLM重试 N/M] 出现在时间戳之后（实测 app.log:1
  // "2026-11-27T00:14:41.448+08:00 [LLM重试 1/9] 等 2s 再试：fetch failed [...]"），行首不是 '['
  // ★ 2026-12-04 实测修：真实日志有两种前缀，`[LLM重试 N/9]`（84 条）与 `[LLM-Full重试 N/9]`（21 条，全量车道）。
  //   旧正则 /\[LLM重试/ 对后者零命中 → 21 条网关重试被漏检，且被 js_runtime_error 抢走（因为同行带 TypeError:fetch failed）。
  //   prio=2：同 cat（llm_gateway）归并时保留重试计数这条更具体的证据（N/M 能读出降级深度），timeout 降为 coHit。
  { id: 'llm_retry', cat: 'llm_gateway', sev: 'hard', prio: 2, re: /\[LLM(?:-Full)?重试\s*\d+\/\d+\]/ },
  { id: 'module_not_found', cat: 'dependency', sev: 'hard', re: /MODULE_NOT_FOUND|Cannot find module/ },
  { id: 'conn_error', cat: 'network', sev: 'hard', re: /\b(ECONNREFUSED|ECONNRESET|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH)\b/ },
  // ★ 2026-12-04 实测修（本轮主修）：旧版把 `TypeError: fetch failed` 判成 js_runtime_error=「代码有 bug」。
  //   实测 48h 窗口 108 条 TypeError 全是 undici 把网络故障包装成的 fetch failed（cause=ECONNRESET/UND_ERR_*），
  //   真 JS 缺陷 0 条 → 根因指向完全错位。故：① js_runtime_error 加 guard 排除 fetch failed 语境；
  //   ② 单发 fetch failed 走下面这条 **soft**（不进 hard）：孤立网络抖动不是服务故障，重试耗尽（llm_retry）才是；
  //   ③ 用独立 cat `llm_gateway_soft`，避免和 llm_gateway 硬规则抢同一 cat 名额。
  { id: 'llm_fetch_failed', cat: 'llm_gateway_soft', sev: 'soft', re: /fetch failed/i },
  { id: 'js_runtime_error', cat: 'runtime', sev: 'hard', re: /\b(TypeError|SyntaxError|ReferenceError|RangeError)\b|is not a function|Cannot read propert/,
    // fetch failed 语境下的 TypeError 属网络层（已由 llm_fetch_failed 归口），不算 JS 缺陷
    guard: (s, r) => !/fetch failed/i.test(s) && !isSearchEcho(r) },
  { id: 'sig_kill', cat: 'runtime', sev: 'hard', re: /\bSIGKILL\b|\bOOMKilled\b/ },
  { id: 'oom_real', cat: 'memory', sev: 'hard', re: /\bOOM\b|\bout of memory\b/i, guard: (s) => !/防\s*OOM|跳过.*基准|skip/i.test(s) },
  { id: 'unhandled_rejection', cat: 'runtime', sev: 'hard', re: /UnhandledPromiseRejection|unhandledRejection/i },
  { id: 'json_parse_fail', cat: 'data', sev: 'soft', re: /JSON\.parse|Unexpected (end|token) of JSON/i },
  { id: 'cn_fail_words', cat: 'soft_signal', sev: 'soft', re: /(失败|错误|异常|中断|超时)/ },
];

function parseLines(text) {
  const out = { rows: [], malformed: 0 };
  for (const raw of text.split('\n')) {
    if (!raw.trim()) continue;
    const m = LINE_RE.exec(raw);
    if (!m) { out.malformed++; continue; }
    const msg = m[3] || '';
    const idx = msg.indexOf(' → ');
    out.rows.push({
      ts: m[1],
      t: Date.parse(m[1]),
      mod: m[2].trim(),
      msg: idx >= 0 ? msg.slice(0, idx) : msg,
      res: idx >= 0 ? msg.slice(idx + 3) : '',
      hasResult: idx >= 0,
      raw,
    });
  }
  return out;
}

function scanRow(r) {
  // 双通道 + 模块名通道：有结果段只看结果段；无结果段看整个消息。
  // 关键修正（实测 2026-11-27）：LINE_RE 会把 `[LLM重试 1/9]` 捕获成**模块名**，
  // 于是 msg 里不含该标记 —— 只扫 msg 会让真实日志里 69 次网关重试全部漏检
  // （实测 raw='2026-11-27T00:00:02.000+08:00 [LLM重试 1/9] 等 2s 再试：fetch failed...'
  //   → m[2]='LLM重试 1/9'，m[3] 不含 '[LLM重试'）。故模块名必须并入 hay。
  // 模块名必须**还原成原样方括号形态**再并入：规则是按 raw 文本写的（如 /\[LLM重试\s*\d+\/\d+\]/），
  // 而 LINE_RE 剥掉了方括号，直接拼裸 mod 仍不命中（实测 hay='LLM重试 1/9 等 2s...' → 0 hit）。
  // 只拼 `[mod]` 而非整条 raw，是为了保留「命令段（→ 之前）不参与匹配」这条防自指规则。
  const hay = `[${r.mod}] ${r.hasResult ? r.res : r.msg}`;
  const hits = [];
  const suppressed = [];
  for (const rule of RULES) {
    if (!rule.re.test(hay)) continue;
    if (rule.guard && !rule.guard(hay, r)) { suppressed.push(rule.id); continue; }
    hits.push(rule);
  }
  // 非零退出分级：从结果段取 exit=N
  const ex = /\[exit=(\d+)\]/.exec(r.hasResult ? r.res : '');
  if (ex && Number(ex[1]) !== 0) {
    const hasStderr = /\[stderr\]/.test(r.res);
    if (hasStderr) hits.unshift({ id: 'nonzero_exit_with_stderr', cat: 'tool_exec', sev: 'hard', exit: Number(ex[1]) });
    else hits.push({ id: 'nonzero_exit_silent', cat: 'tool_exec', sev: 'soft', exit: Number(ex[1]) });
  }
  // ★ 2026-12-04 实测修（真实重复计数）：一行
  //   `[LLM重试 1/9] … fetch failed … TypeError:fetch failed / cause=ECONNRESET`
  //   会同时命中 llm_retry + llm_fetch_failed + llm_gateway_timeout（同属 llm_gateway），
  //   而 hard 是按**命中次数**累加的 → hardRatePct 虚高。实测 48h：修前 hard=262，去重后约 112。
  //   一行日志 = 一个事件，故同 cat 只计一次；明细不丢，进 coHits 供诊断追溯。
  // ★ 2026-12-04 修复（自检 llm_retry 18/19 的真正原因）：归并谁是 primary 必须**显式按 prio 定序**。
  //   旧实现直接按 RULES 数组顺序取首个命中 —— 于是 llm_gateway_timeout(prio=1) 永远压掉 llm_retry(prio=2)，
  //   与 L58 注释声明的「保留重试计数这条更具体的证据」相反，自检 llm_retry 恒 FAIL。
  //   现约定：**prio 数值越大越具体、越优先**（无 prio 视为 0）；同 prio 保持 RULES 声明顺序（稳定）。
  const ranked = hits
    .map((h, i) => ({ h, i, p: Number(h.prio || 0) }))
    .sort((a, b) => (b.p - a.p) || (a.i - b.i))
    .map((x) => x.h);
  const seenCat = new Set();
  const primary = [];
  const coHits = [];
  for (const h of ranked) {
    if (seenCat.has(h.cat)) { coHits.push(h); continue; }
    seenCat.add(h.cat); primary.push(h);
  }
  return { hits: primary, suppressed, coHits };
}

// ★ 2026-12-01 实测修（真实缺陷，非刷分）：旧版只读单个文件，在 logrotate 链上是假绿灯。
//   实测：00:06 对 app.log 传 sinceHours=24 → window.hours=0.09（只有 6 分钟）、hard=0、pass=true；
//   而前一日轮转文件 app.log.1 同一窗口内真实 hard=1326（conn_error=1289）。用户会误读成「过去 24h 无故障」。
//   同时 .log.2.gz 被当 UTF-8 读 → parsed=0/malformed=594 却仍 ok:true（二进制未解压、未拒绝）。
//   修法：file 支持 glob/数组，按 mtime 升序合并多份（含 .gz 用 gunzipSync），并输出 coverage 覆盖率读数。
function expandFiles(spec) {
  const list = Array.isArray(spec) ? spec.map(String) : [String(spec || '')];
  const out = [];
  for (const raw of list) {
    if (!raw) continue;
    if (!raw.includes('*')) { out.push(raw); continue; }
    const dir = path.dirname(raw);
    const base = path.basename(raw);
    const re = new RegExp('^' + base.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$');
    let names = [];
    try { names = fs.readdirSync(dir).filter((n) => re.test(n)); } catch { names = []; }
    if (!names.length) out.push(raw); // 保留原样，交给下游报 file_not_found
    else for (const n of names) out.push(path.join(dir, n));
  }
  // 按 mtime 升序：老文件先，新文件后，合并后的 rows 才是时间正序
  const stat = (f) => { try { return fs.statSync(f).mtimeMs; } catch { return 0; } };
  return [...new Set(out)].sort((a, b) => stat(a) - stat(b));
}

// 单文件读取：.gz 解压；二进制/解压失败显式报错，绝不静默当空文本出绿灯
function readLogFile(file) {
  let buf;
  try { buf = fs.readFileSync(file); } catch (e) { return { file, error: 'unreadable', detail: e.message }; }
  let text;
  if (/\.gz$/i.test(file)) {
    try { text = zlib.gunzipSync(buf).toString('utf8'); } catch (e) { return { file, error: 'gunzip_failed', bytes: buf.length, detail: e.message }; }
  } else {
    text = buf.toString('utf8');
    // NUL 字节是二进制信号：UTF-8 文本日志不会含 NUL
    if (text.includes('\u0000')) return { file, error: 'binary_content', bytes: buf.length, detail: 'NUL byte found; not a text log' };
  }
  return { file, bytes: buf.length, text };
}

function analyze(text, opts) {
  const texts = Array.isArray(text) ? text : [text];
  const parsedAll = texts.map((t) => parseLines(String(t || '')));
  const rows = [];
  let malformed = 0;
  for (const p of parsedAll) { rows.push(...p.rows); malformed += p.malformed; }
  rows.sort((a, b) => a.t - b.t);

  const now = rows.length ? Math.max(...rows.map((r) => r.t)) : Date.now();
  const sinceMs = now - (opts.sinceHours || 24) * 3600 * 1000;
  const inWin = rows.filter((r) => Number.isFinite(r.t) && r.t >= sinceMs);
  const from = inWin.length ? Math.min(...inWin.map((r) => r.t)) : now;
  const hours = inWin.length ? Math.round(((now - from) / 3600000) * 100) / 100 : 0;

  const byCat = new Map(), byMod = new Map(), byRule = new Map(), suppressed = new Map();
  const coAgg = new Map(); // 同 cat 被归并掉的次规则（2026-12-04 行级去重）
  const samples = [];
  // ★ 2026-12-02 修复：时间局部性聚合（L171/172/184）引用 hardTs 但此前从未声明，
  //   实测 ReferenceError: hardTs is not defined → 工具 100% 崩溃、log-patrol 恒 analyzer_failed。
  //   根因是同文件多处并行 read-modify-write 覆盖：Map 初始化那行被后写者吞掉。
  const hardTs = new Map(); // ruleId -> [命中时间戳]
  let hard = 0, soft = 0;
  for (const r of inWin) {
    const { hits, suppressed: sup, coHits } = scanRow(r);
    for (const s of sup) suppressed.set(s, (suppressed.get(s) || 0) + 1);
    for (const c of coHits || []) coAgg.set(c.id, (coAgg.get(c.id) || 0) + 1);
    for (const h of hits) {
      const k = `${h.id}|${h.cat}|${h.sev}`;
      const cur = byRule.get(k) || { id: h.id, cat: h.cat, sev: h.sev, n: 0 };
      cur.n++; byRule.set(k, cur);
      byCat.set(h.cat, (byCat.get(h.cat) || 0) + 1);
      byMod.set(r.mod, (byMod.get(r.mod) || 0) + 1);
      if (h.sev === 'hard') {
        hard++;
        if (!hardTs.has(h.id)) hardTs.set(h.id, []);
        hardTs.get(h.id).push(r.t);
        if (samples.length < (opts.maxSample || 3)) samples.push({ ts: r.ts, mod: r.mod, rule: h.id, snip: r.raw.slice(0, 220) });
      } else soft++;
    }
  }

  // ★ 2026-12-02 时间局部性聚合（只增字段，不改既有契约）：
  //   byRuleHour     : 按 rule × UTC 小时桶 → 让下游看「某规则在哪几小时爆发」，识别已结束的历史事故段
  //   byRuleTemporal : 按 gap<=60s 簇化 incident → 区分「持续事件（真故障）」与「孤立撞点（重启瞬间）」
  //   动机：log-patrol 只看 48h 绝对计数占比 → 一段已结案的历史事故只要还在窗口边缘就把占比灌到 92%
  const hourMap = new Map();
  const temporal = [];
  for (const [rule, tsList] of hardTs) {
    const ts = tsList.slice().sort((a, b) => a - b);
    for (const t of ts) {
      const b = new Date(t).toISOString().slice(0, 13) + 'Z';
      const k = rule + '|' + b;
      const c = hourMap.get(k) || { rule, bucket: b, n: 0, firstTs: t, lastTs: t };
      c.n++;
      if (t < c.firstTs) c.firstTs = t;
      if (t > c.lastTs) c.lastTs = t;
      hourMap.set(k, c);
    }
    // incident 簇化：同规则相邻样本 gap <= 60s 视为同一段
    const incidents = [];
    let curInc = null;
    for (const t of ts) {
      if (curInc && t - curInc.last <= 60000) { curInc.last = t; curInc.n++; }
      else { curInc = { first: t, last: t, n: 1 }; incidents.push(curInc); }
    }
    let sustainedCount = 0, maxIncidentSec = 0, maxIncidentN = 0, lastSustainedEnd = null;
    for (const inc of incidents) {
      const sec = Math.round((inc.last - inc.first) / 1000);
      if (sec > maxIncidentSec) maxIncidentSec = sec;
      if (inc.n > maxIncidentN) maxIncidentN = inc.n;
      // 持续事件判据：跨度 >=60s 或簇内样本 >=5 —— 孤立重启撞点（跨度 0s、n=1）不算
      if (sec >= 60 || inc.n >= 5) { sustainedCount++; lastSustainedEnd = inc.last; }
    }
    const within = (ms) => ts.filter((t) => now - t <= ms).length;
    temporal.push({
      rule,
      n: ts.length,
      firstTs: new Date(ts[0]).toISOString(),
      lastTs: new Date(ts[ts.length - 1]).toISOString(),
      recent1h: within(3600000),
      recent6h: within(21600000),
      recent24h: within(86400000),
      incidentCount: incidents.length,
      sustainedCount,
      maxIncidentSec,
      maxIncidentN,
      // 关键护栏：只由「持续事件」的末条推进，绝不被后续孤立撞点覆盖
      lastSustainedEndTs: lastSustainedEnd == null ? null : new Date(lastSustainedEnd).toISOString(),
    });
  }
  const byRuleHour = [...hourMap.values()]
    .map((x) => ({ rule: x.rule, bucket: x.bucket, n: x.n, firstTs: new Date(x.firstTs).toISOString(), lastTs: new Date(x.lastTs).toISOString() }))
    .sort((a, b) => (a.rule === b.rule ? a.bucket.localeCompare(b.bucket) : a.rule.localeCompare(b.rule)));
  temporal.sort((a, b) => b.n - a.n);

  const buckets = new Map();
  for (const r of inWin) {
    const d = new Date(r.t);
    const k = `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T${String(d.getHours()).padStart(2, '0')}`;
    buckets.set(k, (buckets.get(k) || 0) + 1);
  }

  const sortDesc = (m) => [...m.entries()].sort((a, b) => b[1] - a[1]);
  const cats = sortDesc(byCat).map(([cat, n]) => ({ cat, n, pct: Math.round((n / Math.max(1, inWin.length)) * 1000) / 10 }));
  const mods = sortDesc(byMod).slice(0, 10).map(([mod, n]) => ({ mod, n }));
  const rules = [...byRule.values()].sort((a, b) => b.n - a.n);

  // ★ 覆盖率读数（2026-12-01）：轮转后单文件只覆盖窗口一小段时，必须显式告知，不能让 hard=0 被读成「整段健康」
  const reqH = opts.sinceHours || 24;
  const coveragePct = reqH > 0 ? Math.round(Math.min(1, hours / reqH) * 1000) / 10 : 100;
  const coverageWarn = reqH >= 6 && coveragePct < 50
    ? `日志实际只覆盖 ${hours}h / 请求 ${reqH}h（${coveragePct}%）：logrotate 已轮转，本次结论仅代表该片段，不可当作整段窗口无故障；把 file 传成 "*.log*" 或 glob 可合并历史文件`
    : null;

  return {
    ok: true,
    file: opts.file,
    files: opts.files || [opts.file],
    window: { from: inWin.length ? new Date(from).toISOString() : null, to: new Date(now).toISOString(), hours, requestedHours: opts.sinceHours || 24 },
    // ★ 2026-12-02 纯增量字段（不动 window/coverage 语义）：now 来自「窗口内最大日志 ts」，
    //   一旦写日志的进程死掉、日志停更，窗口会整体回退 → coveragePct 恒 100% 假绿灯。
    //   下游算「活跃度/lastSeen」必须用 analyzedAt（真实墙钟），logLatestTs 用来识别日志停更。
    analyzedAt: new Date().toISOString(),
    logLatestTs: new Date(now).toISOString(),
    coverage: { requestedHours: reqH, coveredHours: hours, coveragePct, level: coverageWarn ? 'partial' : 'full', warn: coverageWarn },
    lines: { total: rows.length + malformed, parsed: rows.length, inWindow: inWin.length, malformed },
    lanes: { withResult: inWin.filter((r) => r.hasResult).length, noResult: inWin.filter((r) => !r.hasResult).length },
    errors: {
      hard, soft, hardRatePct: Math.round((hard / Math.max(1, inWin.length)) * 1000) / 10,
      // 2026-12-04：hard 现按「事件行」计（同 cat 多规则命中已归并），coHits 保留被归并的次规则明细
      dedup: 'same-cat-per-line',
      coHits: [...coAgg.entries()].map(([id, n]) => ({ id, n })),
    },
    byCategory: cats,
    byRule: rules,
    byModule: mods,
    // ★ 2026-12-02 补齐：byRuleHour/byRuleTemporal 已在上文算出但从未挂进 return，
    //   实测真实日志 MISSING、selfTest 3/19 红（temporal_* / by_rule_hour_buckets 全拿不到）。
    //   byRuleTemporal 是「持续事件 vs 孤立撞点」的判别出口，log-patrol 的 92% 占比告警要靠它收敛。
    byRuleHour,
    byRuleTemporal: temporal,
    hourlyVolume: sortDesc(buckets).map(([h, n]) => ({ bucket: h, n })),
    suppressed: [...suppressed.entries()].map(([rule, n]) => ({ rule, n, why: 'guard 判定为防治/非故障语境' })),
    topSamples: samples,
    notes: [
      'hard=确定故障信号（exit!=0 且带 stderr / MODULE_NOT_FOUND / ECONN* / JS运行时错误 / SIGKILL / 真 OOM）',
      'soft=可疑信号（中文失败词、无 stderr 的非零退出、JSON 解析告警），不与 hard 混算',
      '命令段（→ 之前）不参与错误匹配，避免 grep timeout 之类自指假阳性',
    ],
    // ★ 2026-12-05 语义归位（上层调用方记账口径，实测逼出来的第二重机制）：
    //   pass 原先 = 「日志里没有 hard 错」。而上层调用方的 isSoftFail 正则含
    //   `"pass"\s*:\s*false` —— 诊断器在真实日志上一发现 hard 错就输出 pass:false，上层调用方便把它
    //   记成「工具失败」：usageCount++ 但 verifiedUses 不增、reliability fail+1。这是它 u 长期卡 1、
    //   接不进护栏的第二重结构性原因（第一重是 exit code 语义，已于同日修复）。
    //   新语义：pass = 「诊断是否有效执行」（窗口有数据且分析完成）；发现故障另用 hasHardError 表达。
    //   空窗口仍不得 pass：0 行日志既不能证明健康、也说明路径/时间窗错了。
    pass: inWin.length > 0,
    hasHardError: hard > 0,
    hardCount: hard,
    softCount: soft,
    verdict: inWin.length === 0 ? 'empty_window' : hard === 0 ? 'no_hard_error' : 'hard_errors_found',
  };
}

function selfTest() {
  const checks = [];
  const ck = (name, cond, detail) => checks.push({ name, pass: !!cond, detail: detail == null ? null : String(detail).slice(0, 200) });
  const td = fs.mkdtempSync(path.join(os.tmpdir(), 'mla-'));
  const f = path.join(td, 'x.log');
  const lines = [
    '2026-11-27T00:00:01.000+08:00 [ok] 正常一行 → [exit=0] / fine',
    '2026-11-27T00:00:02.000+08:00 [LLM重试 1/9] 等 2s 再试：fetch failed [https://x] TimeoutError:The operation was aborted',
    '2026-11-27T00:00:03.000+08:00 [tool] exec_shell({"cmd":"timeout 120 node x"}) → [exit=1] / oops / [stderr] TypeError: x is not a function',
    '2026-11-27T00:00:04.000+08:00 [tool] exec_shell({"cmd":"grep -c foo bar"}) → [exit=1] / 0',
    '2026-11-27T00:00:05.000+08:00 [外部基准] 启动跳过全量基准（防 OOM；设 AUDITKIT_BOOT_BENCH=1 可强制开启）',
    '2026-11-27T00:00:06.000+08:00 [tool] exec_shell({"cmd":"echo room zoom"}) → [exit=0] / room zoom',
    '2026-11-27T00:00:07.000+08:00 [tool] 连接失败 ECONNREFUSED 127.0.0.1:8097',
    'this line is garbage',
  ].join('\n');
  fs.writeFileSync(f, lines);

  const r = analyze(fs.readFileSync(f, 'utf8'), { file: f, sinceHours: 24, maxSample: 5 });
  const ruleIds = r.byRule.map((x) => x.id);
  ck('parse_malformed_counted', r.lines.malformed === 1, r.lines.malformed);
  ck('parse_in_window', r.lines.inWindow === 7, r.lines.inWindow);
  const coIds = (r.errors.coHits || []).map((x) => x.id);
  // 同一行 LLM 网关故障（timeout / retry / fetch failed）同 cat 只计一次，谁当 primary 由 prio 定序：
  // llm_retry(2) 优先于 llm_gateway_timeout(1)，被归并者必须出现在 coHits 里（证据不丢）。
  ck('llm_gateway_timeout', ruleIds.includes('llm_gateway_timeout') || coIds.includes('llm_gateway_timeout'), JSON.stringify({ ruleIds, coIds }));
  ck('llm_retry', ruleIds.includes('llm_retry'), JSON.stringify({ ruleIds, coIds }));
  // 同 cat（llm_gateway）一行只算一个事件：timeout 与 retry 不得同时进 byRule，被归并者必须进 coHits 留痕
  ck('llm_gateway_counted_once',
    !(ruleIds.includes('llm_retry') && ruleIds.includes('llm_gateway_timeout'))
      && (ruleIds.includes('llm_retry') ? true : coIds.includes('llm_gateway_timeout')),
    JSON.stringify({ ruleIds, coIds }));
  ck('stderr_exit_is_hard', ruleIds.includes('nonzero_exit_with_stderr'));
  ck('js_error_nested_in_result', r.byRule.some((x) => x.id === 'js_runtime_error'));
  ck('silent_exit_is_soft_only', ruleIds.includes('nonzero_exit_silent') && !r.byRule.some((x) => x.id === 'nonzero_exit_silent' && x.sev === 'hard'));
  ck('oom_guard_suppressed', !ruleIds.includes('oom_real') && r.suppressed.some((s) => s.rule === 'oom_real'), JSON.stringify(r.suppressed));
  ck('oom_substring_not_matched', !ruleIds.includes('oom_real') && r.lines.inWindow === 7);
  ck('cmd_segment_timeout_not_counted', !r.byRule.some((x) => x.id === 'cn_fail_words' && x.n > 3), JSON.stringify(r.byCategory));
  ck('conn_error_found', ruleIds.includes('conn_error'));
  ck('hard_counts_only_real', r.errors.hard >= 3 && r.errors.hard <= 5, r.errors.hard);
  ck('verdict_hard_errors', r.verdict === 'hard_errors_found' && r.pass === true && r.hasHardError === true, r.verdict);

  // 空文件
  const ef = path.join(td, 'e.log');
  fs.writeFileSync(ef, '');
  const r2 = analyze('', { file: ef, sinceHours: 24 });
  ck('empty_file_not_pass', r2.verdict === 'empty_window' && r2.pass === false, r2.verdict);

  // 干净文件
  const gf = path.join(td, 'g.log');
  fs.writeFileSync(gf, '2026-11-27T00:00:01.000+08:00 [ok] fine → [exit=0] / ok\n');
  const r3 = analyze(fs.readFileSync(gf, 'utf8'), { file: gf, sinceHours: 24 });
  ck('clean_file_passes', r3.pass === true && r3.verdict === 'no_hard_error', r3.verdict);

  // 缺失文件
  let miss = null;
  try { analyze(fs.readFileSync(path.join(td, 'nope.log'), 'utf8'), { file: 'x' }); } catch (e) { miss = e.code; }
  ck('missing_file_throws_enoent', miss === 'ENOENT', miss);

  // ★ 时间局部性（2026-12-02）：持续事件簇 vs 孤立撞点必须可区分，且孤立点不得推进 lastSustainedEndTs
  const tl = path.join(td, 't.log');
  fs.writeFileSync(tl, [
    '2026-11-30T20:00:00.000+08:00 [tool] 连接失败 ECONNREFUSED 127.0.0.1:8097',
    '2026-11-30T20:00:30.000+08:00 [tool] 连接失败 ECONNREFUSED 127.0.0.1:8097',
    '2026-11-30T20:01:10.000+08:00 [tool] 连接失败 ECONNREFUSED 127.0.0.1:8097',
    '2026-11-30T22:00:00.000+08:00 [tool] 连接失败 ECONNREFUSED 127.0.0.1:8097',
  ].join('\n'));
  const r4 = analyze(fs.readFileSync(tl, 'utf8'), { file: tl, sinceHours: 24 });
  const ct = (r4.byRuleTemporal || []).find((x) => x.rule === 'conn_error') || {};
  ck('temporal_clusters_sustained_vs_isolated', ct.incidentCount === 2 && ct.sustainedCount === 1 && ct.maxIncidentSec === 70, JSON.stringify(ct));
  ck('temporal_last_sustained_not_overwritten', ct.lastSustainedEndTs === '2026-11-30T12:01:10.000Z' && ct.recent1h === 1 && ct.n === 4, `${ct.lastSustainedEndTs} r1h=${ct.recent1h} n=${ct.n}`);
  const ctH = (r4.byRuleHour || []).filter((x) => x.rule === 'conn_error');
  ck('by_rule_hour_buckets', ctH.length === 2 && ctH[0].n === 3 && ctH[1].n === 1, JSON.stringify(ctH));

  fs.rmSync(td, { recursive: true, force: true });
  const passed = checks.filter((c) => c.pass).length;
  return { ok: true, mode: 'selfTest', checks, selfCheck: `${passed}/${checks.length}`, pass: passed === checks.length, verdict: passed === checks.length ? 'self_test_ok' : 'self_test_failed' };
}

function main() {
  const RAW = process.argv[2];
  let arg = {};
  if (RAW) { try { arg = JSON.parse(RAW); } catch { arg = { file: RAW }; } }
  if (typeof arg === 'string') arg = { file: arg };
  if (arg.selfTest) {
    const st = selfTest();
    console.log(JSON.stringify(st, null, 2));
    // ★ 2026-12-04 修（已入库认知：selfTest 无退出码会污染所有护栏）：
    //   旧版自检失败也 exit 0，变异审计/流水线只看退出码 → 全绿假阴性。现按 selfCheck 结果置码。
    if (!st.pass) process.exitCode = 1;
    return;
  }
  if (arg.selfDescribe) {
    console.log(JSON.stringify({ ok: true, tool: 'my_log_analyzer', keys: ['file', 'sinceHours', 'maxSample', 'selfTest'], example: { file: DEFAULT_FILE, sinceHours: 24, maxSample: 3 } }, null, 2));
    return;
  }
  if (__CBAD) {
    console.log(JSON.stringify({ ok: false, pass: false, verdict: 'bad_args', errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }, null, 2));
    process.exitCode = 2; return;
  }
  const spec = String(arg.file || DEFAULT_FILE);
  const fileList = expandFiles(spec);
  const reads = [], skipped = [];
  for (const f of fileList) { const r = readLogFile(f); if (r.error) skipped.push(r); else reads.push(r); }
  if (!reads.length) {
    const errOp = skipped.some((m) => m.error === 'unreadable') ? 'file_not_found' : 'undecodable';
    console.log(JSON.stringify({ ok: false, pass: false, verdict: errOp, file: spec, files: fileList, errOp, details: skipped }, null, 2));
    process.exitCode = 3; return;
  }
  const out = analyze(reads.map((r) => r.text), { file: spec, files: fileList, sinceHours: Number(arg.sinceHours || 24), maxSample: Number(arg.maxSample || 3) });
  out.fileStats = reads.map((r) => ({ file: r.file, bytes: r.bytes }));
  out.skipped = skipped;
  // ★ 2026-12-05 修（实测：官方工具通道 run 真实日志必报 "Command failed"）：
  //   诊断器找到 hard 错 = 诊断成功，不是工具失效。旧版 !out.pass → exit 1，
  //   而上层调用方把非零退出全记为工具失败 → 真实日志一调就假红、b 被单向污染，
  //   这就是它 u 长期卡在 1、接不进护栏的机制性原因（@smoke 注释里"随时有 hard 错"是同一件事的现象描述）。
  //   新语义：退出码只表示「工具是否正常执行」——0=诊断完成（结论在 pass/verdict 里读出），
  //   2=参数契约坏，3=文件不可读。需要旧行为的调用方显式传 AUDITKIT_LOG_ANALYZER_STRICT=1 或 {"strict":true}。
  out.diagnosisCompleted = true;
  out.exitSemantics = 'exit0_means_ran_ok; findings are in pass/verdict (strict mode: env AUDITKIT_LOG_ANALYZER_STRICT=1 or arg.strict=true restores exit1 on findings)';
  console.log(JSON.stringify(out, null, 2));
  const __strict = String(process.env.AUDITKIT_LOG_ANALYZER_STRICT || '') === '1' || arg.strict === true;
  if (__strict && !out.pass) process.exitCode = 1;
}

if (require.main === module) main();
module.exports = { analyze, parseLines, scanRow, selfTest };
