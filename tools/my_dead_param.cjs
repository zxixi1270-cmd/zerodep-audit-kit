#!/usr/bin/env node
'use strict';
/**
 * exp-deadparam-scan.cjs — 扫描任意目录下 .cjs/.mjs/.js，找出「从 argv 解构却从未参与计算」的死参数
 * 背景：exp-canary-detector.cjs 的 decoyMode 是死参数，两臂对照实际跑同一路径 → 假对照。
 * 本脚本量化污染面：多少脚本、多少参数、多少脚本的对照臂完全由死参数驱动（= 假对照高风险）。
 *
 * 用法：node exp-deadparam-scan.cjs '{"dir":"...","top":20,"minArgs":2}'
 * 契约：{"dir":"<绝对目录>","top":N,"minArgs":2,"write":false,"json":true}
 *   write=false → 不写 <dir>/.work/deadparam-scan.json（只读目录/扫自身防污染时用）
 *   json=true   → 只输出单行 JSON（供 *.props.cjs 的 ctx.invoke 解析；基准 @smoke 用文本模式）
 */
// @smoke: {"dir":"./fixtures/sample","top":5,"write":false,"selfTest":true}
const fs = require('node:fs');
const path = require('node:path');

const arg = (() => { try { return JSON.parse(process.argv[2] || '{}'); } catch { return { query: process.argv[2] || '' }; } })();
// 契约：{"dir":"<目录>","top":N,"minArgs":2}；无参时 query 若为绝对路径（以 / 开头）则当作目标目录
const DIR = String(arg.dir || (String(arg.query || '').startsWith('/') ? arg.query : '') || './fixtures/playground');
const TOP = Number(arg.top || 20);
const MIN_ARGS = Number(arg.minArgs || 2);

/** 剥掉注释（块注释 + 整行行注释），等长替换为空格以保留偏移。
 *  ⚠️ 不剥字符串字面量：v1 用字符状态机统一剥，遇到正则字面量里的引号（如 /['"]/g）会把状态带偏，
 *  导致后续整段真实代码被当字符串吞掉（实测 QUERY 从 5 次掉到 1 次、codeLen/rawLen 恒 1.000 却内容全丢）。
 *  字符串内的 `arg.x` 噪声概率极低，误算方向只是"少报死参"，安全侧。 */
function stripNoise(src) {
  const noBlock = String(src).replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
  return noBlock.split('\n').map((line) => {
    const whole = line.replace(/^[ \t]*\/\/.*$/, (m) => ' '.repeat(m.length));
    if (whole !== line) return whole;
    const idx = trailingCommentAt(whole);
    return idx < 0 ? whole : whole.slice(0, idx) + ' '.repeat(whole.length - idx);
  }).join('\n');
}

/** 行尾注释的 `//` 位置（找不到返回 -1）。
 *  ★ 2026-12-05：原来只剥「整行注释」，`const x = new Set(); // 有 arg.k 直接访问` 这种行尾注释
 *  会残留 → 凭空造出 key `k` 并报死参（本工具扫自己时报 1 个假死参，实测就是这行）。
 *  三条排除：#1 前面必须是分隔符（顺带排掉 http:// 这类协议前缀）；#2 前缀引号数为奇数=在字符串里；
 *  #3 只在同行内判定，不跨行维护状态机（v1 的跨行状态机被正则字面量里的引号带偏，整段代码被吞）。 */
function trailingCommentAt(s) {
  for (let i = 0; i < s.length - 1; i++) {
    if (s[i] !== '/' || s[i + 1] !== '/') continue;
    const pre = s.slice(0, i);
    if (!/[;)\]},"'`\s]$/.test(pre)) continue;
    const q = (pre.match(/(?<!\\)["'`]/g) || []).length;
    if (q % 2 === 1) continue;
    return i;
  }
  return -1;
}

/** 取 idx 所在的语句片段（以 ; { } 换行为粗边界） */
function statementAt(code, idx) {
  let a = idx;
  while (a > 0 && !/[;{}\n]/.test(code[a - 1])) a--;
  let b = idx;
  while (b < code.length && !/[;{}\n]/.test(code[b])) b++;
  return code.slice(a, b);
}
/** 统计标识符在全文中的出现次数 */
function countIdent(code, name) {
  const re = new RegExp('(?<![\\w$.])' + name.replace(/\$/g, '\\$') + '(?![\\w$])', 'g');
  let n = 0;
  while (re.exec(code)) n++;
  return n;
}
/**
 * 判定一个 key 是否 DEAD。
 * 规则（比"出现次数<=1"严谨，后者会把 `const q=String(arg.query||'')` 后的真使用误判）：
 *   - 出现 >=2 次 → LIVE
 *   - 出现 1 次 → 看它所在语句：
 *       a) `const V = ...arg.k...` → V 在全文出现 >1 次即 LIVE（值经 V 流入计算）
 *       b) 语句里含函数调用（非赋值语句）→ LIVE（直接传参）
 *       c) 否则 DEAD
 */
function classifyKey(code, key, objVars) {
  let occ = [];
  for (const v of objVars) {
    const re = new RegExp('\\b' + v + '\\.' + key + '\\b', 'g');
    let m;
    while ((m = re.exec(code))) occ.push(m.index);
  }
  if (occ.length === 0) return { uses: 0, dead: true, why: 'absent' };
  if (occ.length >= 2) return { uses: occ.length, dead: false, why: 'multi' };
  const stmt = statementAt(code, occ[0]);
  // (A0) 对象字面量字段直传必须排在 assign-bind 之前。
  //   实测 `const r = audit(root, { depth: arg.depth })`：先命中 assign 时容器 r 只出现 1 次 → 误判 DEAD，
  //   而这正是我 9/9 误报的同族形态（值明明经对象字段进了调用）。
  const [sa] = stmtBounds(code, occ[0]);
  if (new RegExp('\\b' + key.replace(/\$/g, '\\$') + '\\s*:').test(code.slice(sa, occ[0]))) {
    return { uses: 1, dead: false, why: 'obj-field-pass' };
  }
  const assign = stmt.match(/^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=(?!=)/);
  if (assign) {
    const V = assign[1];
    const n = countIdent(code, V);
    return { uses: 1, dead: n <= 1, why: `bind:${V}(x${n})` };
  }
  if (/[A-Za-z_$][\w$]*\s*\(/.test(stmt)) return { uses: 1, dead: false, why: 'passthrough-call' };
  // (A) 对象字面量同键透传：`const opts = { k: arg.k === true }` → 容器变量被下游读取即 LIVE。
  //     实测 v1 漏此形态，把我自己 5 个 my_* 工具的 9 个真参数（insecure/proxy/depth/sni/intoNodeModules…）全判成死参（误报率 9/9）。
  if (new RegExp('\\b' + key.replace(/\$/g, '\\$') + '\\s*:').test(stmt)) {
    const head = code.slice(Math.max(0, occ[0] - 800), occ[0]);
    const cm = head.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{[^{}]*$/);
    if (cm) {
      const n = countIdent(code, cm[1]);
      if (n >= 2) return { uses: 1, dead: false, why: `obj-literal:${cm[1]}(x${n})` };
    }
  }
  // (C) 函数实参内联对象：`r = audit(root, { k: arg.k })` → 值直接进入被调函数（无 const 容器可追）
  {
    const head = code.slice(Math.max(0, occ[0] - 500), occ[0]);
    if (/[A-Za-z_$][\w$]*\s*\(\s*[^()};]*$/.test(head)) return { uses: 1, dead: false, why: 'call-arg-literal' };
  }
  // (B) 三元/逻辑分支取值：arg.k 是表达式的可选分支（如 a!=null?a:arg.k），值仍流入计算
  if (/\?/.test(stmt) || /\|\||&&/.test(stmt)) return { uses: 1, dead: false, why: 'expr-branch' };
  return { uses: 1, dead: true, why: 'single-ref' };
}

/** 语句边界 [start,end)（以 ; { } 换行为粗边界） */
function stmtBounds(code, idx) {
  let a = idx;
  while (a > 0 && !/[;{}\n]/.test(code[a - 1])) a--;
  let b = idx;
  while (b < code.length && !/[;{}\n]/.test(code[b])) b++;
  return [a, b];
}

// 假对照风险：脚本里存在「模式/变体类」参数为死参
const MODE_RE = /^(mode|decoyMode|variant|arm|branch|strategy|policy|config|kind|type|switch|flag|enable.*|use[A-Z].*)$/;

/**
 * 核心分析：源码字符串 → {hasObjVar,totalKeys,dead,deadMode,liveN}
 * ★ 2026-12-05 抽成纯函数，是为了让「性质契约」断言的就是扫描主循环用的同一份实现——
 *   契约里另写一份判定逻辑等于自证（测的是副本，副本错了照样绿）。
 */
function analyzeSource(src) {
  const code = stripNoise(src);
  const objVars = new Set();
  if (/\barg\s*=/.test(code)) objVars.add('arg');
  if (/\braw\s*=/.test(code) && /JSON\.parse\(\s*raw\b/.test(code)) objVars.add('raw');
  if (/\brawArg\s*=/.test(code)) objVars.add('rawArg');
  const keys = new Map();
  const alias = new Map();  // 解构键 → 本地变量名（含重命名）
  const direct = new Set(); // 有 arg.k 直接访问的键
  if (!objVars.size) return { hasObjVar: false, totalKeys: 0, dead: [], deadMode: [], liveN: 0 };
  for (const v of objVars) {
    const re = new RegExp('\\b' + v + '\\.([A-Za-z_$][\\w$]*)', 'g');
    let m;
    while ((m = re.exec(code))) { keys.set(m[1], null); direct.add(m[1]); }
  }
  // 别名解构：`const { a, b: c, d = 1 } = arg` → a / b(→c) / d
  // v1/v2 只认 `arg.k` 形态，这种写法里一个 arg.k 都不出现 → 藏在解构里的死参 100% 漏报。
  for (const v of objVars) {
    const dRe = new RegExp('\\{[^{}]*\\}\\s*=\\s*' + v + '\\b', 'g');
    let dm;
    while ((dm = dRe.exec(code))) {
      const inner = dm[0].slice(1, dm[0].indexOf('}'));
      for (const part of inner.split(',')) {
        const t = part.trim().replace(/^\.\.\.\s*/, '');
        if (!t) continue;
        const mm = t.match(/^([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?/);
        if (!mm) continue;
        keys.set(mm[1], null);
        if (!alias.has(mm[1])) alias.set(mm[1], mm[2] || mm[1]);
      }
    }
  }
  for (const k of [...keys.keys()]) {
    if (direct.has(k)) { keys.set(k, classifyKey(code, k, objVars)); continue; }
    // 解构键：本地变量在绑定处出现 1 次；全文仍只有 1 次 = 绑定后再没被读过 → 死参
    const local = alias.get(k) || k;
    const n = countIdent(code, local);
    keys.set(k, { uses: n, dead: n <= 1, why: `destructure:${local}(x${n})` });
  }
  const dead = [];
  for (const [k, v] of keys) if (v.dead) dead.push(k);
  return {
    hasObjVar: true,
    totalKeys: keys.size,
    dead,
    deadMode: dead.filter(k => MODE_RE.test(k)),
    liveN: [...keys.values()].filter(v => !v.dead).length,
  };
}

/**
 * 性质契约（property smoke）：正例「必须检出故意埋的死参数」+ 负例「必须不把真使用误报成死参」成对存在。
 * 起因：v1 曾把自己 5 个 my_* 工具里 9 个真参数全判成死参（误报 9/9），我却当成真实结果上报。
 * 单边通过不算过 —— 只有正例和负例同时绿，才说明判定器有分辨力而不是恒真/恒假。
 */
const PROP_CASES = [
  // ---- 正例：故意死参数必须被检出 ----
  { id: 'P1_bind_dead_mode', want: ['decoyMode'], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst DECOY = String(arg.decoyMode||'card');\nconsole.log('done');\n" },
  { id: 'P2_destructure_dead', want: ['dryRun'], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst { dryRun } = arg;\nconsole.log('x');\n" },
  { id: 'P3_single_ref_dead', want: ['pad'], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst s = String(arg.pad);\n" },
  { id: 'P4_regex_quote_no_swallow', want: ['decoyMode'], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst clean = s.replace(/['\"]/g, '');\nconst D = String(arg.decoyMode||'card');\nuse(clean);\n" },
  // ---- 负例：真在使用（别名解构 / 字段级 / 调用实参 / 分支取值 / 多次引用 / 字符串噪声）不得误报 ----
  { id: 'N1_destructure_used', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst { insecure = false } = arg;\nfetch(u, { insecure });\n" },
  { id: 'N2_destructure_rename', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst { depth: d = 3 } = arg;\nwalk(root, d);\n" },
  { id: 'N3_obj_field_pass', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst cfg = { intoNodeModules: arg.intoNodeModules === true };\nrun(cfg);\n" },
  { id: 'N4_call_arg_literal', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst r = audit(root, { depth: arg.depth });\n" },
  { id: 'N5_expr_branch', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nconst mode = process.env.MODE || arg.mode;\nuse(mode);\n" },
  { id: 'N6_multi_ref', want: [], src: "const arg = JSON.parse(process.argv[2]||'{}');\nif (arg.verbose) { console.log(String(arg.verbose)); }\n" },
  // N7 只验证「字符串里的 arg.mode 不产生幽灵键」→ 允许 totalKeys=0
  { id: 'N7_string_noise', want: [], allowZeroKeys: true, src: "const arg = JSON.parse(process.argv[2]||'{}');\nconsole.log('arg.mode is ignored');\n" },
];

function runProps() {
  const failures = [];
  const rows = [];
  for (const c of PROP_CASES) {
    const r = analyzeSource(c.src);
    const missing = c.want.filter(k => !r.dead.includes(k));  // 正例漏检
    const loud = r.dead.filter(k => !c.want.includes(k));     // 负例误报
    const noKeys = !c.allowZeroKeys && r.totalKeys === 0;     // 压根没扫到键 → 不能算「没错报」
    const ok = missing.length === 0 && loud.length === 0 && !noKeys;
    rows.push({ id: c.id, ok, dead: r.dead, want: c.want, missing, loud, totalKeys: r.totalKeys });
    if (!ok) failures.push(`${c.id}: missing=${JSON.stringify(missing)} falsePositive=${JSON.stringify(loud)} totalKeys=${r.totalKeys}`);
  }
  return { ok: failures.length === 0, cases: PROP_CASES.length, passed: PROP_CASES.length - failures.length, failures, rows };
}

const GLOB_RE = arg.glob ? new RegExp(String(arg.glob)) : /\.(cjs|mjs|js)$/i;
let files = [];
try {
  files = fs.readdirSync(DIR).filter(f => GLOB_RE.test(f) && !/^(node_modules|\.work|\.git)$/.test(f)).sort();
} catch (e) {
  // 目标目录不存在/不可读：原实现直接抛 ENOENT 栈（实测 exit≠0 且 stdout 无 JSON），
  // 对静态扫描工具是「没干活」而非「扫描成功」——必须显式失败，绝不静默当 0 死参。
  const code = (e && e.code) || 'UNKNOWN';
  if (arg.json) console.log(JSON.stringify({ ts: Date.now(), dir: DIR, ok: false, scanCompleted: false, error: 'dir_unreadable', code }));
  else console.log(`目录不可读：${DIR}（${code}）`);
  process.exit(3);
}
const rows = [];
let scanned = 0, withArgv = 0, deadTotal = 0;
const allDeadKeys = new Map();

for (const f of files) {
  const abs = path.join(DIR, f);
  let src;
  try { src = fs.readFileSync(abs, 'utf8'); } catch { continue; }
  scanned++;
  if (!/argv\[2\]/.test(src)) continue;
  withArgv++;
  const a = analyzeSource(src);
  if (!a.hasObjVar) continue;
  for (const k of a.dead) allDeadKeys.set(k, (allDeadKeys.get(k) || 0) + 1);
  deadTotal += a.dead.length;
  rows.push({
    file: f, bytes: src.length, totalKeys: a.totalKeys,
    dead: a.dead, deadN: a.dead.length,
    deadMode: a.deadMode,
    liveN: a.liveN,
  });
}

rows.sort((a, b) => b.deadN - a.deadN);
const multi = rows.filter(r => r.totalKeys >= MIN_ARGS);
const fraudRisk = multi.filter(r => r.deadMode.length > 0);

const pct = (a, b) => b ? +(a / b * 100).toFixed(2) : 0;
// 性质契约在构造结果前先跑一次：既作 smoke 判据，也把明细落进 JSON（上游调度器认 selfCheck.failures）
const prop = arg.selfTest ? runProps() : null;
const res = {
  ts: Date.now(),
  ...(prop ? {
    selfCheck: { failures: prop.failures, cases: prop.cases, passed: prop.passed },
    propsOk: prop.ok,
    smokeProperties: prop.rows.map(r => ({ id: r.id, ok: r.ok, dead: r.dead, want: r.want })),
  } : {}),
  dir: DIR,
  scanned, withArgv,
  scriptsWithDead: rows.filter(r => r.deadN > 0).length,
  deadParamTotal: deadTotal,
  pctScriptsWithDead: pct(rows.filter(r => r.deadN > 0).length, withArgv),
  pctScriptsAllDead: pct(multi.filter(r => r.liveN === 0).length, multi.length),
  scriptsAllParamsDead: multi.filter(r => r.liveN === 0).length,
  scriptsMultiArg: multi.length,
  fraudRiskN: fraudRisk.length,
  fraudRisk: fraudRisk.slice(0, TOP).map(r => ({ file: r.file, deadMode: r.deadMode, totalKeys: r.totalKeys })),
  topDeadKeys: [...allDeadKeys.entries()].sort((a, b) => b[1] - a[1]).slice(0, TOP),
  top: rows.filter(r => r.deadN > 0).slice(0, TOP).map(r => ({ file: r.file, deadN: r.deadN, dead: r.dead.slice(0, 8), liveN: r.liveN })),
  note: 'uses<=1 记为死参（解构处的那 1 次引用之外再无参与）；MODE_RE 命中者 = 对照臂被死参驱动的高风险假对照',
};
// 落盘仅在工作目录可写时进行，绝不因写盘失败中断扫描（my_dead_param 可扫任意目录）
if (arg.write !== false) {
  try {
    const wd = path.join(DIR, '.work');
    fs.mkdirSync(wd, { recursive: true });
    fs.writeFileSync(path.join(wd, 'deadparam-scan.json'), JSON.stringify(res, null, 2));
  } catch (e) { /* 只读/无权限目录：忽略，仍输出到 stdout */ }
}

if (arg.json) {
  // 供 *.props.cjs 的 ctx.invoke 解析（parseToolStdout 只认可 JSON.parse 的行）。
  // 用 ok/scanCompleted 表达「诊断是否有效执行」，故障本体走 hasDeadParams/deadParamTotal，
  // 避免上游调度器或上层把「检出问题」误判为「工具失败」。
  console.log(JSON.stringify({
    ...res,
    ok: prop ? prop.ok : true,
    // props 失败时必须让上游看到 pass=false（上游调度器同时认 ok/pass/selfCheck 三处）
    ...(prop ? { pass: prop.ok } : {}),
    scanCompleted: true,
    hasDeadParams: deadTotal > 0,
  }));
} else {
console.log('=== DEAD PARAM SCAN ===');
console.log(`scanned=${scanned} withArgv=${withArgv} withDead=${res.scriptsWithDead} (${res.pctScriptsWithDead}%) deadTotal=${deadTotal}`);
console.log(`multiArg(=2+) scripts=${multi.length} ALL-DEAD scripts=${res.scriptsAllParamsDead} (${res.pctScriptsAllDead}%)`);
console.log(`fraudRisk(对照臂由死参驱动)=${res.fraudRiskN}`);
if (res.fraudRisk.length) {
  console.log('--- 高风险假对照脚本 ---');
  for (const r of res.fraudRisk) console.log(`  ${r.file}  deadMode=${r.deadMode.join(',')}  keys=${r.totalKeys}`);
}
console.log('--- 最高频死参 ---');
for (const [k, c] of res.topDeadKeys.slice(0, 12)) console.log(`  ${k} x${c}`);
console.log('--- 死参最多的脚本 ---');
for (const r of res.top.slice(0, 12)) console.log(`  ${r.deadN}  ${r.file}  [${r.dead.join(',')}]  live=${r.liveN}`);
}

// ---- 性质契约自检（正例必须检出 + 负例必须不误报；两向同时绿才 ALL_OK）----
if (arg.selfTest) {
  const p = prop || runProps();
  for (const r of p.rows) console.log(`[ST] ${r.id}: dead=${JSON.stringify(r.dead)} want=${JSON.stringify(r.want)} ${r.ok ? 'OK' : 'FAIL'}`);
  console.log(`SELFTEST ${p.passed}/${p.cases} ${p.ok ? 'ALL_OK' : 'FAIL'}`);
  for (const f of p.failures) console.log(`  FAIL ${f}`);
  process.exit(p.ok ? 0 : 1);
}
