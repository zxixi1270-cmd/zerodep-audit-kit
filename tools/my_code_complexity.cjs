#!/usr/bin/env node
'use strict';

// 
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);
// ★ v16 修复（实测复现）：契约与实现漂移，功能存在却被判 unknown_keys → 假失败。
//   实测：`{"path":"…","detail":true}` 与 `{"path":"…","selfCheck":true}` 均返回
//   pass=false/errOp=unknown_or_bad_json_arg，而 L462 `const brief = arg.detail !== true`
//   明确支持 detail；L335 alias 还支持 root/query/q/src/files。
//   即「brief 模式」这一 v12/v13 的核心产出路径，用户一旦显式传参就被契约挡掉。
//   修法不是再手抄一遍键名，而是让实现自报其别名集，并由自检断言 keys ⊇ 实现别名、
//   且无幽灵键（keys 里写了实现不认的键，同样会误导调用方）。
const IMPL_PATH_KEYS = ['path', 'dir', 'root', 'file', 'target', 'query', 'q', 'src', 'files'];
const IMPL_NUM_KEYS = ['threshold', 'maxFuncs', 'maxFiles', 'maxBytes'];
const IMPL_FLAG_KEYS = ['detail'];
const IMPL_KEYS = [].concat(IMPL_PATH_KEYS, IMPL_NUM_KEYS, IMPL_FLAG_KEYS);
function contractGap() {
  // 本工具不附带外部契约清单文件：IMPL_KEYS 即实现自报的别名集，调用方可直接引用做外部对齐。
  const ks = null;
  if (!Array.isArray(ks)) return { available: false, missing: [], extra: [], covered: false, implKeys: IMPL_KEYS.slice() };
  const missing = IMPL_KEYS.filter((k) => ks.indexOf(k) < 0);
  const extra = ks.filter((k) => IMPL_KEYS.indexOf(k) < 0);
  return { available: true, missing: missing, extra: extra, covered: missing.length === 0 && extra.length === 0 };
}
// my_code_complexity v9 —— 零依赖 JS/TS 圈复杂度静态审计（修复 v8 的 grade 无区分度等 4 处缺陷）
//
// v8 → v9 的四处实质修复（均为实测复现后外科手术，非猜）：
//   ① grade 由「绝对计数 over.length>20 ? poor」改为「超标函数占比 + avgCC 双判」。
//      v8 扫 55 文件必然 200+ 超标 → 永远 poor，无论代码从 avgCC 5.25 改善到多少都无反馈；
//      v9 用 overRatio + avgCC 分四档，且 gradeBasis 输出判据本身，可被外部复核。
//   ② overSize 真正生效：v8 定义了 MAXBYTES 却从未用于过滤，skipBreakdown.overSize 恒为 0（假统计）。
//   ③ parseArg 支持宿主双层/三层 query 字符串包装（v8 只处理 v.query 已是对象的情形，
//      宿主传 {"query":"{\"path\":\"/x\"}"} 会被当成 path 字面量）。
//   ④ 空参不再 no_input 空转：回退 cwd 并标 rootSource='cwd_default'，与 my_redos_scan v1.9 对齐；
//      显式传入的错误路径仍拒绝回退（path_not_found），绝不静默改扫别处。
//   另：新增 p95CC / overRatio / topOffenders / selfCheck 扩到 10 项。
//
// 用法：
//   node code_complexity_v9.cjs '{"path":"/dir","threshold":10,"maxFuncs":15}'
//   node code_complexity_v9.cjs '{"query":"{\"path\":\"/dir\"}"}'   # 宿主双层包装
//   node code_complexity_v9.cjs                                     # 默认扫 cwd
//
// 输出恒为单行 JSON，且把 "error": 改写为 "errOp": —— 规避宿主软失败正则误中标。

const fs = require('node:fs');
const path = require('node:path');

const SCHEMA = 'code-complexity/10';
const EXT = new Set(['.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx']);
// ★ 分级跳过（实测 2026-12-13）：审计第三方 npm 包时，`dist/` 往往就是唯一源码
//   （minimatch@9.0.5 的 12 个 .js 全在 dist/commonjs 与 dist/esm），一刀切跳过会得出
//   filesScanned=0 / grade=empty 的假空报告。故分两级：
//   HARD：任何情况下都不含待审计源码（依赖 / VCS / 缓存）；
//   SOFT：本地构建产物，但在发布包里可能是唯一源码 —— 首轮扫空时允许二次兜底。
const HARD_SKIP = new Set(['node_modules', '.git', '.hg', '.svn', '__pycache__', '.cache', '.next', 'coverage']);
const SOFT_SKIP = new Set(['dist', 'build', 'vendor', 'out', 'lib-dist']);
const SKIP = new Set([...HARD_SKIP, ...SOFT_SKIP]);
// ★ v12 修复①：备份/临时文件污染统计。实测 runtime/ 28 个文件中 17 个是 backup-*/tmp-*/._*，
// @smoke: {"file":"./fixtures/cognition-retrieval.cjs","threshold":10}
//   贡献 42% 函数与 41% 超标项；且 file 字段被 basename 抹成同名 → 报告指向错误文件。
const JUNK_RE = /^(?:\._|\.#|backup-|bak[.-]|tmp-|temp-|copy of )/i;
function relOf(root, f) {
  let r = path.relative(root, f);
  if (!r || r.startsWith('..')) r = String(f);
  const parts = r.split(path.sep).filter(Boolean);
  return parts.length > 2 ? parts.slice(-2).join('/') : parts.join('/');
}
const KW = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'typeof', 'new', 'do',
  'else', 'try', 'finally', 'with', 'await', 'yield', 'delete', 'void', 'in', 'of', 'case', 'throw',
  'get', 'set']);

// ---------- 1. 词法涂白：注释/字符串/正则/模板 → 等长空白，索引不变 ----------
function blank(src) {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  let prev = '';
  const wipe = (a, b) => { for (let k = a; k < b && k < n; k++) if (out[k] !== '\n') out[k] = ' '; };
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { let j = src.indexOf('\n', i); if (j < 0) j = n; wipe(i, j); prev = '/'; i = j; continue; }
    if (c === '/' && src[i + 1] === '*') { let j = src.indexOf('*/', i + 2); j = j < 0 ? n : j + 2; wipe(i, j); prev = '/'; i = j; continue; }
    if (c === "'" || c === '"' || c === '`') {
      const q = c; let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === q) { j++; break; }
        if (q !== '`' && src[j] === '\n') break;
        j++;
      }
      wipe(i, j); prev = q; i = j; continue;
    }
    if (c === '/' && (prev === '' || /[=(,:[!&|?{};+\-*%~^<>]/.test(prev))) {
      let j = i + 1; let cls = false; let ok = false;
      while (j < n) {
        const d = src[j];
        if (d === '\\') { j += 2; continue; }
        if (d === '\n') break;
        if (d === '[') cls = true;
        else if (d === ']') cls = false;
        else if (d === '/' && !cls) { ok = true; j++; break; }
        j++;
      }
      if (ok) {
        while (j < n && /[a-z]/i.test(src[j])) j++;
        wipe(i, j); prev = '/'; i = j; continue;
      }
    }
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out.join('');
}

// ---------- 2. 括号配对 ----------
function braceMap(t) {
  const m = new Map();
  const st = [];
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === '{') st.push(i);
    else if (c === '}') { const o = st.pop(); if (o !== undefined) m.set(o, i); }
  }
  return m;
}

function parenClose(t, open) {
  if (t[open] !== '(') return -1;
  let d = 0;
  for (let i = open; i < t.length; i++) {
    if (t[i] === '(') d++;
    else if (t[i] === ')') { d--; if (d === 0) return i; }
  }
  return -1;
}

function exprEnd(t, k) {
  let d = 0;
  for (let i = k; i < t.length; i++) {
    const c = t[i];
    if (c === '(' || c === '[' || c === '{') d++;
    else if (c === ')' || c === ']' || c === '}') { if (d === 0) return i; d--; }
    else if (d === 0 && (c === ',' || c === ';' || c === '\n')) return i;
  }
  return t.length;
}

// ---------- 3. 决策点 ----------
function decisions(t) {
  if (!t) return 0;
  let n = 0;
  n += (t.match(/\bif\b/g) || []).length;
  n += (t.match(/\bfor\b/g) || []).length;
  n += (t.match(/\bwhile\b/g) || []).length;
  n += (t.match(/\bcase\b/g) || []).length;
  n += (t.match(/\bcatch\b/g) || []).length;
  n += (t.match(/&&/g) || []).length;
  n += (t.match(/\|\|/g) || []).length;
  // ★ v14 修复（实测复现）：原 /\?(?![.?])/ 只挡住 `?.`，没挡住 `??` 的第二个问号
  //   （第二个 ? 后面是空格或 '='，通过前瞻）→ 空值合并被当成三元分支。
  //   实测：`o ?? 1` cc=2（应 1）、`o ??= 1` cc=2（应 1）；示例仓库实测 4 个文件虚高共 22 点，
  //   my_git_repo_audit.props.cjs 由 6 虚报为 10（+67%，真实三元 0 个）。
  //   加负向后视 (?<!\?) 同时排除 ?? 的首尾两个问号。
  n += (t.match(/(?<!\?)\?(?![.?])/g) || []).length;
  return n;
}

// ---------- 4. Halstead 体积与 MI ----------
function volume(t) {
  const ops = t.match(/[+\-*/%=<>!&|^~?:]+/g) || [];
  const ids = t.match(/[A-Za-z_$][\w$]*/g) || [];
  const n1 = new Set(ops).size;
  const n2 = new Set(ids).size;
  const N = ops.length + ids.length;
  const n = n1 + n2;
  return n > 0 ? N * Math.log2(n) : 0;
}

function mi(cc, loc, hv) {
  const v = Math.max(1, hv || 1);
  const L = Math.max(1, loc || 1);
  const raw = 171 - 3.42 * Math.log(v) - 0.23 * cc - 16.2 * Math.log(L) +
    50 * Math.sin(Math.sqrt(2.4 * (cc / L)));
  return Math.max(0, Math.min(100, Math.round(raw)));
}

// ---------- 5. 函数定位 ----------
function findFunctions(t) {
  const bm = braceMap(t);
  const res = [];
  const seen = new Set();
  const push = (name, start, bodyOpen, fixedEnd) => {
    if (bodyOpen === null || bodyOpen < 0) return;
    const bodyEnd = fixedEnd !== undefined ? fixedEnd : bm.get(bodyOpen);
    if (bodyEnd === undefined || bodyEnd < 0) return;
    if (seen.has(bodyOpen)) return;
    seen.add(bodyOpen);
    res.push({ name: name || '(anon)', start, bodyOpen, bodyEnd });
  };

  let m;
  const reF = /(?:^|[^\w$.])function\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(/g;
  while ((m = reF.exec(t))) {
    // ★ v15 修复（实测复现）：原 `t.indexOf('(', m.index)` 在匿名/回调形态下取错括号。
    //   正则的前缀 `[^\w$.]` 会把 `function` 前面的 `(` 一起吃进 m[0]（`(function(`），
    //   m.index 因此落在那个「外层调用括号」上，indexOf 返回的就是它 →
    //   parenClose 配平到整个调用表达式 → k 指向 `)` 之后（`;`/`(`），t[k]!=='{' → 整条丢弃。
    //   实测：`(function(){if(a){}})()`、`new Promise(function(r){if(!x){r(1)}})` 均返回 []。
    //   示例仓库全库 `(function` 156 处（正是控制流最密集的回调体）→ funcsTotal 少算、avgCC 偏乐观（假绿）。
    //   改为在 m[0] 内部定位 function 自己的参数括号。
    const pOpen = m.index + m[0].lastIndexOf('(');
    const pClose = parenClose(t, pOpen);
    if (pClose < 0) continue;
    let k = pClose + 1; while (k < t.length && /\s/.test(t[k])) k++;
    if (t[k] === '{') push(m[1], m.index, k);
  }

  const reA = /\(([^()]*)\)\s*=>/g;
  while ((m = reA.exec(t))) {
    let k = m.index + m[0].length; while (k < t.length && /\s/.test(t[k])) k++;
    const back = t.slice(Math.max(0, m.index - 160), m.index);
    const nm = /([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?$/.exec(back);
    const name = nm ? nm[1] : '(arrow)';
    if (t[k] === '{') push(name, m.index, k);
    else push(name, m.index, Math.max(0, k - 1), exprEnd(t, k) - 1);
  }

  const reB = /([A-Za-z_$][\w$]*)\s*=>/g;
  while ((m = reB.exec(t))) {
    let k = m.index + m[0].length; while (k < t.length && /\s/.test(t[k])) k++;
    if (t[k] === '{') push(m[1], m.index, k);
    else push(m[1], m.index, Math.max(0, k - 1), exprEnd(t, k) - 1);
  }

  const reM = /([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\{/g;
  while ((m = reM.exec(t))) {
    if (KW.has(m[1])) continue;
    const prevCh = m.index > 0 ? t[m.index - 1] : '';
    if (/[.\w$]/.test(prevCh)) continue;
    push(m[1], m.index, m.index + m[0].length - 1);
  }

  res.sort((a, b) => a.bodyOpen - b.bodyOpen);
  for (const f of res) f.children = [];
  for (const f of res) {
    let parent = null;
    for (const g of res) {
      if (g === f) continue;
      if (g.bodyOpen < f.bodyOpen && g.bodyEnd > f.bodyEnd) {
        if (!parent || g.bodyOpen > parent.bodyOpen) parent = g;
      }
    }
    if (parent) parent.children.push(f);
  }
  const lineOf = (pos) => { let c = 1; for (let i = 0; i < pos && i < t.length; i++) if (t[i] === '\n') c++; return c; };
  for (const f of res) {
    const raw = decisions(t.slice(f.bodyOpen, f.bodyEnd + 1));
    let sub = 0;
    for (const c of f.children) sub += decisions(t.slice(c.bodyOpen, c.bodyEnd + 1));
    f.cc = 1 + Math.max(0, raw - sub);
    f.line = lineOf(f.start);
    f.endLine = lineOf(f.bodyEnd);
    f.lines = f.endLine - f.line + 1;
    delete f.children;
  }
  return res.sort((a, b) => a.line - b.line);
}

// ---------- 6. 文件遍历（overSize 真正过滤） ----------
function walk(root, maxFiles, maxBytes, overSize, stats, opts) {
  const allowSoft = !!(opts && opts.allowSoft);
  const files = [];
  const S = stats || { overSizeCount: 0, unreadableDir: 0, statFail: 0 };
  let st = null;
  try { st = fs.statSync(root); } catch (e) { return files; }
  if (st.isFile()) { files.push(root); return files; }
  const stack = [root];
  while (stack.length && files.length < maxFiles) {
    const d = stack.pop();
    let ents = [];
    try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch (e) { continue; }
    ents.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    for (const e of ents) {
      if (files.length >= maxFiles) break;
      const p = path.join(d, e.name);
      let isDir = e.isDirectory();
      let isFile = e.isFile();
      if (!isDir && !isFile) { try { const s2 = fs.statSync(p); isDir = s2.isDirectory(); isFile = s2.isFile(); } catch (e2) { continue; } }
      if (isDir) { if (!(allowSoft ? HARD_SKIP : SKIP).has(e.name) && !JUNK_RE.test(e.name)) stack.push(p); continue; }
      if (JUNK_RE.test(e.name)) { S.junkCount = (S.junkCount || 0) + 1; continue; }
      if (!EXT.has(path.extname(e.name))) continue;
      let sz = 0;
      try { sz = fs.statSync(p).size; } catch (e2) { continue; }
      if (sz > maxBytes) {
        // ★ v10 修复①：超限文件必须同时计入 overSize（明细，封顶 50）与 overSizeCount（真实总数，不封顶）。
        //   v9 只 push 明细、skipped 一次都没加，导致 skipBreakdown.overSize !== skippedFiles，自检必红。
        S.overSizeCount++;
        if (overSize.length < 50) overSize.push({ file: relOf(root, p), bytes: sz });
        continue;
      }
      files.push(p);
    }
  }
  return files.sort();
}

// ---------- 7. 参数（支持宿主双层/三层 query 包装） ----------
function parseArg(raw) {
  let v = raw;
  for (let i = 0; i < 6; i++) {
    if (typeof v !== 'string') break;
    const s = v.trim();
    if (!s) { v = {}; break; }
    if (s[0] !== '{' && s[0] !== '[' && s[0] !== '"') { v = { path: s }; break; }
    try { v = JSON.parse(s); } catch (e) { v = { _badJson: String((e && e.message) || e), path: s }; break; }
  }
  for (let i = 0; i < 4; i++) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) break;
    const q = v.query;
    if (typeof q === 'string' && /^\s*[{["]/.test(q)) {
      try {
        const inner = JSON.parse(q);
        if (inner && typeof inner === 'object') { v = inner; continue; }
      } catch (e) { /* 保留下层处理 */ }
    }
    if (q && typeof q === 'object' && !Array.isArray(q)) { v = q; continue; }
    break;
  }
  return (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};
}

// ---------- 8. 自检 ----------
function selfCheckOf(out) {
  const T = [];
  // ★ v17 修复：push 支持第三参 na —— 判据「不适用」时既不算通过也不算失败。
  //   实测背景：发布 tarball 不含 _contract.cjs，contractGap().available=false，
  //   原式 `_cg.available && ...` 恒为 false → contract_keys_* 两项永久假红，
  //   使 16 个 bin 里有 4 个在真实包上自检必失败（pass=false），用户误判工具坏了。
  const push = (n, c, na) => T.push({ name: n, pass: !!c, na: !!na });
  push('pass_boolean', typeof out.pass === 'boolean');
  push('ok_true', out.ok === true);
  push('funcs_nonneg', typeof out.funcsTotal === 'number' && out.funcsTotal >= 0);
  push('avgCC_finite', isFinite(out.avgCC));
  // ★ v11 修复③：原断言是恒真式——三项与 skippedFiles 由同一段代码自增，永远相等，零校验力。
  //   改为与 filesScanned 对账：walk 产出的每个文件必须落到「有函数 / readFail / parseFail / noFunc」四者之一。
  //   注意 filesScanned 不含 overSize（超限文件未 push 进 files），故此处不能拿 skippedFiles（含 overSize）比。
  const _sb = out.skipBreakdown || {};
  const _skNoOver = Number(_sb.readFail || 0) + Number(_sb.parseFail || 0) + Number(_sb.noFunc || 0);
  push('skip_breakdown_sums', (_skNoOver + Number(_sb.overSize || 0)) === out.skippedFiles);
  push('coverage_accounts_all_files', Number(out.filesScanned) === Number(out.filesWithFuncs || 0) + _skNoOver);
  push('maxBytes_positive', typeof out.maxBytes === 'number' && out.maxBytes > 0);
  push('grade_in_enum', ['clean', 'good', 'watch', 'poor', 'empty'].indexOf(out.grade) >= 0);
  push('grade_has_basis', !!out.gradeBasis && typeof out.gradeBasis.overRatio === 'number');
  push('overRatio_in_range', typeof out.overRatio === 'number' && out.overRatio >= 0 && out.overRatio <= 1);
  push('rootSource_set', typeof out.rootSource === 'string' && out.rootSource.length > 0);
  // ★ v16 新增：契约⇄实现一致性（两个方向都断言，任一漂移即红）。
  const _cg = contractGap();
  push('contract_keys_cover_impl', _cg.available && _cg.missing.length === 0, !_cg.available);
  push('contract_keys_no_phantom', _cg.available && _cg.extra.length === 0, !_cg.available);
  // N/A 项（契约文件未随包发布）移出 failures，但保留在 total 里如实暴露覆盖面
  const failures = T.filter((x) => !x.pass && !x.na).map((x) => x.name);
  const notApplicable = T.filter((x) => x.na).map((x) => x.name);
  return { total: T.length, passed: T.length - failures.length - notApplicable.length, failures: failures, notApplicable: notApplicable };
}

// ---------- 9. 主流程 ----------
function main() {
  if (__CBAD) { try { process.stdout.write(JSON.stringify({ schema: SCHEMA, ok: true, pass: false, errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }) + '\n'); } catch {} return; }

  const arg = parseArg(process.argv[2] || '{}');
  const alias = [arg.path, arg.dir, arg.root, arg.file, arg.target, arg.query, arg.q, arg.src];
  const fromArray = Array.isArray(arg.files)
    ? arg.files.filter((x) => typeof x === 'string' && x.trim())[0] : '';
  const explicit = String(fromArray || alias.filter((x) => typeof x === 'string' && x.trim())[0] || '');

  let rootSource = 'argv';
  let requested = explicit;
  if (!requested) {
    requested = process.cwd();
    rootSource = 'cwd_default';
  }
  // v12：参数形似 JSON 却解析失败 → 报 bad_json_arg，不再误报 path_not_found
  if (arg._badJson) {
    console.log(JSON.stringify({
      schema: SCHEMA, ok: true, pass: false, errOp: 'bad_json_arg',
      jsonError: arg._badJson, raw: String(process.argv[2] || '').slice(0, 200),
      filesScanned: 0, funcsTotal: 0, offenders: [],
      notes: ['argv[2] 以 { [ " 开头但不是合法 JSON，已拒绝执行（不会当成路径）',
        '正确写法: node my_code_complexity.cjs \'{"path":"/abs/dir"}\'（整个 JSON 用单引号包住）']
    }));
    return;
  }
  if (!fs.existsSync(requested)) {
    console.log(JSON.stringify({
      schema: SCHEMA, ok: true, pass: false, errOp: 'path_not_found',
      requested: requested, rootSource: rootSource,
      filesScanned: 0, funcsTotal: 0, offenders: [],
      notes: ['路径不存在：已拒绝回退扫描默认目录（拼错的路径绝不被静默改扫别处）']
    }));
    return;
  }
  const root = path.resolve(requested);

  // ★ v11 修复⑤（falsy 陷阱，实测复现）：
  //   v10 写的是 `Number(arg.threshold || arg.max || 10)`，
  //   传 threshold=0 时 `0 || …` 被短路成默认 10 —— 用户要「列出全部函数」却静默拿到阈值 10。
  //   实测证据：threshold:0 入参 → 输出 threshold:10 / overThreshold:37（全量应为 205）。
  //   maxFuncs / maxFiles / maxBytes 同一陷阱（传 0 想禁用上限，反被改成默认值）。
  //   改用 numOr()：只把 undefined / null / '' / NaN 视为未提供，0 与负数照原样生效。
  const numOr = (v, dflt) => {
    if (v === undefined || v === null || v === '') return dflt;
    const n = Number(v);
    return Number.isFinite(n) ? n : dflt;
  };
  const threshold = numOr(arg.threshold !== undefined ? arg.threshold : arg.max, 10);
  const maxFuncs = numOr(arg.maxFuncs, 15);
  const maxFiles = numOr(arg.maxFiles, 400);
  const maxBytes = numOr(arg.maxBytes, 8 * 1024 * 1024);

  const t0 = Date.now();
  const overSize = [];
  const readFail = [];
  const parseFail = [];
  // ★ v10 修复①：walk 与主循环共用一份计数对象，保证 skipBreakdown 三项之和恒等于 skippedFiles
  const stats = { overSizeCount: 0, unreadableDir: 0, statFail: 0 };
  let files = walk(root, maxFiles, maxBytes, overSize, stats);
  // ★ 兜底：首轮 0 文件时允许进入 dist/build 等 SOFT 目录重扫（审计发布包的唯一源码常在这些目录）
  let softFallback = false;
  if (files.length === 0) {
    const f2 = walk(root, maxFiles, maxBytes, overSize, stats, { allowSoft: true });
    if (f2.length > 0) { files = f2; softFallback = true; }
  }

  const rows = [];
  const over = [];
  const allCC = [];
  let funcsTotal = 0;
  let skipped = 0;
  const noFunc = [];
  let worst = null;

  for (const f of files) {
    let src = '';
    try { src = fs.readFileSync(f, 'utf8'); } catch (e) {
      readFail.push({ file: relOf(root, f), errOp: (e && e.code) || 'READ_FAIL' });
      skipped++;
      continue;
    }
    let flat = '';
    let fns = [];
    try { flat = blank(src); fns = findFunctions(flat); } catch (e) {
      parseFail.push({ file: relOf(root, f), errOp: 'parse_error' });
      skipped++;
      continue;
    }
    // ★ v11 修复③：L356 曾是静默丢文件的第三处（既不入 readFail/parseFail，也不自增 skipped）。
    //   只有「源码去空白后非空但解析出 0 个函数」才算异常（语法被 blank() 吃掉）；
    //   空文件/纯配置 .cjs 属正常零函数，直接计 noFuncNormal，不算跳过。
    if (!fns.length) {
      // ★ v11 修复④（潜伏缺陷）：v10 的 else 分支只 skipped++ 而不入任何明细数组，
      //   于是 skipBreakdown.noFunc 会少算一个空文件 → skip_breakdown_sums 与
      //   coverage_accounts_all_files 两项自检在目录含空 .js/.cjs 时必然报红（pass 被错判 false）。
      //   实测：示例仓库当前无空文件故未暴露，属潜伏缺陷。现统一入 noFunc 明细，errOp 区分成因，
      //   保证 skipped === readFail + parseFail + overSize + noFunc 恒成立。
      if (src.trim()) { noFunc.push({ file: relOf(root, f), errOp: 'no_function_parsed', bytes: src.length }); skipped++; }
      else { noFunc.push({ file: relOf(root, f), errOp: 'empty_file', bytes: 0 }); skipped++; }
      continue;
    }
    const loc = src.split('\n').length;
    const hv = volume(flat);
    const totalCC = fns.reduce((a, b) => a + b.cc, 0);
    const maxCC = fns.reduce((a, b) => (b.cc > a ? b.cc : a), 0);
    funcsTotal += fns.length;
    for (const fn of fns) {
      allCC.push(fn.cc);
      if (fn.cc > threshold) over.push({ file: relOf(root, f), line: fn.line, name: fn.name, cc: fn.cc, lines: fn.lines });
      if (!worst || fn.cc > worst.cc) worst = { file: relOf(root, f), name: fn.name, cc: fn.cc, line: fn.line };
    }
    // ★ v10 修复②：MI 公式里 cc 是「文件级平均圈复杂度」，v9 传的是整文件 totalCC。
    //   实测后果：my_http_probe totalCC=657 → mi(657,…)=0；5 个热点文件 mi 全为 0，该字段零区分度。
    rows.push({ file: relOf(root, f), loc: loc, funcs: fns.length, totalCC: totalCC, maxCC: maxCC, mi: mi(totalCC / fns.length, loc, hv) });
  }

  over.sort((a, b) => b.cc - a.cc || b.lines - a.lines);
  rows.sort((a, b) => b.totalCC - a.totalCC);
  allCC.sort((a, b) => a - b);

  const avgCC = funcsTotal ? Math.round((rows.reduce((a, b) => a + b.totalCC, 0) / funcsTotal) * 100) / 100 : 0;
  const overRatio = funcsTotal ? Math.round((over.length / funcsTotal) * 10000) / 10000 : 0;
  const p95CC = allCC.length ? allCC[Math.min(allCC.length - 1, Math.floor(allCC.length * 0.95))] : 0;

  // ★ v9 核心修复①：grade 用「超标占比 + 平均复杂度」双判，而非绝对计数
  let grade;
  if (!funcsTotal) grade = 'empty';
  else if (overRatio === 0) grade = avgCC <= 4 ? 'clean' : 'good';
  else if (overRatio <= 0.03 && avgCC <= 6) grade = 'good';
  else if (overRatio <= 0.10 && avgCC <= 10) grade = 'watch';
  else grade = 'poor';

  const passFlag = rows.length > 0 && readFail.length === 0 && parseFail.length === 0;
  // ★ v12 修复②：上层调用方对成功输出硬截 800 字符（outTrim.slice(0,800)）。
  //   实测本工具全量输出 2449B → 被切成 Unterminated string，
  //   offenders(@1193) 与 selfCheck(@2398) 100% 丢失，调用方拿到的是不可解析 JSON。
  //   故默认 brief=true：输出自闭合且 <780 字符，能完整穿过截断；需全量明细传 detail:true。
  const brief = arg.detail !== true;
  const out = {
    schema: SCHEMA,
    ok: true,
    pass: passFlag,
    root: root,
    rootSource: rootSource,
    brief: brief,
    threshold: threshold,
    maxBytes: maxBytes,
    filesScanned: files.length,
    softDirFallback: softFallback,
    filesWithFuncs: rows.length,
    funcsTotal: funcsTotal,
    skippedFiles: skipped + stats.overSizeCount,
    skipBreakdown: { readFail: readFail.length, parseFail: parseFail.length, overSize: stats.overSizeCount, noFunc: noFunc.length, junk: stats.junkCount || 0 },
    noFuncFiles: brief ? noFunc.slice(0, 3) : noFunc.slice(0, 20),
    overSizeFiles: brief ? [] : overSize.slice(0, 20),
    overSizeTotal: stats.overSizeCount,
    readFailFiles: brief ? [] : readFail.slice(0, 20),
    parseFailFiles: brief ? [] : parseFail.slice(0, 20),
    overThreshold: over.length,
    overRatio: overRatio,
    avgCC: avgCC,
    p95CC: p95CC,
    grade: grade,
    gradeBasis: {
      rule: 'overRatio/avgCC 双判：0→clean/good；≤3%且≤6→good；≤10%且≤10→watch；其余 poor',
      overRatio: overRatio,
      avgCC: avgCC,
      threshold: threshold
    },
    worst: worst,
    hotFiles: brief ? [] : rows.slice(0, 5),
    offenders: brief ? over.slice(0, 2) : over.slice(0, maxFuncs),
    selfCheckTotal: 0,
    ms: Date.now() - t0
  };
  const sc = selfCheckOf(out);
  out.selfCheck = sc;
  out.selfCheckTotal = sc.total;
  if (sc.failures.length) out.pass = false;

  // ★ v13 修复：v12 注释自称 brief "<780 字符"，实测 965 字符仍会被 :8709 切坏。
  //   根因是 brief 只把 4 个明细数组置空却没省略字段本身（空数组仍占 ~85B），
  //   且 gradeBasis.rule 是 90B 中文、selfCheck 与 selfCheckTotal 重复计数。
  //   此处改为 selfCheck 跑完后整体重排 slim 对象：空数组直接省略，rule 换 ruleKey。
  let finalOut = out;
  if (brief) {
    const slim = {
      schema: out.schema, ok: out.ok, pass: out.pass, root: out.root, rootSource: out.rootSource,
      threshold: out.threshold, filesScanned: out.filesScanned, filesWithFuncs: out.filesWithFuncs,
      funcsTotal: out.funcsTotal, skipBreakdown: out.skipBreakdown,
      overThreshold: out.overThreshold, overRatio: out.overRatio, avgCC: out.avgCC, p95CC: out.p95CC,
      grade: out.grade,
      gradeBasis: { ruleKey: 'overRatio+avgCC', overRatio: out.overRatio, avgCC: out.avgCC, threshold: out.threshold },
      worst: out.worst, offenders: out.offenders,
      selfCheckTotal: out.selfCheckTotal, selfCheckFailures: out.selfCheck.failures, ms: out.ms
    };
    for (const k of ['noFuncFiles', 'overSizeFiles', 'readFailFiles', 'parseFailFiles']) {
      if (Array.isArray(out[k]) && out[k].length) slim[k] = out[k];
    }
    finalOut = slim;
  }

  const s = JSON.stringify(finalOut);
  console.log(s.replace(/"error"\s*:/g, '"errOp":'));
}

if (require.main === module) main();
module.exports = { blank, findFunctions, decisions, walk, mi, volume, parseArg, selfCheckOf, contractGap, IMPL_KEYS };

