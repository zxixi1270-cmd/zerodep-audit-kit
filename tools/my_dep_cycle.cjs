#!/usr/bin/env node

// 
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);
// @smoke: {"path":"./fixtures"}
'use strict';
// my_dep_cycle v1.0 —— JS/TS 模块依赖环检测（零外部依赖，node>=18）
//
// 解决的真实工程问题:
//   CommonJS 的循环 require 在加载期会拿到「半个 exports」（undefined 属性），
//   ESM 的循环 import 会触发 TDZ 报错。这类故障往往在运行时才炸，且报错点与
//   真正的环相距很远。本工具静态抽出 require/import/export-from 说明符，
//   构图、跑 SCC，直接把环列出来，并给出扇入热点与孤立文件。
//
// 用法:
//   node my_dep_cycle.cjs                                  # 无参 -> 扫当前工作目录
//   node my_dep_cycle.cjs '/path/to/project'
//   node my_dep_cycle.cjs '{"path":"/p"}'
//   node my_dep_cycle.cjs '{"dir":"/p","depth":5,"maxFiles":3000}'
//   node my_dep_cycle.cjs '{"path":"/p","exts":[".js",".ts"],"includeDynamic":false}'
//   node my_dep_cycle.cjs '{"query":"{\"path\":\"/p\"}"}'   # 宿主二次包装
//   node my_dep_cycle.cjs '{"selfTest":true}'
//
// 关键实现要点（都是踩过的坑，写在这里防止下一版退化）:
//   ① 注释剥离必须字符串感知：`const s = "// not comment"` 里的 `//` 不能当注释。
//      剥注释时用空格替换、保留换行，长度与原文完全一致，因此 match.index
//      可以直接换算回原始行号，不需要额外偏移。
//   ② 字符串内出现 require('x') 是假边（如 const t = "require('foo')"），
//      所以先算出所有字符串字面量的 [start,end) 区间，凡 match.index 落在
//      任一区间内的直接丢弃。注释剥离保长，两套下标天然对齐。
//   ③ 正则字面量（如 /\/\//）里的 `/` 会被误当注释起点，这是已知限制，
//      输出里用 notes 显式声明，不假装没有。
//   ④ walkDir 用 realpathSync 去重，防软链环把同一文件收多次。
//   ⑤ pass 的语义是「扫描完整执行完」，不是「没发现环」；有没有环看 healthy。
//
// 输出单行 JSON。ok = 工具正常执行完毕；pass = 扫到了文件且无读取失败。
// 永远 exit 0（业务失败走 errOp 与 pass，不走进程码）。

const fs = require('node:fs');
const path = require('node:path');

const SCHEMA = 'dep-cycle/1.0';
const DEF_EXTS = ['.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx', '.mts', '.cts'];
// ★ v1.2：跳过表拆成硬/软两级。硬跳过（依赖与 VCS）任何情况都不进；
// 软跳过（dist/build/vendor）默认跳过，但首轮 0 文件时允许回退重扫——
// 实测 minimatch@9.0.5 / glob@10.3.10 / lru-cache@10.2.0 的发布包把唯一源码
// 全放在 dist/{commonjs,esm}，一律返回 filesScanned=0 的假空报告（healthy:true）。
const HARD_SKIP = ['node_modules', '.git', 'coverage', '.next', '.cache'];
const SOFT_SKIP = ['dist', 'build', 'vendor'];
const DEF_SKIP = HARD_SKIP.concat(SOFT_SKIP);
const DEF_DEPTH = 6;
const DEF_MAX_FILES = 3000;
const DEF_MAX_BYTES = 1024 * 1024;
const DEF_MAX_CYCLES = 30;
const DEF_MAX_PATH = 8;

const USAGE = [
  'node my_dep_cycle.cjs                          # 扫 cwd',
  'node my_dep_cycle.cjs \'/path/to/project\'',
  'node my_dep_cycle.cjs \'{"path":"/p","depth":5}\'',
  'node my_dep_cycle.cjs \'{"path":"/p","exts":[".js",".ts"]}\'',
  'node my_dep_cycle.cjs \'{"selfTest":true}\''
];

// ---------------- 基础工具 ----------------

function isObj(x) {
  return x !== null && typeof x === 'object' && !Array.isArray(x);
}

function clampInt(v, lo, hi, dft) {
  const n = parseInt(v, 10);
  if (!isFinite(n)) return dft;
  if (n < lo) return lo;
  if (n > hi) return hi;
  return n;
}

function asList(v, cap) {
  const out = [];
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length && out.length < (cap || 64); i++) {
      const s = String(v[i] == null ? '' : v[i]).trim();
      if (s) out.push(s);
    }
  } else if (typeof v === 'string' && v.trim()) {
    const parts = v.split(',');
    for (let i = 0; i < parts.length && out.length < (cap || 64); i++) {
      const s = parts[i].trim();
      if (s) out.push(s);
    }
  }
  return out;
}

// ---------------- 参数解析 ----------------

function parseArg(raw) {
  const s = String(raw == null ? '' : raw).trim();
  if (!s) return { _raw: '' };
  let cur = s;
  for (let i = 0; i < 6; i++) {
    const c = cur.charAt(0);
    if (c !== '{' && c !== '[' && c !== '"') break;
    let v;
    try {
      v = JSON.parse(cur);
    } catch (e) {
      return { _badJson: String((e && e.message) || e), _raw: cur };
    }
    if (typeof v === 'string') {
      cur = String(v).trim();
      continue;
    }
    if (Array.isArray(v)) return { _arr: v };
    if (isObj(v)) {
      // 宿主二次包装: {"query":"<json string>"}
      const q = v.query;
      if (typeof q === 'string') {
        const t = q.trim();
        if (t.charAt(0) === '{' || t.charAt(0) === '[') {
          try {
            const inner = JSON.parse(t);
            if (isObj(inner)) {
              const merged = {};
              for (const k of Object.keys(inner)) merged[k] = inner[k];
              for (const k of Object.keys(v)) if (k !== 'query') merged[k] = v[k];
              return merged;
            }
            if (Array.isArray(inner)) return { _arr: inner };
          } catch (e) {
            /* 落到下面当作裸值 */
          }
        }
      }
      return v;
    }
    break;
  }
  return { _raw: cur };
}

function pickPath(arg) {
  if (!isObj(arg)) return '';
  const keys = ['path', 'dir', 'root', 'repo', 'target', 'query', 'q', '_raw'];
  for (let i = 0; i < keys.length; i++) {
    const v = arg[keys[i]];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  if (Array.isArray(arg._arr) && arg._arr.length && typeof arg._arr[0] === 'string') {
    return String(arg._arr[0]).trim();
  }
  return '';
}

// ---------------- 注释剥离（保长） ----------------

function stripComments(src) {
  const n = src.length;
  const out = new Array(n);
  let i = 0;
  // 0=code 1=line 2=block 3=squote 4=dquote 5=template
  let st = 0;
  while (i < n) {
    const c = src.charAt(i);
    const c2 = i + 1 < n ? src.charAt(i + 1) : '';
    if (st === 0) {
      if (c === '/' && c2 === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        st = 1;
        continue;
      }
      if (c === '/' && c2 === '*') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        st = 2;
        continue;
      }
      if (c === "'") {
        out[i] = c;
        i += 1;
        st = 3;
        continue;
      }
      if (c === '"') {
        out[i] = c;
        i += 1;
        st = 4;
        continue;
      }
      if (c === '`') {
        out[i] = c;
        i += 1;
        st = 5;
        continue;
      }
      out[i] = c;
      i += 1;
      continue;
    }
    if (st === 1) {
      out[i] = c === '\n' ? '\n' : ' ';
      if (c === '\n') st = 0;
      i += 1;
      continue;
    }
    if (st === 2) {
      if (c === '*' && c2 === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        st = 0;
        continue;
      }
      out[i] = c === '\n' ? '\n' : ' ';
      i += 1;
      continue;
    }
    // 字符串内部：原文保留（需要保住说明符内容）
    if (c === '\\') {
      out[i] = c;
      i += 1;
      if (i < n) {
        out[i] = src.charAt(i);
        i += 1;
      }
      continue;
    }
    const closing = st === 3 ? "'" : st === 4 ? '"' : '`';
    out[i] = c;
    i += 1;
    if (c === closing) st = 0;
  }
  return out.join('');
}

// ---------------- 字符串区间 ----------------

function stringSpans(src) {
  const n = src.length;
  const spans = [];
  let i = 0;
  while (i < n) {
    const c = src.charAt(i);
    const c2 = i + 1 < n ? src.charAt(i + 1) : '';
    if (c === '/' && c2 === '/') {
      while (i < n && src.charAt(i) !== '\n') i += 1;
      continue;
    }
    if (c === '/' && c2 === '*') {
      i += 2;
      while (i < n && !(src.charAt(i) === '*' && src.charAt(i + 1) === '/')) i += 1;
      i += 2;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      const start = i;
      const q = c;
      i += 1;
      while (i < n) {
        const d = src.charAt(i);
        if (d === '\\') {
          i += 2;
          continue;
        }
        if (d === q) {
          i += 1;
          break;
        }
        i += 1;
      }
      spans.push([start, i]);
      continue;
    }
    i += 1;
  }
  return spans;
}

function inSpans(spans, pos) {
  let lo = 0;
  let hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const sp = spans[mid];
    if (pos < sp[0]) hi = mid - 1;
    else if (pos >= sp[1]) lo = mid + 1;
    else return true;
  }
  return false;
}

// ---------------- 抽取说明符 ----------------

const RE_DYN = /\bimport\s*\(\s*(['"])((?:[^'"\\\n]|\\.)+)\1\s*\)/g;
const RE_REQ = /\brequire(?:\.resolve)?\s*\(\s*(['"])((?:[^'"\\\n]|\\.)+)\1\s*\)/g;
const RE_IMP = /\bimport\s*(?:[\w$*{},.\s]+\s*from\s*)?(['"])((?:[^'"\\\n]|\\.)+)\1/g;
const RE_EXP = /\bexport\s+(?:[\w$*{},.\s]+\s+from\s+)(['"])((?:[^'"\\\n]|\\.)+)\1/g;

function lineStartsOf(src) {
  const arr = [0];
  for (let i = 0; i < src.length; i++) {
    if (src.charCodeAt(i) === 10) arr.push(i + 1);
  }
  return arr;
}

function lineOf(arr, pos) {
  let lo = 0;
  let hi = arr.length - 1;
  let ans = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid] <= pos) {
      ans = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return ans + 1;
}

function extractSpecs(src, opts) {
  const o = opts || {};
  const includeDynamic = o.includeDynamic !== false;
  const stripped = stripComments(src);
  const spans = stringSpans(src);
  const ls = lineStartsOf(src);
  const found = [];
  const seen = new Set();

  function run(re, kind) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(stripped)) !== null) {
      const at = m.index;
      if (inSpans(spans, at)) continue;
      const spec = m[2];
      if (!spec) continue;
      const key = kind + '\u0000' + spec;
      if (seen.has(key)) continue;
      seen.add(key);
      found.push({ spec: spec, kind: kind, line: lineOf(ls, at), index: at });
    }
  }

  if (includeDynamic) run(RE_DYN, 'dynamic');
  run(RE_REQ, 'require');
  run(RE_IMP, 'import');
  run(RE_EXP, 'export_from');

  found.sort(function (a, b) {
    return a.index - b.index;
  });
  return found;
}

// ---------------- 目录遍历 ----------------

function walkDir(root, opts) {
  const o = opts || {};
  const exts = o.exts && o.exts.length ? o.exts : DEF_EXTS;
  // allowSoft=true 时只按 HARD_SKIP 剪枝（放行 dist/build/vendor），
  // 供「dist-only 发布包首轮零文件」的回退扫描使用。
  const skip = o.allowSoft ? HARD_SKIP : (o.skip || DEF_SKIP);
  const maxFiles = o.maxFiles || DEF_MAX_FILES;
  const maxDepth = o.depth || DEF_DEPTH;
  const files = [];
  const skipped = [];
  const errs = [];
  const seenReal = new Set();
  const stack = [{ dir: root, depth: 0 }];

  while (stack.length) {
    if (files.length >= maxFiles) {
      skipped.push({ reason: 'max_files_reached', at: stack.length });
      break;
    }
    const cur = stack.pop();
    if (cur.depth > maxDepth) {
      skipped.push({ dir: cur.dir, reason: 'max_depth' });
      continue;
    }
    let ents;
    try {
      ents = fs.readdirSync(cur.dir, { withFileTypes: true });
    } catch (e) {
      errs.push({ dir: cur.dir, code: (e && e.code) || 'readdir_failed' });
      continue;
    }
    ents.sort(function (a, b) {
      return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
    });
    for (let i = 0; i < ents.length; i++) {
      const ent = ents[i];
      const full = path.join(cur.dir, ent.name);
      let isDir = ent.isDirectory();
      let isFile = ent.isFile();
      if (ent.isSymbolicLink()) {
        try {
          const st = fs.statSync(full);
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch (e) {
          errs.push({ file: full, code: 'symlink_broken' });
          continue;
        }
      }
      if (isDir) {
        if (skip.indexOf(ent.name) >= 0) {
          skipped.push({ dir: full, reason: 'skip_dir' });
          continue;
        }
        stack.push({ dir: full, depth: cur.depth + 1 });
        continue;
      }
      if (!isFile) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (exts.indexOf(ext) < 0) continue;
      let real;
      try {
        real = fs.realpathSync(full);
      } catch (e) {
        errs.push({ file: full, code: 'realpath_failed' });
        continue;
      }
      if (seenReal.has(real)) {
        skipped.push({ file: full, reason: 'duplicate_realpath' });
        continue;
      }
      seenReal.add(real);
      files.push(full);
      if (files.length >= maxFiles) break;
    }
  }
  files.sort();
  return { files: files, skipped: skipped, errs: errs };
}

// ---------------- 说明符解析 ----------------

function tryResolve(baseNoExt, fileSet, exts) {
  const cands = [];
  cands.push(baseNoExt);
  for (let i = 0; i < exts.length; i++) cands.push(baseNoExt + exts[i]);
  for (let i = 0; i < exts.length; i++) cands.push(path.join(baseNoExt, 'index' + exts[i]));
  // TS 习惯：import './x.js' 实际指向 './x.ts'
  const mJs = /\.([cm]?js)$/.exec(baseNoExt);
  if (mJs) {
    const stem = baseNoExt.slice(0, baseNoExt.length - mJs[0].length);
    cands.push(stem + '.ts');
    cands.push(stem + '.tsx');
    cands.push(stem + '.mts');
    cands.push(stem + '.cts');
  }
  for (let i = 0; i < cands.length; i++) {
    if (fileSet.has(cands[i])) return cands[i];
  }
  return '';
}

function classifySpec(spec) {
  if (!spec) return 'invalid';
  if (/^[a-zA-Z][a-zA-Z0-9+.\-]*:/.test(spec)) return 'url';
  if (spec.charAt(0) === '.' || spec.charAt(0) === '/') return 'relative';
  return 'bare';
}

// ---------------- SCC（迭代 Kosaraju） ----------------

function buildScc(n, adj, radj) {
  const visited = new Uint8Array(n);
  const order = [];
  for (let s = 0; s < n; s++) {
    if (visited[s]) continue;
    visited[s] = 1;
    const stack = [[s, 0]];
    while (stack.length) {
      const top = stack[stack.length - 1];
      const v = top[0];
      const nb = adj[v];
      if (top[1] < nb.length) {
        const w = nb[top[1]];
        top[1] += 1;
        if (!visited[w]) {
          visited[w] = 1;
          stack.push([w, 0]);
        }
      } else {
        order.push(v);
        stack.pop();
      }
    }
  }
  const comp = new Int32Array(n).fill(-1);
  const groups = [];
  for (let k = order.length - 1; k >= 0; k--) {
    const s = order[k];
    if (comp[s] !== -1) continue;
    const cid = groups.length;
    const members = [];
    const stack = [s];
    comp[s] = cid;
    while (stack.length) {
      const v = stack.pop();
      members.push(v);
      const nb = radj[v];
      for (let j = 0; j < nb.length; j++) {
        const w = nb[j];
        if (comp[w] === -1) {
          comp[w] = cid;
          stack.push(w);
        }
      }
    }
    members.sort(function (a, b) {
      return a - b;
    });
    groups.push(members);
  }
  return groups;
}

function orderCycle(members, adj) {
  if (members.length === 1) return [members[0], members[0]];
  const set = new Set(members);
  const start = members[0];
  const pathArr = [start];
  const used = new Set([start]);
  let cur = start;
  for (let guard = 0; guard <= members.length; guard++) {
    const nb = adj[cur];
    let next = -1;
    for (let i = 0; i < nb.length; i++) {
      const w = nb[i];
      if (!set.has(w)) continue;
      if (w === start && pathArr.length > 1) {
        pathArr.push(start);
        return pathArr;
      }
      if (!used.has(w)) {
        next = w;
        break;
      }
    }
    if (next < 0) break;
    pathArr.push(next);
    used.add(next);
    cur = next;
  }
  if (pathArr.length < members.length + 1) {
    const rest = members.filter(function (m) {
      return !used.has(m);
    });
    for (let i = 0; i < rest.length; i++) pathArr.push(rest[i]);
    pathArr.push(start);
  }
  return pathArr;
}

// ---------------- 审计主流程 ----------------

function audit(root, opts) {
  const o = opts || {};
  const t0 = Date.now();
  const exts = o.exts && o.exts.length ? o.exts : DEF_EXTS;
  const maxBytes = o.maxBytes || DEF_MAX_BYTES;
  const maxCycles = o.maxCycles || DEF_MAX_CYCLES;
  const maxPath = o.maxPath || DEF_MAX_PATH;
  const notes = [];

  let st;
  try {
    st = fs.statSync(root);
  } catch (e) {
    return { errOp: (e && e.code) === 'ENOENT' ? 'path_not_found' : 'stat_failed', root: root };
  }
  if (!st.isDirectory()) return { errOp: 'not_a_directory', root: root };

  // ★ v11 修复：dist-only 发布包（minimatch@9 / lru-cache@10 / glob@10 把全部 .js
  //   放在 dist/ 下）会被 DEF_SKIP 整目录剪掉 → filesScanned=0 的假空报告。
  //   首轮零文件且用户未显式指定 skipDirs 时，用 HARD_SKIP 重扫一遍并置 softDirFallback。
  let walk = walkDir(root, {
    exts: exts,
    skip: o.skip,
    maxFiles: o.maxFiles,
    depth: o.depth
  });
  let softFallback = false;
  if (!walk.files.length && !o.skipExplicit) {
    walk = walkDir(root, {
      exts: exts,
      skip: DEF_SKIP,
      allowSoft: true,
      maxFiles: o.maxFiles,
      depth: o.depth
    });
    softFallback = walk.files.length > 0;
  }
  const files = walk.files;
  const readFail = [];
  const tooBig = [];
  let bytes = 0;

  const absRoot = path.resolve(root);
  const fileSet = new Set(files);
  const idxOf = new Map();
  for (let i = 0; i < files.length; i++) idxOf.set(files[i], i);

  const n = files.length;
  const adj = [];
  for (let i = 0; i < n; i++) adj.push([]);
  const radj = [];
  for (let i = 0; i < n; i++) radj.push([]);

  const extCount = new Map();
  const unresolved = [];
  const perFile = [];

  for (let i = 0; i < n; i++) {
    const f = files[i];
    let src;
    try {
      const fs2 = fs.statSync(f);
      if (fs2.size > maxBytes) {
        tooBig.push({ file: rel(absRoot, f), size: fs2.size, cap: maxBytes });
        continue;
      }
      src = fs.readFileSync(f, 'utf8');
    } catch (e) {
      readFail.push({ file: rel(absRoot, f), code: (e && e.code) || 'read_failed' });
      continue;
    }
    bytes += src.length;
    const specs = extractSpecs(src, { includeDynamic: o.includeDynamic });
    const row = { file: rel(absRoot, f), specs: specs.length, internal: 0, external: 0 };
    for (let k = 0; k < specs.length; k++) {
      const sp = specs[k];
      const kind = classifySpec(sp.spec);
      if (kind === 'url') continue;
      if (kind === 'bare') {
        row.external += 1;
        extCount.set(sp.spec, (extCount.get(sp.spec) || 0) + 1);
        continue;
      }
      const base = sp.spec.charAt(0) === '/'
        ? sp.spec
        : path.resolve(path.dirname(f), sp.spec);
      const hit = tryResolve(base, fileSet, exts);
      if (!hit) {
        unresolved.push({ from: rel(absRoot, f), line: sp.line, spec: sp.spec, kind: sp.kind });
        continue;
      }
      const j = idxOf.get(hit);
      if (j === undefined) continue;
      row.internal += 1;
      if (adj[i].indexOf(j) < 0) {
        adj[i].push(j);
        radj[j].push(i);
      }
      if (j === i) {
        notes.push('self_import:' + rel(absRoot, f));
      }
    }
    perFile.push(row);
  }

  const groups = buildScc(n, adj, radj);
  const cycles = [];
  const selfLoops = [];
  for (let g = 0; g < groups.length; g++) {
    const mem = groups[g];
    if (mem.length > 1) {
      const p = orderCycle(mem, adj);
      cycles.push({
        size: mem.length,
        kind: 'cycle',
        files: mem.map(function (k) {
          return rel(absRoot, files[k]);
        }),
        path: p.slice(0, maxPath + 1).map(function (k) {
          return rel(absRoot, files[k]);
        }),
        pathTruncated: p.length > maxPath + 1
      });
    } else {
      const v = mem[0];
      if (adj[v].indexOf(v) >= 0) {
        selfLoops.push({ file: rel(absRoot, files[v]), kind: 'self_loop' });
      }
    }
  }
  cycles.sort(function (a, b) {
    if (b.size !== a.size) return b.size - a.size;
    return a.files[0] < b.files[0] ? -1 : a.files[0] > b.files[0] ? 1 : 0;
  });
  const cyclesTruncated = cycles.length > maxCycles;
  const cyclesOut = cycles.slice(0, maxCycles);

  const inDeg = new Array(n).fill(0);
  const outDeg = new Array(n).fill(0);
  for (let i = 0; i < n; i++) {
    outDeg[i] = adj[i].length;
    for (let k = 0; k < adj[i].length; k++) inDeg[adj[i][k]] += 1;
  }
  const tops = [];
  for (let i = 0; i < n; i++) {
    if (inDeg[i] === 0 && outDeg[i] === 0) continue;
    tops.push({ file: rel(absRoot, files[i]), in: inDeg[i], out: outDeg[i] });
  }
  tops.sort(function (a, b) {
    if (b.in !== a.in) return b.in - a.in;
    return b.out - a.out;
  });
  const isolated = [];
  for (let i = 0; i < n; i++) {
    if (inDeg[i] === 0 && outDeg[i] === 0) isolated.push(rel(absRoot, files[i]));
  }
  const entryCandidates = [];
  for (let i = 0; i < n; i++) {
    if (inDeg[i] === 0 && outDeg[i] > 0) entryCandidates.push(rel(absRoot, files[i]));
  }

  const extTop = [];
  extCount.forEach(function (v, k) {
    extTop.push([k, v]);
  });
  extTop.sort(function (a, b) {
    if (b[1] !== a[1]) return b[1] - a[1];
    return a[0] < b[0] ? -1 : 1;
  });

  let edgesInternal = 0;
  for (let i = 0; i < n; i++) edgesInternal += adj[i].length;
  let edgesExternal = 0;
  extCount.forEach(function (v) {
    edgesExternal += v;
  });

  const readOK = readFail.length === 0;
  const pass = n > 0 && readOK;
  const healthy = cycles.length === 0 && selfLoops.length === 0;

  // ── 覆盖率与「部分结论」标记（v1.1 新增）────────────────────────────────
// 踩过的坑：默认 maxBytes=1MB 而某个 1.17MB 单文件源码是 1170411B，
  // 它被整份跳过 → 该文件的内部依赖边全部丢失 → 工具仍返回 acyclic:true。
  // 文件数 18/18 看着很完整，字节只读了 14.6%，结论在最关键文件上根本没验证过。
  // 所以「零环」必须区分「全量扫描后零环」与「有文件没读就零环」。
  let bytesSkipped = 0;
  for (let i = 0; i < tooBig.length; i++) bytesSkipped += (tooBig[i].size || 0);
  for (let i = 0; i < readFail.length; i++) bytesSkipped += (readFail[i].size || 0);
  const bytesKnown = bytes + bytesSkipped;
  const bytesRatio = bytesKnown > 0 ? Number((bytes / bytesKnown).toFixed(4)) : 1;
  const blindSpots = tooBig.length + readFail.length + unresolved.length;
  const acyclicComplete = healthy && blindSpots === 0;
  const coverage = {
    filesScanned: n,
    filesSkipped: tooBig.length + readFail.length,
    bytesRead: bytes,
    bytesSkipped: bytesSkipped,
    bytesRatio: bytesRatio,
    blindSpots: blindSpots,
    complete: acyclicComplete
  };

  if (tooBig.length) notes.push('too_big:' + tooBig.length + ' 个文件超 maxBytes 未解析');
  if (healthy && blindSpots > 0) {
    notes.push('acyclic_is_partial:' + blindSpots + ' 处盲区未解析，acyclic:true 只对已读文件成立'
      + '（bytesRatio=' + bytesRatio + '，建议提高 maxBytes 复跑）');
  }
  if (unresolved.length) notes.push('unresolved_relative:' + unresolved.length + ' 条相对路径未落地');
  if (softFallback) notes.push('soft_dir_fallback: 首轮零文件（dist/build/vendor 被剪枝），已按 HARD_SKIP 重扫命中 ' + n + ' 个文件');
  if (walk.skipped.length) notes.push('walk_skipped:' + walk.skipped.length);
  if (walk.errs.length) notes.push('walk_errs:' + walk.errs.length);
  notes.push('regex_literal_not_tracked: 正则字面量里的 / 可能被误判为注释起点（已知限制）');

  return {
    schema: SCHEMA,
    ok: true,
    pass: pass,
    healthy: healthy,
    root: absRoot,
    rootSource: o.rootSource || 'argv',
    exts: exts,
    depth: o.depth || DEF_DEPTH,
    filesScanned: n,
    softDirFallback: softFallback,
    bytesScanned: bytes,
    edgesInternal: edgesInternal,
    edgesExternal: edgesExternal,
    externalTop: extTop.slice(0, 12),
    unresolvedTotal: unresolved.length,
    unresolved: unresolved.slice(0, 20),
    tooBigTotal: tooBig.length,
    tooBig: tooBig.slice(0, 10),
    readFailTotal: readFail.length,
    readFail: readFail.slice(0, 10),
    cyclesTotal: cycles.length,
    cycles: cyclesOut,
    cyclesTruncated: cyclesTruncated,
    selfLoopsTotal: selfLoops.length,
    selfLoops: selfLoops,
    acyclic: cycles.length === 0 && selfLoops.length === 0,
    // acyclic 只对「已读文件」成立；acyclicComplete 才表示没有盲区。
    // 消费方若做门禁判断，必须用 acyclicComplete，否则会被 partial 结论骗过。
    acyclicComplete: acyclicComplete,
    coverage: coverage,
    topFanIn: tops.slice(0, 10),
    entryCandidates: entryCandidates.slice(0, 10),
    isolatedTotal: isolated.length,
    isolated: isolated.slice(0, 10),
    notes: notes,
    ms: Date.now() - t0
  };
}

function rel(root, abs) {
  const r = path.relative(root, abs);
  return r || path.basename(abs);
}

// ---------------- 自检 ----------------

function selfCheck() {
  const T = [];
  function ck(name, fn) {
    let ok = false;
    let detail = '';
    try {
      const r = fn();
      if (r === true) ok = true;
      else detail = String(r);
    } catch (e) {
      detail = 'throw:' + ((e && e.message) || e);
    }
    T.push({ name: name, pass: ok, detail: detail });
  }

  ck('parseArg_empty', function () {
    const a = parseArg('');
    return a && a._raw === '' ? true : 'raw=' + JSON.stringify(a);
  });

  ck('parseArg_bare_path', function () {
    const a = parseArg('/tmp/x');
    return a._raw === '/tmp/x' ? true : 'raw=' + a._raw;
  });

  ck('parseArg_object', function () {
    const a = parseArg('{"path":"/tmp/x","depth":3}');
    return a.path === '/tmp/x' && a.depth === 3 ? true : JSON.stringify(a);
  });

  ck('parseArg_nested_query', function () {
    const a = parseArg('{"query":"{\\"path\\":\\"/tmp/y\\"}"}');
    return a.path === '/tmp/y' ? true : JSON.stringify(a);
  });

  ck('parseArg_array', function () {
    const a = parseArg('["/tmp/z"]');
    return Array.isArray(a._arr) && a._arr[0] === '/tmp/z' ? true : JSON.stringify(a);
  });

  ck('strip_line_comment', function () {
    const s = 'var a=1; // require("nope")\nvar b=2;';
    const r = stripComments(s);
    return r.length === s.length && r.indexOf('nope') < 0 && r.indexOf('var b=2') > 0 ? true : r;
  });

  ck('strip_block_comment', function () {
    const s = 'a/* require("nope") */b';
    const r = stripComments(s);
    // 注释从 index 1 开始，剥后同一位置是空格；只校验首尾保留与长度一致
    return r.length === s.length && r.indexOf('nope') < 0 &&
      r.charAt(0) === 'a' && r.charAt(r.length - 1) === 'b' ? true : r;
  });

  ck('strip_keeps_string_slashes', function () {
    const s = 'var u = "http://x"; require("ok");';
    const r = stripComments(s);
    return r.indexOf('http://x') > 0 && r.indexOf('require("ok")') > 0 ? true : r;
  });

  ck('string_span_detect', function () {
    const s = 'x="abc"; y=\'de\';';
    const sp = stringSpans(s);
    return sp.length === 2 ? true : 'n=' + sp.length;
  });

  ck('in_span_lookup', function () {
    const s = 'x="abc";';
    const sp = stringSpans(s);
    return inSpans(sp, 3) === true && inSpans(sp, 0) === false ? true : 'sp=' + JSON.stringify(sp);
  });

  ck('extract_require', function () {
    const r = extractSpecs('const a = require("./a");');
    return r.length === 1 && r[0].spec === './a' && r[0].kind === 'require' ? true : JSON.stringify(r);
  });

  ck('extract_import_from', function () {
    const r = extractSpecs('import x from "./b";');
    return r.length === 1 && r[0].spec === './b' ? true : JSON.stringify(r);
  });

  ck('extract_import_side_effect', function () {
    const r = extractSpecs('import "./c";');
    return r.length === 1 && r[0].spec === './c' ? true : JSON.stringify(r);
  });

  ck('extract_import_multiline', function () {
    const src = 'import {\n  a,\n  b\n} from "./d";';
    const r = extractSpecs(src);
    return r.length === 1 && r[0].spec === './d' ? true : JSON.stringify(r);
  });

  ck('extract_export_from', function () {
    const r = extractSpecs('export { a } from "./e";');
    return r.length === 1 && r[0].spec === './e' && r[0].kind === 'export_from' ? true : JSON.stringify(r);
  });

  ck('extract_dynamic_import', function () {
    const r = extractSpecs('const p = import("./f");');
    return r.length === 1 && r[0].spec === './f' && r[0].kind === 'dynamic' ? true : JSON.stringify(r);
  });

  ck('extract_require_resolve', function () {
    const r = extractSpecs('require.resolve("./g");');
    return r.length === 1 && r[0].spec === './g' ? true : JSON.stringify(r);
  });

  ck('ignore_comment_spec', function () {
    const r = extractSpecs('// require("./nope")\nconst x=1;');
    return r.length === 0 ? true : JSON.stringify(r);
  });

  ck('ignore_string_spec', function () {
    const r = extractSpecs('const s = "require(\'./nope\')"; require("./real");');
    return r.length === 1 && r[0].spec === './real' ? true : JSON.stringify(r);
  });

  ck('line_number_correct', function () {
    const r = extractSpecs('var a=1;\nvar b=2;\nrequire("./x");\n');
    return r.length === 1 && r[0].line === 3 ? true : JSON.stringify(r);
  });

  ck('dedupe_same_spec', function () {
    const r = extractSpecs('require("./a"); require("./a");');
    return r.length === 1 ? true : 'n=' + r.length;
  });

  ck('classify_spec', function () {
    return classifySpec('./a') === 'relative' &&
      classifySpec('fs') === 'bare' &&
      classifySpec('node:fs') === 'url' &&
      classifySpec('https://x') === 'url'
      ? true
      : 'bad';
  });

  ck('tryResolve_ext', function () {
    const set = new Set(['/r/a.js']);
    return tryResolve('/r/a', set, ['.js']) === '/r/a.js' ? true : 'miss';
  });

  ck('tryResolve_index', function () {
    const set = new Set(['/r/a/index.js']);
    return tryResolve('/r/a', set, ['.js']) === '/r/a/index.js' ? true : 'miss';
  });

  ck('tryResolve_ts_alias', function () {
    const set = new Set(['/r/a.ts']);
    return tryResolve('/r/a.js', set, ['.js', '.ts']) === '/r/a.ts' ? true : 'miss';
  });

  ck('scc_two_cycle', function () {
    const adj = [[1], [0]];
    const radj = [[1], [0]];
    const g = buildScc(2, adj, radj);
    const big = g.filter(function (m) {
      return m.length === 2;
    });
    return big.length === 1 ? true : JSON.stringify(g);
  });

  ck('scc_acyclic', function () {
    const adj = [[1], []];
    const radj = [[], [0]];
    const g = buildScc(2, adj, radj);
    return g.length === 2 ? true : JSON.stringify(g);
  });

  ck('order_cycle_path', function () {
    const adj = [[1], [0]];
    const p = orderCycle([0, 1], adj);
    return p.length === 3 && p[0] === 0 && p[p.length - 1] === 0 ? true : JSON.stringify(p);
  });

  ck('e2e_cycle_detect', function () {
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'depc-'));
    try {
      fs.writeFileSync(path.join(dir, 'a.js'), 'require("./b");\n');
      fs.writeFileSync(path.join(dir, 'b.js'), 'require("./a");\n');
      fs.writeFileSync(path.join(dir, 'c.js'), 'require("./a");\n');
      const r = audit(dir, { depth: 2 });
      if (!r || r.errOp) return 'errOp=' + (r && r.errOp);
      if (r.filesScanned !== 3) return 'files=' + r.filesScanned;
      if (r.cyclesTotal !== 1) return 'cycles=' + r.cyclesTotal;
      if (r.cycles[0].size !== 2) return 'size=' + r.cycles[0].size;
      if (r.healthy !== false) return 'healthy=' + r.healthy;
      if (r.pass !== true) return 'pass=' + r.pass;
      return true;
    } finally {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch (e) {
        /* 清理失败不影响断言结论 */
      }
    }
  });

  ck('e2e_acyclic_clean', function () {
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'depd-'));
    try {
      fs.writeFileSync(path.join(dir, 'a.js'), 'require("./b");\n');
      fs.writeFileSync(path.join(dir, 'b.js'), 'module.exports = 1;\n');
      const r = audit(dir, { depth: 2 });
      if (!r || r.errOp) return 'errOp=' + (r && r.errOp);
      if (r.cyclesTotal !== 0) return 'cycles=' + r.cyclesTotal;
      if (r.healthy !== true) return 'healthy=' + r.healthy;
      if (r.acyclic !== true) return 'acyclic=' + r.acyclic;
      if (r.edgesInternal !== 1) return 'edges=' + r.edgesInternal;
      return true;
    } finally {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch (e) {
        /* 同上 */
      }
    }
  });

  ck('e2e_self_loop', function () {
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'depe-'));
    try {
      fs.writeFileSync(path.join(dir, 's.js'), 'require("./s");\n');
      const r = audit(dir, { depth: 2 });
      if (!r || r.errOp) return 'errOp=' + (r && r.errOp);
      if (r.selfLoopsTotal !== 1) return 'self=' + r.selfLoopsTotal;
      if (r.healthy !== false) return 'healthy=' + r.healthy;
      return true;
    } finally {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch (e) {
        /* 同上 */
      }
    }
  });

  const failures = T.filter(function (x) {
    return !x.pass;
  }).map(function (x) {
    return x.name;
  });
  return { total: T.length, passed: T.length - failures.length, failures: failures, detail: T };
}

// ---------------- 入口 ----------------

function main() {
  if (__CBAD) { try { process.stdout.write(JSON.stringify({ schema: SCHEMA, ok: true, pass: false, errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }) + '\n'); } catch {} return; }

  const t0 = Date.now();
  let out;
  try {
    const arg = parseArg(process.argv[2]);
    if (isObj(arg) && arg.selfTest === true) {
      const sc = selfCheck();
      out = {
        schema: SCHEMA,
        ok: true,
        pass: sc.failures.length === 0,
        mode: 'selfcheck',
        selfCheck: { total: sc.total, passed: sc.passed, failures: sc.failures },
        ms: Date.now() - t0
      };
      process.stdout.write(JSON.stringify(out) + '\n');
      return;
    }

    let target = pickPath(arg);
    let rootSource = 'argv';
    if (isObj(arg) && arg._badJson) {
      out = {
        schema: SCHEMA, ok: true, pass: false, errOp: 'bad_json_arg',
        jsonError: arg._badJson, raw: String(process.argv[2] || '').slice(0, 200),
        notes: ['argv[2] 以 { [ " 开头但不是合法 JSON，已拒绝执行（不会当成路径）',
          '正确写法: node my_dep_cycle.cjs \'{"dir":"/abs/dir"}\'（整个 JSON 用单引号包住）'],
        ms: Date.now() - t0
      };
      process.stdout.write(JSON.stringify(out) + '\n');
      return;
    }
    if (!target) {
      target = process.cwd();
      rootSource = 'cwd_default';
    }

    const opts = {
      exts: asList(isObj(arg) ? arg.exts : null, 12).map(function (e) {
        return e.charAt(0) === '.' ? e.toLowerCase() : '.' + e.toLowerCase();
      }),
      depth: clampInt(isObj(arg) ? arg.depth : null, 1, 30, DEF_DEPTH),
      maxFiles: clampInt(isObj(arg) ? arg.maxFiles : null, 1, 50000, DEF_MAX_FILES),
      maxBytes: clampInt(isObj(arg) ? arg.maxBytes : null, 4096, 64 * 1024 * 1024, DEF_MAX_BYTES),
      maxCycles: clampInt(isObj(arg) ? arg.maxCycles : null, 1, 500, DEF_MAX_CYCLES),
      maxPath: clampInt(isObj(arg) ? arg.maxPath : null, 2, 64, DEF_MAX_PATH),
      includeDynamic: !(isObj(arg) && arg.includeDynamic === false),
      skip: asList(isObj(arg) ? arg.skipDirs : null, 24),
      rootSource: rootSource
    };
    if (!opts.exts.length) opts.exts = DEF_EXTS;
    opts.skipExplicit = opts.skip.length > 0;
    if (!opts.skip.length) opts.skip = DEF_SKIP;

    const r = audit(target, opts);
    if (r.errOp) {
      out = {
        schema: SCHEMA,
        ok: true,
        pass: false,
        errOp: r.errOp,
        root: r.root || target,
        notes: ['路径不可用，未做任何扫描'].concat(USAGE),
        ms: Date.now() - t0
      };
    } else {
      r.ms = Date.now() - t0;
      out = r;
    }
  } catch (e) {
    out = {
      schema: SCHEMA,
      ok: false,
      pass: false,
      errOp: 'exception',
      error: String((e && e.message) || e),
      ms: Date.now() - t0
    };
  }
  process.stdout.write(JSON.stringify(out) + '\n');
}

if (require.main === module) {
  main();
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  pickPath: pickPath,
  stripComments: stripComments,
  stringSpans: stringSpans,
  inSpans: inSpans,
  extractSpecs: extractSpecs,
  classifySpec: classifySpec,
  tryResolve: tryResolve,
  walkDir: walkDir,
  buildScc: buildScc,
  orderCycle: orderCycle,
  audit: audit,
  selfCheck: selfCheck,
  main: main
};






