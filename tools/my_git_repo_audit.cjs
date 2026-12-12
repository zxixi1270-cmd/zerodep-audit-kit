#!/usr/bin/env node
'use strict';
// my_git_repo_audit v1.1 —— 纯 node:fs 的 Git 仓库 .git 健康审计（零外部依赖，node>=18）
//
// 用法:
//   node git_audit.cjs '{"repo":"/path/to/repo"}'
//   node git_audit.cjs '/path/to/repo'
//   node git_audit.cjs '{"repo":"/p","sample":60,"budgetMs":12000}'
//   node git_audit.cjs '{"query":"{\"repo\":\"/p\"}"}'   # 宿主二次包装
//   node git_audit.cjs '{"selfTest":true}'
//   node git_audit.cjs                                    # 无参 -> errOp=no_input + usage
//
// 审计项:
//   · 松散对象 objects/xx/38hex：数量 / 总字节 / 目录数
//   · packfile：只按 *.idx 计数（.pack 与 .idx 是同一 pack 的两份文件，不是两个 pack）
//     idx fanout 末项声明的对象数 vs pack 头 count 逐包比对，报 mismatch 与孤儿
//   · refs：松散 refs/**（跳过 .lock）+ packed-refs（跳过 # 注释与 ^ peeled 行）
//     用 Set 求并集，loose / packed / inBoth 三个数分开报，不做减法
//   · HEAD：ref: refs/heads/x → 解析该 ref 得 sha（松散或 packed 都查）
//   · reflog：logs/HEAD 与 logs/refs/**，只计 <40hex> <40hex> 开头的真实条目
//   · index：DIRC 魔数 / 版本 / 条目数 / 字节 / mtime
//   · 抽样 inflate：解出 <type> <size>\0 头，统计类型分布与压缩比
//
// 输出单行 JSON。ok=工具正常执行完毕；pass=无 critical/high 问题。
// 永远 exit 0（业务失败走 errOp / pass，不走进程码——否则宿主只看得到「exit 1 / stderr 空」）。

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');

const SCHEMA = 'git-repo-audit/1.1';
const MAX_SAMPLE = 200;
const DEF_SAMPLE = 20;
const DEF_BUDGET = 8000;
const LOOSE_HIGH = 5000;
const LOOSE_MED = 1000;

const USAGE = [
  'node git_audit.cjs \'{"repo":"/path/to/repo"}\'',
  'node git_audit.cjs \'/path/to/repo\'',
  'node git_audit.cjs \'{"repo":"/p","sample":60,"budgetMs":12000}\'',
  'node git_audit.cjs \'{"selfTest":true}\''
];

// ---------------- 参数 ----------------

function asObj(v) {
  return (v && typeof v === 'object' && !Array.isArray(v)) ? v : null;
}

function parseArg(raw) {
  if (raw === undefined || raw === null) return {};
  const s = String(raw).trim();
  if (!s) return {};
  let cur = s;
  for (let depth = 0; depth < 6; depth++) {
    const c = cur.charAt(0);
    if (c === '"') {
      let v;
      try { v = JSON.parse(cur); } catch (e) { break; }
      if (typeof v === 'string') { cur = v.trim(); continue; }
      break;
    }
    if (c === '[') {
      let v;
      try { v = JSON.parse(cur); } catch (e) { break; }
      if (Array.isArray(v)) return { _arr: v };
      break;
    }
    if (c !== '{') break;
    let v;
    try { v = JSON.parse(cur); } catch (e) { break; }
    if (typeof v === 'string') { cur = v.trim(); continue; }
    const o = asObj(v);
    if (!o) break;
    // 剥一层宿主二次包装 {query:"<json>"}
    const q = o.query;
    if (typeof q === 'string') {
      const qt = q.trim();
      if (qt.charAt(0) === '{' || qt.charAt(0) === '[') {
        try {
          const inner = JSON.parse(qt);
          const io = asObj(inner);
          if (io) {
            const merged = {};
            Object.keys(o).forEach(function (k) { merged[k] = o[k]; });
            Object.keys(io).forEach(function (k) { merged[k] = io[k]; });
            return merged;
          }
        } catch (e) { /* 不是 JSON，当路径用 */ }
// @smoke: {"repo":"./fixtures/probe-git-repo"}
      }
    }
    return o;
  }
  return { _raw: s };
}

function pickRepo(a) {
  const keys = ['repo', 'repoPath', 'root', 'dir', 'path', 'target'];
  for (let i = 0; i < keys.length; i++) {
    const v = a[keys[i]];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  if (typeof a.query === 'string' && a.query.trim()) return a.query.trim();
  if (typeof a.q === 'string' && a.q.trim()) return a.q.trim();
  if (typeof a._raw === 'string' && a._raw.trim()) return a._raw.trim();
  if (Array.isArray(a._arr) && typeof a._arr[0] === 'string' && a._arr[0].trim()) {
    return a._arr[0].trim();
  }
  return '';
}

function clampInt(v, lo, hi, dflt) {
  const n = Number(v);
  if (!isFinite(n)) return dflt;
  const i = Math.floor(n);
  if (i < lo) return lo;
  if (i > hi) return hi;
  return i;
}

// ---------------- 文件遍历 ----------------

function statOf(p) {
  try { return fs.statSync(p); } catch (e) { return null; }
}

function walkFiles(root, rel, out, depth) {
  const list = out || [];
  const d = depth === undefined ? 0 : depth;
  if (d > 24) return list;
  const abs = rel ? path.join(root, rel) : root;
  const st = statOf(abs);
  if (!st) return list;
  if (st.isFile()) { list.push(rel); return list; }
  if (!st.isDirectory()) return list;
  let ents;
  try { ents = fs.readdirSync(abs); } catch (e) { return list; }
  for (let i = 0; i < ents.length; i++) {
    const name = ents[i];
    const r2 = rel ? rel + '/' + name : name;
    walkFiles(root, r2, list, d + 1);
  }
  return list;
}

function readHeadBytes(p, len) {
  let fd;
  try { fd = fs.openSync(p, 'r'); } catch (e) { return null; }
  try {
    const b = Buffer.alloc(len);
    const n = fs.readSync(fd, b, 0, len, 0);
    fs.closeSync(fd);
    return n === len ? b : b.subarray(0, n);
  } catch (e) {
    try { fs.closeSync(fd); } catch (e2) { /* ignore */ }
    return null;
  }
}

// ---------------- 定位 .git ----------------

function isGitDir(d) {
  const h = statOf(path.join(d, 'HEAD'));
  const o = statOf(path.join(d, 'objects'));
  return !!(h && h.isFile() && o && o.isDirectory());
}

// v1.3 修：git 在仓库子目录里也能工作（git rev-parse --show-toplevel 会一直向上找），
// 旧版只看 input 本身与 input/.git，于是在 src/ 深处调用时报 not_a_git_repo。
// 实测 /tmp/gra-sub/src/deep/deeper：git 返回 /tmp/gra-sub，旧版返回 null。
function gitDirAt(abs) {
  const g = path.join(abs, '.git');
  if (isGitDir(g)) return g;
  // worktree / submodule：.git 是文件，内容是 "gitdir: <path>"
  const st = statOf(g);
  if (st && st.isFile()) {
    try {
      const txt = fs.readFileSync(g, 'utf8').trim();
      const m = /^gitdir:\s*(.+)$/.exec(txt);
      if (m) {
        const gd = path.resolve(abs, m[1].trim());
        if (isGitDir(gd)) return gd;
      }
    } catch (e) { /* ignore */ }
  }
  if (isGitDir(abs)) return abs;
  return null;
}

function findGitDir(input) {
  if (typeof input !== 'string' || !input.trim()) return null;
  const abs = path.resolve(input.trim());
  let cur = abs;
  for (let hop = 0; hop < 40; hop++) {
    const hit = gitDirAt(cur);
    if (hit) return hit;
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return null;
}

// ---------------- 各项扫描 ----------------

function scanLoose(gitDir) {
  const out = { count: 0, bytes: 0, dirs: 0, hexes: [] };
  const objDir = path.join(gitDir, 'objects');
  let ents;
  try { ents = fs.readdirSync(objDir); } catch (e) { return out; }
  for (let i = 0; i < ents.length; i++) {
    const name = ents[i];
    if (!/^[0-9a-f]{2}$/.test(name)) continue; // 跳过 pack/ 与 info/
    const sub = path.join(objDir, name);
    const st = statOf(sub);
    if (!st || !st.isDirectory()) continue;
    out.dirs += 1;
    let files;
    try { files = fs.readdirSync(sub); } catch (e) { continue; }
    for (let j = 0; j < files.length; j++) {
      const f = files[j];
      if (!/^[0-9a-f]{38}$/.test(f)) continue;
      const fp = path.join(sub, f);
      const st2 = statOf(fp);
      if (!st2 || !st2.isFile()) continue;
      out.count += 1;
      out.bytes += st2.size;
      out.hexes.push(name + f);
    }
  }
  return out;
}

function scanPacks(gitDir) {
  const out = {
    count: 0, idxCount: 0, packCount: 0, objects: 0, bytes: 0,
    mismatches: [], orphans: [], extraPacks: [],
    bases: [], perBaseObjects: {}
  };
  const pd = path.join(gitDir, 'objects', 'pack');
  let ents;
  try { ents = fs.readdirSync(pd); } catch (e) { return out; }
  const idxNames = [];
  const packNames = [];
  for (let i = 0; i < ents.length; i++) {
    if (/\.idx$/.test(ents[i])) idxNames.push(ents[i]);
    else if (/\.pack$/.test(ents[i])) packNames.push(ents[i]);
  }
  out.idxCount = idxNames.length;
  out.packCount = packNames.length;
  // pack 的数量以 idx 为准：一个 pack 必然同时有 .pack 与 .idx
  out.count = idxNames.length;

  const seenPack = {};
  for (let k = 0; k < idxNames.length; k++) {
    const base = idxNames[k].replace(/\.idx$/, '');
    seenPack[base] = true;
    const ip = path.join(pd, idxNames[k]);
    const pp = path.join(pd, base + '.pack');
    const stI = statOf(ip);
    const stP = statOf(pp);
    if (stI) out.bytes += stI.size;
    if (stP) out.bytes += stP.size;
    else out.orphans.push(base);

    let nIdx = -1;
    const ib = readHeadBytes(ip, 8 + 256 * 4);
    if (ib && ib.length >= 8 + 256 * 4 && ib.readUInt32BE(0) === 0xff744f63) {
      nIdx = ib.readUInt32BE(8 + 255 * 4);
    }
    let nPack = -1;
    const pb = readHeadBytes(pp, 12);
    if (pb && pb.length >= 12 && pb.toString('latin1', 0, 4) === 'PACK') {
      nPack = pb.readUInt32BE(8);
    }
    if (nIdx >= 0) out.objects += nIdx;
    if (nIdx >= 0) out.perBaseObjects[base] = nIdx;
    out.bases.push(base);
    if (nIdx >= 0 && nPack >= 0 && nIdx !== nPack) {
      out.mismatches.push({ base: base, idx: nIdx, pack: nPack });
    }
  }
  for (let m = 0; m < packNames.length; m++) {
    const base = packNames[m].replace(/\.pack$/, '');
    if (!seenPack[base]) out.extraPacks.push(base);
  }
  return out;
}

function scanRefs(gitDir) {
  let packedErr = null;
  const looseSet = new Set();
  const packedSet = new Set();
  const files = walkFiles(gitDir, 'refs');
  for (let i = 0; i < files.length; i++) {
    const rel = files[i];
    if (/\.lock$/.test(rel)) continue;
    const st = statOf(path.join(gitDir, rel));
    if (!st || !st.isFile()) continue;
    looseSet.add(rel);
  }
  try {
    const lines = fs.readFileSync(path.join(gitDir, 'packed-refs'), 'utf8').split(/\r?\n/);
    for (let j = 0; j < lines.length; j++) {
      const ln = lines[j];
      if (!ln || ln.charAt(0) === '#' || ln.charAt(0) === '^') continue;
      const m = /^([0-9a-f]{40})\s+(\S+)$/.exec(ln);
      if (m) packedSet.add(m[2]);
    }
  } catch (e) {
    // ★ 2026-11-24 修静默失败清单 P0：ENOENT（没有 packed-refs）是常态；
    //   但 EACCES/EISDIR 会让 packed 引用统计静默少报为 0，旧版注释掉了全部信息。
    if (!e || e.code !== 'ENOENT') {
      packedErr = String((e && (e.code || e.message)) || e);
    }
  }

  const all = new Set();
  looseSet.forEach(function (x) { all.add(x); });
  packedSet.forEach(function (x) { all.add(x); });

  let looseOnly = 0;
  let packedOnly = 0;
  let inBoth = 0;
  looseSet.forEach(function (x) { if (packedSet.has(x)) inBoth += 1; else looseOnly += 1; });
  packedSet.forEach(function (x) { if (!looseSet.has(x)) packedOnly += 1; });

  let branches = 0;
  let tags = 0;
  let remotes = 0;
  let others = 0;
  all.forEach(function (r) {
    if (r.indexOf('refs/heads/') === 0) branches += 1;
    else if (r.indexOf('refs/tags/') === 0) tags += 1;
    else if (r.indexOf('refs/remotes/') === 0) remotes += 1;
    else others += 1;
  });

  return {
    total: all.size,
    loose: looseOnly,
    packed: packedOnly,
    inBoth: inBoth,
    branches: branches,
    tags: tags,
    remotes: remotes,
    others: others,
    packedRefsErr: packedErr
  };
}

// ★ 2026-11-24 修静默失败清单 P0：旧版两处 catch 都写空/注释，ref 读失败（EACCES/EISDIR/
// 文件内容被截断）与「ref 真的不存在」返回同一个 null，调用方无法区分。
// 现在把失败原因收进 diag.errs（ScanHead.out 自带 errs 数组），并在 head_ref_broken 的
// detail 里带出来，用户能一眼看出是权限问题还是仓库真损坏。
function readRefValue(gitDir, ref, diag) {
  const d = (diag && diag.errs) ? diag : { errs: [] };
  const st = statOf(path.join(gitDir, ref));
  if (st && st.isFile()) {
    try {
      const t = fs.readFileSync(path.join(gitDir, ref), 'utf8').trim();
      if (/^[0-9a-f]{40}$/.test(t)) return t;
      d.errs.push({ where: 'loose', ref: ref, err: 'bad_sha_content', head: t.slice(0, 60) });
    } catch (e) {
      d.errs.push({ where: 'loose', ref: ref, err: String((e && (e.code || e.message)) || e) });
    }
  } else if (st && !st.isFile()) {
    d.errs.push({ where: 'loose', ref: ref, err: 'not_a_file' });
  }
  try {
    const lines = fs.readFileSync(path.join(gitDir, 'packed-refs'), 'utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = /^([0-9a-f]{40})\s+(\S+)$/.exec(lines[i] || '');
      if (m && m[2] === ref) return m[1];
    }
  } catch (e) {
    // packed-refs 不存在（ENOENT）是常态；其余（EACCES/坏编码）会让 sha 静默变 null
    if (!e || e.code !== 'ENOENT') {
      d.errs.push({ where: 'packed-refs', ref: ref, err: String((e && (e.code || e.message)) || e) });
    }
  }
  return null;
}

function scanHead(gitDir) {
  const out = { exists: false, ref: null, sha: null, detached: false, errs: [] };
  let t;
  try { t = fs.readFileSync(path.join(gitDir, 'HEAD'), 'utf8').trim(); } catch (e) {
    out.errs.push({ where: 'HEAD', ref: null, err: String((e && (e.code || e.message)) || e) });
    return out;
  }
  out.exists = true;
  const m = /^ref:\s*(\S+)$/.exec(t);
  if (m) {
    out.ref = m[1];
    out.sha = readRefValue(gitDir, m[1], out);
    return out;
  }
  if (/^[0-9a-f]{40}$/.test(t)) {
    out.detached = true;
    out.sha = t;
  }
  return out;
}

function scanReflog(gitDir) {
  const out = { entries: 0, files: 0, newestMs: null };
  const files = walkFiles(gitDir, 'logs');
  for (let i = 0; i < files.length; i++) {
    const rel = files[i];
    const abs = path.join(gitDir, rel);
    const st = statOf(abs);
    if (!st || !st.isFile()) continue;
    out.files += 1;
    // v1.4 修：fs.Stats.mtimeMs 是浮点（含亚毫秒精度），直接写进 JSON 会输出
    // 1794980994247.2896 这种小数毫秒。字段名是 newestMs（整数毫秒契约），
    // 小数值既违反契约，也让下游做整数比较/序列化时跨平台不稳定。
    // 实测 ./fixtures/probe-git-repo 与 ./fixtures/repo 均复现。
    const mt = Math.round(st.mtimeMs);
    if (isFinite(mt) && (out.newestMs === null || mt > out.newestMs)) out.newestMs = mt;
    let txt;
    try { txt = fs.readFileSync(abs, 'utf8'); } catch (e) { continue; }
    const lines = txt.split(/\r?\n/);
    for (let j = 0; j < lines.length; j++) {
      if (/^[0-9a-f]{40} [0-9a-f]{40} /.test(lines[j])) out.entries += 1;
    }
  }
  return out;
}

function scanIndex(gitDir) {
  const out = { exists: false, version: null, entries: null, bytes: 0, mtimeMs: null };
  const p = path.join(gitDir, 'index');
  const st = statOf(p);
  if (!st || !st.isFile()) return out;
  out.exists = true;
  out.bytes = st.size;
  out.mtimeMs = st.mtimeMs;
  const b = readHeadBytes(p, 12);
  if (b && b.length >= 12 && b.toString('latin1', 0, 4) === 'DIRC') {
    out.version = b.readUInt32BE(4);
    out.entries = b.readUInt32BE(8);
  }
  return out;
}

function inflateOne(gitDir, hex) {
  const p = path.join(gitDir, 'objects', hex.slice(0, 2), hex.slice(2));
  let raw;
  try { raw = fs.readFileSync(p); } catch (e) { return { ok: false, err: 'read' }; }
  let buf;
  try { buf = zlib.inflateSync(raw); } catch (e) { return { ok: false, err: 'inflate' }; }
  const nul = buf.indexOf(0);
  if (nul < 0) return { ok: false, err: 'no_header' };
  const head = buf.toString('latin1', 0, nul);
  const m = /^(commit|tree|blob|tag)\s+(\d+)$/.exec(head);
  if (!m) return { ok: false, err: 'bad_header' };
  return {
    ok: true,
    type: m[1],
    size: Number(m[2]),
    stored: raw.length,
    flat: buf.length,
    ratio: Number((buf.length / Math.max(1, raw.length)).toFixed(2))
  };
}

// 分段同步 SHA-1，避免把大 pack 整份读进内存
function sha1RangeSync(p, start, end) {
  const h = crypto.createHash('sha1');
  let fd;
  try { fd = fs.openSync(p, 'r'); } catch (e) { return null; }
  try {
    const CH = 1 << 20;
    const buf = Buffer.allocUnsafe(CH);
    let pos = start;
    while (pos < end) {
      const want = Math.min(CH, end - pos);
      const n = fs.readSync(fd, buf, 0, want, pos);
      if (n <= 0) break;
      h.update(buf.subarray(0, n));
      pos += n;
    }
    fs.closeSync(fd);
  } catch (e) {
    try { fs.closeSync(fd); } catch (e2) { /* ignore */ }
    return null;
  }
  return h.digest('hex');
}

// packfile 完整性校验：这是 git gc 之后唯一还能验到内容的路径。
// 松散对象为 0 时旧版 sample.tried=0 → 41 个 pack 对象一个都没验，却照样 pass:true。
// 两层校验：
//   ① .pack 尾部 20B SHA-1 必须等于「除尾部 20B 外全部内容」的 SHA-1
//   ② .idx 尾部 40B 是 [packChecksum(20)][idxChecksum(20)]：idx 自校验和必须自洽，
//      且 idx 内记录的 packChecksum 必须等于 .pack 实际尾部 20B（否则 idx 与 pack 不配对）
function verifyPack(pd, base, budgetMs, t0) {
  const out = { base: base, ok: false, err: null, objects: null, packBytes: 0, checkedPackSum: false, checkedIdxSum: false, checkedIdxPairs: false };
  const ip = path.join(pd, base + '.idx');
  const pp = path.join(pd, base + '.pack');
  const stP = statOf(pp);
  const stI = statOf(ip);
  if (!stP || !stP.isFile()) { out.err = 'pack_missing'; return out; }
  if (!stI || !stI.isFile()) { out.err = 'idx_missing'; return out; }
  out.packBytes = stP.size;
  // 完好 pack 最小是 12B 头 + 20B 尾
  if (stP.size < 32) { out.err = 'pack_truncated'; return out; }
  if (stI.size < 1024 + 8 + 40) { out.err = 'idx_truncated'; return out; }

  // 读 .pack 尾部 20B 声明的校验和
  const tail = Buffer.alloc(20);
  let fd;
  try {
    fd = fs.openSync(pp, 'r');
    const n = fs.readSync(fd, tail, 0, 20, stP.size - 20);
    fs.closeSync(fd);
    if (n !== 20) { out.err = 'pack_tail_read'; return out; }
  } catch (e) {
    try { fs.closeSync(fd); } catch (e2) { /* ignore */ }
    out.err = 'pack_tail_read';
    return out;
  }
  const declaredPackSum = tail.toString('hex');

  // ① 内容 SHA-1 vs 声明
  if (Date.now() - t0 < budgetMs) {
    const actual = sha1RangeSync(pp, 0, stP.size - 20);
    if (actual === null) { out.err = 'pack_hash_read'; return out; }
    out.checkedPackSum = true;
    if (actual !== declaredPackSum) {
      out.err = 'pack_checksum_mismatch';
      out.declared = declaredPackSum;
      out.actual = actual;
      return out;
    }
  } else {
    out.truncated = true;
  }

  // ② idx 尾部 40B：[packSum][idxSum]
  const itail = Buffer.alloc(40);
  try {
    fd = fs.openSync(ip, 'r');
    const n = fs.readSync(fd, itail, 0, 40, stI.size - 40);
    fs.closeSync(fd);
    if (n !== 40) { out.err = 'idx_tail_read'; return out; }
  } catch (e) {
    try { fs.closeSync(fd); } catch (e2) { /* ignore */ }
    out.err = 'idx_tail_read';
    return out;
  }
  const idxPackSum = itail.toString('hex', 0, 20);
  const idxSelfSum = itail.toString('hex', 20, 40);
  out.checkedIdxSum = true;
  // idx 与 pack 必须配对
  if (idxPackSum !== declaredPackSum) {
    out.err = 'idx_pack_not_paired';
    return out;
  }
  out.checkedIdxPairs = true;
  // idx 自校验和（大 idx 受预算约束）
  if (Date.now() - t0 < budgetMs) {
    const selfActual = sha1RangeSync(ip, 0, stI.size - 20);
    if (selfActual !== null && selfActual !== idxSelfSum) {
      out.err = 'idx_checksum_mismatch';
      return out;
    }
  } else {
    out.truncated = true;
  }
  out.ok = true;
  return out;
}

// ---------------- 审计主流程 ----------------

function audit(repoInput, opts) {
  const o = asObj(opts) || {};
  const t0 = Date.now();
  const res = {
    schema: SCHEMA,
    ok: true,
    pass: true,
    errOp: null,
    repo: null,
    gitDir: null,
    ms: 0,
    head: {},
    loose: {},
    packs: {},
    refs: {},
    reflog: {},
    index: {},
    sample: {},
    findings: [],
    counts: { critical: 0, high: 0, medium: 0, low: 0 },
    notes: [],
    selfCheck: null
  };

  const gd = findGitDir(repoInput);
  if (!gd) {
    res.ok = false;
    res.pass = false;
    res.errOp = 'not_a_git_repo';
    res.repo = typeof repoInput === 'string' ? path.resolve(repoInput.trim()) : null;
    res.ms = Date.now() - t0;
    return res;
  }
  res.repo = path.resolve(String(repoInput).trim());
  res.gitDir = gd;

  const loose = scanLoose(gd);
  const packs = scanPacks(gd);
  const refs = scanRefs(gd);
  const reflog = scanReflog(gd);
  const index = scanIndex(gd);
  const head = scanHead(gd);

  const sampleN = clampInt(o.sample, 0, MAX_SAMPLE, DEF_SAMPLE);
  const budget = clampInt(o.budgetMs, 1000, 60000, DEF_BUDGET);
  const sample = { tried: 0, ok: 0, failed: 0, types: {}, avgRatio: null, maxRatio: null, truncated: false };
  const ratios = [];
  for (let i = 0; i < loose.hexes.length && sample.tried < sampleN; i++) {
    if (Date.now() - t0 > budget) { sample.truncated = true; break; }
    const r = inflateOne(gd, loose.hexes[i]);
    sample.tried += 1;
    if (r.ok) {
      sample.ok += 1;
      sample.types[r.type] = (sample.types[r.type] || 0) + 1;
      if (isFinite(r.ratio)) ratios.push(r.ratio);
    } else {
      sample.failed += 1;
    }
  }
  if (ratios.length) {
    let sum = 0;
    for (let k = 0; k < ratios.length; k++) sum += ratios[k];
    sample.avgRatio = Number((sum / ratios.length).toFixed(2));
    sample.maxRatio = Number(Math.max.apply(null, ratios).toFixed(2));
  }

  // pack 完整性校验：松散对象为 0（已 gc）时，这是唯一能验到内容的路径。
  // 旧版 sample.tried=0 就报 pass:true，等于 41 个 pack 对象一个都没验就放绿灯。
  const pd = path.join(gd, 'objects', 'pack');
  const packChecks = [];
  for (let i = 0; i < packs.count; i++) {
    if (Date.now() - t0 > budget * 3) break;
    const base = packs.bases[i];
    if (!base) continue;
    const v = verifyPack(pd, base, budget, t0);
    v.objects = packs.perBaseObjects ? (packs.perBaseObjects[base] || null) : null;
    packChecks.push(v);
  }
  const packBad = packChecks.filter(function (x) { return !x.ok; });
  const packUnverified = packChecks.filter(function (x) { return x.ok && x.truncated; });
  const packObjectsTotal = packChecks.reduce(function (a, x) { return a + (x.objects || 0); }, 0);
  const coverage = {
    looseSampled: sample.tried,
    looseTotal: loose.count,
    packsChecked: packChecks.length,
    packsTotal: packs.count,
    packObjectsCovered: packObjectsTotal,
    packBad: packBad.length,
    packUnverified: packUnverified.length,
    // 内容层面真正被验证过的对象总数（松散抽样 + pack 全量带校验和）
    contentVerifiedObjects: sample.ok + packObjectsTotal,
    totalObjects: loose.count + packObjectsTotal
  };

  res.head = head;
  res.loose = { count: loose.count, bytes: loose.bytes, dirs: loose.dirs };
  res.packs = packs;
  res.refs = refs;
  res.reflog = reflog;
  res.index = index;
  res.sample = sample;
  res.coverage = coverage;
  res.packChecks = packChecks;

  function add(sev, code, detail) {
    res.findings.push({ sev: sev, code: code, detail: detail });
    res.counts[sev] = (res.counts[sev] || 0) + 1;
  }

  // v1.2 修: 旧版把「HEAD 指向的 ref 不存在」一律判 critical，于是 git init 之后
  // 还没做第一次 commit 的空仓库被误报为仓库损坏。实测 /tmp/gempty: git init 完
  // 立刻 audit → critical head_ref_broken + pass=false，而这是 git 的正常初始态
  // （unborn branch，git status 自己也会说 "No commits yet"）。
  // 真正的损坏长这样：有提交历史/有对象，但 HEAD 指向一个不存在的分支
  // （实测 /tmp/gbadref: refs.total=1, reflog.entries=2, 报 critical 是对的）。
  // 判据因此取「一点历史痕迹都没有」：无 index、无 ref、无 reflog、无松散对象、无 pack。
  const noHistory = !index.exists && refs.total === 0 && reflog.entries === 0 &&
    loose.count === 0 && packs.count === 0;
  if (!head.exists) {
    add('critical', 'head_missing', 'HEAD 不存在，仓库不可用');
  } else if (head.ref && !head.sha) {
    const whyRead = (head.errs && head.errs.length) ? ('；读取失败原因：' + head.errs.map(function (x) { return x.where + ':' + x.err; }).join(', ')) : '（ref 文件与 packed-refs 中均无该 ref 记录）';
    res.notes.push('head_read:' + whyRead);
    if (noHistory) {
      add('low', 'head_unborn_branch',
        'HEAD 指向 ' + head.ref + '，该分支尚无提交（git init 后未提交的正常初始态，非损坏）');
    } else {
      add('critical', 'head_ref_broken', 'HEAD 指向 ' + head.ref + ' 但该 ref 无法解析' + whyRead);
    }
  }

  // v1.4 修（2026-11-24 23:10 实测定位的假阴性）：head.sha 只是 ref 文件里的 40 位十六进制串，
  // 旧版读完就信，从不验证该对象是否真的存在。实测 /tmp/gx/bad2：head.sha=fd40299d…，
  // objects/fd/40299d… 不存在，git status 直接 exit 128 "fatal: bad object HEAD"，
  // 而旧版仍输出 pass=true / findings=0 / head.errs=[] —— 仓库已不可用却报全绿，属于最严重的一类假阴性。
  if (head.exists && head.sha && !noHistory) {
    const hex = head.sha;
    let objFound = false;
    try { objFound = fs.existsSync(path.join(gd, 'objects', hex.slice(0, 2), hex.slice(2))); } catch (e) { objFound = false; }
    if (!objFound && packs.idxCount > 0) {
      // pack 内对象只在 .idx 的 20 字节 sha 表里出现，直接子串搜索即可（不 inflate）
      const want = Buffer.from(hex, 'hex');
      try {
        const pdir = path.join(gd, 'objects', 'pack');
        const idxs = fs.readdirSync(pdir).filter(function (f) { return /\.idx$/.test(f); });
        for (let i = 0; i < idxs.length && !objFound; i++) {
          try {
            if (fs.readFileSync(path.join(pdir, idxs[i])).indexOf(want) >= 0) objFound = true;
          } catch (e) { /* idx 不可读已由 scanPacks 记录，不在这里重复吞 */ }
        }
      } catch (e) { objFound = false; }
    }
    if (!objFound) {
      head.unresolvable = true;
      try { head.errs.push({ where: 'objects', err: 'head_object_missing' }); } catch (e) { /* errs 非数组时忽略，不影响主判据 */ }
      add('critical', 'head_object_missing',
        'HEAD 解析出的提交对象 ' + hex + ' 在松散对象与所有 pack 中都不存在（git 自身会报 bad object HEAD），仓库不可用');
    }
  }

  if (refs.packedRefsErr) {
    add('medium', 'refs_packedrefs_unreadable', 'packed-refs 读取失败(' + refs.packedRefsErr + ')，packed 引用数会静默少报');
  }
  if (packs.mismatches.length) {
    add('critical', 'pack_idx_mismatch', packs.mismatches.length + ' 个 pack 的 idx 声明对象数与 pack 头不一致');
  }
  if (packs.orphans.length) {
    add('high', 'pack_orphan', packs.orphans.join(',') + ' 有 .idx 但缺 .pack');
  }
  if (packs.extraPacks.length) {
    add('high', 'pack_extra', packs.extraPacks.join(',') + ' 有 .pack 但缺 .idx');
  }

  if (sample.failed > 0) {
    add('high', 'loose_corrupt', sample.failed + '/' + sample.tried + ' 个抽样对象 inflate 或头解析失败');
  }

  // pack 完整性：这是 gc 之后唯一能验到内容的路径，任何失败都是 critical
  for (let i = 0; i < packBad.length; i++) {
    const b = packBad[i];
    add('critical', 'pack_corrupt', b.base + ' 校验失败: ' + b.err);
  }
  if (packUnverified.length) {
    add('medium', 'pack_unverified', packUnverified.length + ' 个 pack 因预算不足未完成校验和比对');
  }
  if (coverage.totalObjects > 0 && coverage.contentVerifiedObjects === 0) {
    // 一个对象的内容都没被验证过，绝不能报 pass
    add('critical', 'no_content_verified',
      '共 ' + coverage.totalObjects + ' 个对象，实际验证内容 0 个（松散抽样 ' + sample.tried + ' / pack 校验 ' + packChecks.length + '）');
  }

  if (loose.count > LOOSE_HIGH) {
    add('high', 'loose_objects_many', loose.count + ' 个松散对象（阈值 ' + LOOSE_HIGH + '），建议 git gc');
  } else if (loose.count > LOOSE_MED) {
    add('medium', 'loose_objects_many', loose.count + ' 个松散对象（阈值 ' + LOOSE_MED + '）');
  }

  if (sample.avgRatio !== null && sample.avgRatio >= 2.5) {
    add('low', 'loose_gc_worth', '抽样平均膨胀比 ' + sample.avgRatio + '，gc 收益明显');
  }
  if (refs.inBoth > 0) {
    add('low', 'ref_dual', refs.inBoth + ' 个 ref 同时存在于松散与 packed-refs');
  }
  if (index.exists && index.version !== null && index.version !== 2) {
    add('medium', 'index_version', 'index 版本 v' + index.version + '（常见为 v2）');
  }
  if (!index.exists) {
    add('low', 'index_missing', '无 index 文件（全新 clone 或未 checkout）');
  }

  res.pass = res.counts.critical === 0 && res.counts.high === 0;
  res.ms = Date.now() - t0;
  return res;
}

// ---------------- 自检 ----------------

function selfTest() {
  const T = [];
  function ck(name, fn) {
    let pass = false;
    let got = null;
    try {
      const r = fn();
      pass = r === true;
      if (!pass) got = r === undefined ? 'undefined' : r;
    } catch (e) {
      got = 'throw:' + (e && e.message ? e.message : String(e));
    }
    T.push({ name: name, pass: pass, got: got });
  }

  ck('parseArg_empty', function () {
    return Object.keys(parseArg('')).length === 0;
  });
  ck('parseArg_object', function () {
    return parseArg('{"repo":"/x"}').repo === '/x';
  });
  ck('parseArg_nested_query', function () {
    return pickRepo(parseArg('{"query":"{\\"repo\\":\\"/y\\"}"}')) === '/y';
  });
  ck('parseArg_bare', function () {
    return pickRepo(parseArg('/z')) === '/z';
  });
  ck('parseArg_arr', function () {
    return pickRepo(parseArg('["/w"]')) === '/w';
  });
  ck('clamp_int', function () {
    return clampInt('999', 0, 200, 20) === 200 && clampInt('x', 0, 200, 20) === 20;
  });

  ck('find_no_git', function () {
    return findGitDir('/definitely/not/here') === null;
  });

  ck('find_up_from_subdir', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-up-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/master\n');
    const sub = path.join(root, 'a', 'b', 'c');
    fs.mkdirSync(sub, { recursive: true });
    return findGitDir(sub) === gd;
  });

  ck('find_up_stops_at_non_repo', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-no-'));
    const sub = path.join(root, 'x', 'y');
    fs.mkdirSync(sub, { recursive: true });
    // 造一个有 .git 目录但缺 HEAD/objects 的假层，确认不会被误认
    fs.mkdirSync(path.join(root, '.git'), { recursive: true });
    return findGitDir(sub) === null;
  });

  ck('e2e_synthetic', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'refs', 'heads'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'refs', 'tags'), { recursive: true });
    // v1.4：sha 必须对应真实存在的对象。原先用 'a'×40 造的是悬空 sha，
    // 新版 head_object_missing 检查会（正确地）判 critical，所以这里改成和下面 blob 同一个 hex。
    const sha = 'b'.repeat(40);
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/main\n');
    fs.writeFileSync(path.join(gd, 'refs', 'heads', 'main'), sha + '\n');
    fs.writeFileSync(
      path.join(gd, 'packed-refs'),
      '# pack-refs with: peeled fully-peeled sorted\n' + sha + ' refs/tags/v1\n'
    );
    const content = Buffer.concat([Buffer.from('blob 5\u0000', 'latin1'), Buffer.from('hello', 'latin1')]);
    const comp = zlib.deflateSync(content);
    const hex = 'b'.repeat(40);
    fs.mkdirSync(path.join(gd, 'objects', hex.slice(0, 2)), { recursive: true });
    fs.writeFileSync(path.join(gd, 'objects', hex.slice(0, 2), hex.slice(2)), comp);
    fs.mkdirSync(path.join(gd, 'logs', 'refs', 'heads'), { recursive: true });
    fs.writeFileSync(
      path.join(gd, 'logs', 'HEAD'),
      sha + ' ' + sha + ' tester <t@example.com> 1700000000 +0000\tcommit (initial): x\n'
    );

    const r = audit(root, { sample: 10 });
    const okAll =
      r.ok === true &&
      r.loose.count === 1 &&
      r.loose.bytes === comp.length &&
      r.loose.dirs === 1 &&
      r.refs.total === 2 &&
      r.refs.branches === 1 &&
      r.refs.tags === 1 &&
      r.refs.loose === 1 &&
      r.refs.packed === 1 &&
      r.refs.inBoth === 0 &&
      r.head.ref === 'refs/heads/main' &&
      r.head.sha === sha &&
      r.head.detached === false &&
      r.sample.tried === 1 &&
      r.sample.ok === 1 &&
      r.sample.failed === 0 &&
      r.sample.types.blob === 1 &&
      r.reflog.entries === 1 &&
      r.reflog.files === 1 &&
      r.packs.count === 0 &&
      r.counts.critical === 0 &&
      r.counts.high === 0 &&
      r.pass === true;
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    return okAll ? true : r;
  });

  ck('e2e_not_repo', function () {
    const r = audit('/definitely/not/here', {});
    return r.ok === false && r.password === undefined && r.errOp === 'not_a_git_repo' && r.pass === false;
  });

  ck('e2e_head_detached', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    const sha = 'c'.repeat(40);
    fs.writeFileSync(path.join(gd, 'HEAD'), sha + '\n');
    const r = audit(root, { sample: 0 });
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    return r.head.detached === true && r.head.sha === sha && r.head.ref === null;
  });

  ck('e2e_broken_head_ref', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    // v1.2: 必须有历史痕迹才算「真的坏了」。造一个别的分支 ref + 一个 index，
    // 模拟「已有提交历史，但 HEAD 被改成指向不存在的分支」这种真实损坏。
    fs.mkdirSync(path.join(gd, 'refs', 'heads'), { recursive: true });
    fs.writeFileSync(path.join(gd, 'refs', 'heads', 'main'), 'd'.repeat(40) + '\n');
    fs.writeFileSync(path.join(gd, 'index'), Buffer.alloc(12));
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/nope\n');
    const r = audit(root, { sample: 0 });
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    return r.counts.critical === 1 && r.findings[0].code === 'head_ref_broken' && r.pass === false;
  });

  // v1.4 新增反事实：HEAD 与 ref 都能正常读出来，但 sha 指向的对象根本不存在。
  // 实测 /tmp/gx/bad2：git status 直接 exit 128 "fatal: bad object HEAD"，
  // 而 v1.3 输出 pass=true / findings=0 —— 新版必须报 1 条 critical。
  ck('e2e_head_object_missing', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'refs', 'heads'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'logs'), { recursive: true });
    const sha = 'e'.repeat(40);
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/main\n');
    fs.writeFileSync(path.join(gd, 'refs', 'heads', 'main'), sha + '\n');
    fs.writeFileSync(path.join(gd, 'index'), Buffer.alloc(12));
    fs.writeFileSync(path.join(gd, 'logs', 'HEAD'),
      sha + ' ' + sha + ' tester <t@example.com> 1700000000 +0000\tcommit (initial): x\n');
    const r = audit(root, { sample: 0 });
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    const hit = r.findings.filter(function (f) { return f.code === 'head_object_missing'; });
    return hit.length === 1 && r.counts.critical === 1 && r.pass === false && r.head.unresolvable === true;
  });

  // v1.2 新增：git init 后未提交的空仓库是正常初始态（unborn branch），不是损坏。
  // 实测复现：git init -q /tmp/gempty && audit → 旧版 critical head_ref_broken + pass=false。
  ck('e2e_unborn_branch_ok', function () {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gra-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'refs', 'heads'), { recursive: true });
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/master\n');
    const r = audit(root, { sample: 0 });
    try { fs.rmSync(root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    const codes = r.findings.map(function (f) { return f.code; });
    return r.counts.critical === 0 &&
      r.pass === true &&
      codes.indexOf('head_unborn_branch') >= 0 &&
      codes.indexOf('head_ref_broken') < 0;
  });

  // ---- pack 完整性反事实三连：这三条是「gc 后假绿灯」的守门测试 ----
  // 造一个带真 packfile 的迷你仓库（手工写 pack + idx + 校验和），再分别破坏。
  function mkPackRepo() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'grp-'));
    const gd = path.join(root, '.git');
    fs.mkdirSync(path.join(gd, 'objects', 'pack'), { recursive: true });
    fs.mkdirSync(path.join(gd, 'refs', 'heads'), { recursive: true });
    // v1.4：HEAD 指向的对象必须真的在 pack 里（下面 idx 的 oid 是 'b'×40）
    const sha = 'b'.repeat(40);
    fs.writeFileSync(path.join(gd, 'HEAD'), 'ref: refs/heads/main\n');
    fs.writeFileSync(path.join(gd, 'refs', 'heads', 'main'), sha + '\n');
    // 最小合法 pack：12B 头（PACK + ver2 + count1）+ 1 个 blob 对象体 + 20B 尾校验和
    const body = Buffer.concat([
      Buffer.from('PACK', 'latin1'),
      Buffer.from([0, 0, 0, 2]),      // version 2
      Buffer.from([0, 0, 0, 1]),      // 1 object
      Buffer.from([0x78, 0x9c, 0x4b, 0xca, 0xc9, 0x4f, 0x01, 0x00]) // zlib("x")
    ]);
    const packSum = crypto.createHash('sha1').update(body).digest();
    const packBuf = Buffer.concat([body, packSum]);
    const base = 'pack-' + packSum.toString('hex');
    fs.writeFileSync(path.join(gd, 'objects', 'pack', base + '.pack'), packBuf, { mode: 0o644 });
    // idx：1024B fanout + 20B objid + 4B crc + 4B off + 20B packSum + 20B idxSum
    const fan = Buffer.alloc(1024, 0);
    fan.writeUInt32BE(1, 255 * 4);
    const oid = Buffer.from('b'.repeat(40), 'hex');
    const crc = Buffer.alloc(4, 0);
    const off = Buffer.alloc(4, 0);
    off.writeUInt32BE(12, 0);
    const idxBody = Buffer.concat([Buffer.from([0xff, 0x74, 0x4f, 0x63]), Buffer.from([0, 0, 0, 2]), fan, oid, crc, off, packSum]);
    const idxSum = crypto.createHash('sha1').update(idxBody).digest();
    const idxBuf = Buffer.concat([idxBody, idxSum]);
    const idxPath = path.join(gd, 'objects', 'pack', base + '.idx');
    fs.writeFileSync(idxPath, idxBuf, { mode: 0o644 });
    return { root: root, gd: gd, base: base, packPath: path.join(gd, 'objects', 'pack', base + '.pack'), idxPath: idxPath, packSum: packSum };
  }

  ck('pack_intact_passes', function () {
    const r0 = mkPackRepo();
    const r = audit(r0.root, { sample: 0 });
    try { fs.rmSync(r0.root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    // 关键：松散对象 0 个也必须验到 pack 内容，不能因为 tried=0 就放绿灯
    return r.sample.tried === 0 &&
      r.coverage.packsChecked === 1 &&
      r.coverage.packObjectsCovered === 1 &&
      r.coverage.contentVerifiedObjects === 1 &&
      r.coverage.packBad === 0 &&
      r.pass === true;
  });

  ck('pack_corrupt_bytes_caught', function () {
    const r0 = mkPackRepo();
    const fd = fs.openSync(r0.packPath, 'r+');
    fs.writeSync(fd, Buffer.from([0xff]), 0, 1, 14); // 改对象体 1 字节
    fs.closeSync(fd);
    const r = audit(r0.root, { sample: 0 });
    try { fs.rmSync(r0.root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    const f = r.findings.filter(function (x) { return x.code === 'pack_corrupt'; });
    return f.length === 1 && f[0].sev === 'critical' && r.pass === false &&
      /pack_checksum_mismatch/.test(f[0].detail);
  });

  ck('pack_idx_unpaired_caught', function () {
    const r0 = mkPackRepo();
    // 改 idx 尾部记录的 packSum 首字节 → idx 与 pack 不配对
    const fd = fs.openSync(r0.idxPath, 'r+');
    const sz = fs.fstatSync(fd).size;
    fs.writeSync(fd, Buffer.from([0xaa]), 0, 1, sz - 40);
    fs.closeSync(fd);
    const r = audit(r0.root, { sample: 0 });
    try { fs.rmSync(r0.root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    const f = r.findings.filter(function (x) { return x.code === 'pack_corrupt'; });
    return f.length === 1 && r.pass === false && /idx_pack_not_paired/.test(f[0].detail);
  });

  ck('pack_truncated_caught', function () {
    const r0 = mkPackRepo();
    const st = fs.statSync(r0.packPath);
    fs.truncateSync(r0.packPath, st.size - 20); // 砍掉尾部校验和
    const r = audit(r0.root, { sample: 0 });
    try { fs.rmSync(r0.root, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    const f = r.findings.filter(function (x) { return x.code === 'pack_corrupt'; });
    return f.length === 1 && r.pass === false;
  });

  const failures = [];
  for (let i = 0; i < T.length; i++) if (!T[i].pass) failures.push(T[i].name);
  return { total: T.length, passed: T.length - failures.length, failures: failures, detail: T };
}

// ---------------- 入口 ----------------

function main() {
  const t0 = Date.now();
  const rawArg = process.argv.length > 2 ? process.argv[2] : undefined;
  const a = parseArg(rawArg);
  // v1.3 修：无参 / 空参回退到当前工作目录，而不是直接 no_input。
  // 与 my_config_drift 的入口契约一致：在哪个目录被调用，就审计哪个目录。
  let rootSource = 'argv';
  {
    const s0 = rawArg === undefined ? '' : String(rawArg).trim();
    const argEmpty = (s0 === '' || s0 === '{}' || s0 === 'null' || s0 === '""');
    if (rawArg === undefined || argEmpty) {
      a.repo = process.cwd();
      rootSource = rawArg === undefined ? 'cwd_noargv' : 'cwd_empty';
    }
  }

  if (a.selfTest === true) {
    const sc = selfTest();
    const out = {
      schema: SCHEMA,
      ok: true,
      pass: sc.failures.length === 0,
      selfCheck: sc,
      ms: Date.now() - t0
    };
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }

  const repo = pickRepo(a);
  if (!repo) {
    const out = {
      schema: SCHEMA,
      ok: true,
      pass: false,
      errOp: 'no_input',
      repo: null,
      ms: Date.now() - t0,
      notes: USAGE
    };
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }

  let r;
  try {
    r = audit(repo, a);
    r.rootSource = rootSource;
  } catch (e) {
    r = {
      schema: SCHEMA,
      ok: true,
      pass: false,
      errOp: 'exception',
      error: String(e && e.message ? e.message : e),
      repo: repo,
      ms: Date.now() - t0
    };
  }
  process.stdout.write(JSON.stringify(r) + '\n');
}

if (require.main === module) {
  main();
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  pickRepo: pickRepo,
  clampInt: clampInt,
  findGitDir: findGitDir,
  walkFiles: walkFiles,
  scanLoose: scanLoose,
  scanPacks: scanPacks,
  scanRefs: scanRefs,
  scanHead: scanHead,
  scanReflog: scanReflog,
  scanIndex: scanIndex,
  inflateOne: inflateOne,
  audit: audit,
  selfTest: selfTest
};



