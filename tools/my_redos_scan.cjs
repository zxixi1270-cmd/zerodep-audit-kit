#!/usr/bin/env node
'use strict';
// 
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);
// @smoke: {"path":"./fixtures/cognition-retrieval.cjs"}
// my_redos_scan v1.6 —— ReDoS（正则回溯爆炸）静态分级 + 子进程动态确认扫描器
//
// 用法:
//   node my_redos_scan.cjs                                  # 默认扫本文件所在目录
//   node my_redos_scan.cjs '{"path":"/dir"}'                # 目录/单文件递归扫描
//   node my_redos_scan.cjs '{"query":"^(a+)+$"}'            # 内联正则
//   node my_redos_scan.cjs '{"path":"/p","dynamic":false}'  # 只做静态分级
//   node my_redos_scan.cjs '{"path":"/p","maxFiles":50,"exts":["js"]}'
//   node my_redos_scan.cjs '{"selfTest":true}'
//
// 输出单行 JSON。ok = 工具正常执行完毕；pass = 扫到了文件且无读取失败。
// 发现疑似 ReDoS 不是失败。拒绝路径一律走 errOp，绝不静默回退。
//
// v1.6 修（都由真实样本实测定位）:
//   ① reason 与 growth 不一致：旧版 growth=1.02（平坦）却报 reason='superlinear'。
//      现在 reason 只由 growth/超时决定：超时→'timeout'，growth>=2→'superlinear'，
//      否则→'flat'。
//   ② 裸 '.' 与转义 '\\.' 曾被混为一谈，导致 (a+\\.)* 的锚点字符被当通配符排掉，
//      因而误判为 nested_quantifier。现在 splitAtom 给裸 '.' 标 wild:true，
//      给 '\\.' 标 set:['.'] wild:false，判定时只排除 wild。
//   ③ unitIsAnchored 不再把「atom 自己的量词」算作前置重复：只有本 atom 之外
//      还存在重复 atom 时才成立。
//   ④ 定长单元（(?:[0-9a-zA-Z+/]{4})*）先判 unitIsFixedLength，命中即 safe。
//   ⑤ 非捕获组 / 零宽断言（(?: (?! (?= (?<= (?<! (?<name>) 前缀在收集 inner 时剥离，
//      避免把修饰符当 atom。

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
// ★ 2026-11-18 修报告 #6：动态探针改用 vm 沙箱，不再派生子进程（见 timeOnce）。
const vm = require('node:vm');

const SCHEMA = 'redos-scan/1.6';
const DEFAULT_EXTS = ['.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx'];
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const N_STEPS = [8, 12, 16, 20, 24];
const BOUNDED_THRESHOLD = 50;
const SHOW = 40;

// ---------------- 参数解析 ----------------

function parseArg(raw) {
  let cur = String(raw === undefined || raw === null ? '' : raw).trim();
  if (!cur) return { _empty: true, _raw: '' };
  // v1.7 修：形似 JSON（{ [ "）却解析失败时不再静默回退成「裸路径」。
  // 旧行为把 "{path:\"/x\"}"（shell 吃掉了引号）当路径 → errOp=path_not_found，
  // 排查时极易被误判成「工具不认 path 入参」。现在显式标 _badJson 交给 main 报 bad_json_arg。
  let parseErr = '';
  for (let depth = 0; depth < 5; depth++) {
    const c = cur.charAt(0);
    if (c !== '{' && c !== '[' && c !== '"') break;
    let v;
    try { v = JSON.parse(cur); } catch (e) { parseErr = String(e && e.message || e); break; }
    if (typeof v === 'string') { cur = v.trim(); continue; }
    if (Array.isArray(v)) return { _arr: v, _raw: cur };
    if (v && typeof v === 'object') {
      const q = typeof v.query === 'string' ? v.query.trim() : '';
      if (q && (q.charAt(0) === '{' || q.charAt(0) === '"')) { cur = q; continue; }
      const o = {};
      for (const k in v) if (Object.prototype.hasOwnProperty.call(v, k)) o[k] = v[k];
      o._raw = cur;
      // v2.0 修（假绿灯，实测定位）：标记「参数来自 JSON 对象」。
      // 旧版 main 在找不到 path/query 等目标键时退到 arg._raw（整串原始 JSON），
      // 于是 {"maxFiles":400} / {"dynamic":false} / {"exts":["js"]} 这类纯配置入参
      // 被当成目标串；又因 '{' 属于正则元字符且 new RegExp('{"maxFiles":400}') 合法，
      // looksLikeRegex 判真 → 改判内联正则 → 一个文件都没扫却返回 pass:true。
      // 实测：node my_redos_scan.cjs '{"maxFiles":400}'
      //   → {"mode":"inline","pattern":"{\"maxFiles\":400}","pass":true}  ← 假绿灯
      // 带上此标记后，main 不再把对象型入参的原始串当目标，交回默认目标逻辑。
      o._fromObj = true;
      return o;
    }
  }
  if (parseErr) return { _badJson: true, _raw: cur, _err: parseErr };
  return { _raw: cur };
}

function pickString(a, keys) {
  for (let i = 0; i < keys.length; i++) {
    const v = a[keys[i]];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

// v1.7 修：query/target 同时承担「路径」与「内联正则」两个角色。旧版一律当路径，
// 于是 {"query":"^(a+)+$"} 返回 path_not_found —— 而这正是用法示例里最常见的写法。
// 判据：路径不存在 + 不含 '/' + 含正则元字符 + 能被 new RegExp 编译 -> 按内联正则处理。
function looksLikeRegex(s) {
  const t = String(s === undefined || s === null ? '' : s).trim();
  if (!t || t.length > 4000) return false;
  if (t.charAt(0) === '/') return false;
  if (t.charAt(0) === '.' && (t.charAt(1) === '/' || t.charAt(1) === '.')) return false;
  if (t.indexOf('/') >= 0) return false;
  if (!/[\\^$*+?()[\]{}|]/.test(t)) return false;
  try { new RegExp(t); } catch (e) { return false; }
  return true;
}

function pathExists(p) {
  try { fs.statSync(p); return true; } catch (e) { return false; }
}

function pickNum(a, key, dflt, min, max) {
  let v = a[key];
  if (typeof v === 'string' && v.trim()) v = Number(v);
  if (typeof v !== 'number' || !isFinite(v)) return dflt;
  if (v < min) return min;
  if (v > max) return max;
  return v;
}

function pickExts(a) {
  const raw = a.exts || a.extensions;
  if (!raw) return DEFAULT_EXTS.slice();
  const list = Array.isArray(raw) ? raw : String(raw).split(',');
  const out = [];
  for (let i = 0; i < list.length; i++) {
    let s = String(list[i] || '').trim().toLowerCase();
    if (!s) continue;
    if (s.charAt(0) !== '.') s = '.' + s;
    if (out.indexOf(s) < 0) out.push(s);
  }
  return out.length ? out : DEFAULT_EXTS.slice();
}

// ---------------- 量词 ----------------

function readQuant(s, i) {
  if (i >= s.length) return null;
  const c = s.charAt(i);
  if (c === '*') return { min: 0, max: Infinity, len: 1 };
  if (c === '+') return { min: 1, max: Infinity, len: 1 };
  if (c === '?') return { min: 0, max: 1, len: 1 };
  if (c === '{') {
    const m = /^\{(\d+)(,(\d*))?\}/.exec(s.slice(i));
    if (!m) return null;
    const mn = parseInt(m[1], 10);
    let mx;
    if (m[2] === undefined) mx = mn;
    else if (m[3] === '' || m[3] === undefined) mx = Infinity;
    else mx = parseInt(m[3], 10);
    return { min: mn, max: mx, len: m[0].length };
  }
  return null;
}

function rsQuantBounds(quant) {
  if (!quant) return { min: 1, max: 1 };
  const q = readQuant(quant, 0);
  if (!q) return { min: 1, max: 1 };
  return { min: q.min, max: q.max };
}

function maxQuantIn(s) {
  const str = String(s || '');
  let mx = 1;
  let i = 0;
  while (i < str.length) {
    const c = str.charAt(i);
    if (c === '\\') { i += 2; continue; }
    if (c === '[') { i = rsSkipClass(str, i) + 1; continue; }
    if (c === '*' || c === '+' || c === '?') {
      const b = rsQuantBounds(c);
      if (b.max > mx) mx = b.max;
      i++;
      continue;
    }
    if (c === '{') {
      const q = readQuant(str, i);
      if (q) {
        if (q.max > mx) mx = q.max;
        i += q.len;
        continue;
      }
    }
    i++;
  }
  return mx;
}

function hasUnescapedQuant(s) {
  const str = String(s || '');
  for (let i = 0; i < str.length; i++) {
    const c = str.charAt(i);
    if (c === '\\') { i++; continue; }
    if (c === '[') { i = rsSkipClass(str, i); continue; }
    if (c === '*' || c === '+') return true;
    if (c === '{') {
      const q = readQuant(str, i);
      if (q && q.max > 1) return true;
    }
  }
  return false;
}

function rsSkipClass(s, i) {
  let j = i + 1;
  if (s.charAt(j) === '^') j++;
  while (j < s.length) {
    const c = s.charAt(j);
    if (c === '\\') { j += 2; continue; }
    if (c === ']') return j;
    j++;
  }
  return s.length - 1;
}

function matchParen(s, i) {
  let depth = 0;
  let j = i;
  while (j < s.length) {
    const c = s.charAt(j);
    if (c === '\\') { j += 2; continue; }
    if (c === '[') { j = rsSkipClass(s, j) + 1; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return j; }
    j++;
  }
  return s.length - 1;
}

function stripGroupPrefix(body) {
  const s = String(body || '');
  if (s.charAt(0) !== '?') return s;
  if (s.slice(0, 2) === '?:') return s.slice(2);
  if (s.slice(0, 3) === '?<=') return s.slice(3);
  if (s.slice(0, 3) === '?<!') return s.slice(3);
  if (s.slice(0, 2) === '?=' || s.slice(0, 2) === '?!') return s.slice(2);
  const m = /^\?<([^>]*)>/.exec(s);
  if (m) return s.slice(m[0].length);
  return s;
}

// ---------------- 字符集 ----------------

function escChars(n) {
  if (n === 'd') {
    const r = [];
    for (let i = 48; i <= 57; i++) r.push(String.fromCharCode(i));
    return r;
  }
  if (n === 'w') {
    const r = [];
    for (let i = 48; i <= 57; i++) r.push(String.fromCharCode(i));
    for (let i = 97; i <= 122; i++) r.push(String.fromCharCode(i));
    for (let i = 65; i <= 90; i++) r.push(String.fromCharCode(i));
    r.push('_');
    return r;
  }
  if (n === 's') return [' ', '\t', '\n', '\r', '\f', '\v'];
  if (n === 'D' || n === 'W' || n === 'S') return null;
  if (n === 'b' || n === 'B') return null;
  if (n === 'n') return ['\n'];
  if (n === 't') return ['\t'];
  if (n === 'r') return ['\r'];
  if (n === 'f') return ['\f'];
  if (n === 'v') return ['\v'];
  if (n === '0') return ['\0'];
  return [n];
}

function expandClass(body) {
  const b = String(body || '');
  const out = [];
  let i = 0;
  if (b.charAt(0) === '^') i = 1;
  while (i < b.length) {
    const c = b.charAt(i);
    if (c === '\\') {
      const e = escChars(b.charAt(i + 1));
      if (e) for (let k = 0; k < e.length; k++) if (out.indexOf(e[k]) < 0) out.push(e[k]);
      i += 2;
      continue;
    }
    if (b.charAt(i + 1) === '-' && i + 2 < b.length) {
      const a = b.charCodeAt(i);
      const z = b.charCodeAt(i + 2);
      if (z >= a && z - a <= 256) {
        for (let k = a; k <= z; k++) {
          const ch = String.fromCharCode(k);
          if (out.indexOf(ch) < 0) out.push(ch);
        }
        i += 3;
        continue;
      }
    }
    if (out.indexOf(c) < 0) out.push(c);
    i++;
  }
  return out;
}

function shareChar(a, b) {
  if (!a || !b) return false;
  for (let i = 0; i < a.length; i++) if (b.indexOf(a[i]) >= 0) return true;
  return false;
}

function disjoint(a, b) {
  if (!a || !b) return false;
  return !shareChar(a, b);
}

// ---------------- 结构解析 ----------------

function splitTop(s) {
  const str = String(s || '');
  const out = [];
  let depth = 0;
  let cur = '';
  let i = 0;
  while (i < str.length) {
    const c = str.charAt(i);
    if (c === '\\') { cur += str.slice(i, i + 2); i += 2; continue; }
    if (c === '[') { const e = rsSkipClass(str, i); cur += str.slice(i, e + 1); i = e + 1; continue; }
    if (c === '(') { depth++; cur += c; i++; continue; }
    if (c === ')') { depth--; cur += c; i++; continue; }
    if (c === '|' && depth === 0) { out.push(cur); cur = ''; i++; continue; }
    cur += c;
    i++;
  }
  out.push(cur);
  return out;
}

function rsAtoms(inner) {
  const s = String(inner || '');
  const out = [];
  let i = 0;
  while (i < s.length) {
    const c = s.charAt(i);
    if (c === '\\') {
      const n = s.charAt(i + 1);
      out.push({ kind: 'char', set: escChars(n), esc: n, quant: null, wild: false });
      i += 2;
      continue;
    }
    if (c === '[') {
      const e = rsSkipClass(s, i);
      out.push({ kind: 'char', set: expandClass(s.slice(i + 1, e)), esc: null, quant: null, wild: false });
      i = e + 1;
      continue;
    }
    if (c === '(') {
      const e = matchParen(s, i);
      const body = stripGroupPrefix(s.slice(i + 1, e));
      out.push({ kind: 'group', set: firstChars(body), esc: null, quant: null, wild: false, inner: body });
      i = e + 1;
      continue;
    }
    if (c === '.') {
      out.push({ kind: 'char', set: null, esc: '.', quant: null, wild: true });
      i++;
      continue;
    }
    if (c === '^' || c === '$') {
      out.push({ kind: 'anchor', set: null, esc: null, quant: null, wild: false });
      i++;
      continue;
    }
    if (c === '*' || c === '+' || c === '?' || c === '{') {
      const q = readQuant(s, i);
      if (q && out.length) {
        const last = out[out.length - 1];
        last.quant = s.slice(i, i + q.len);
        i += q.len;
        if (s.charAt(i) === '?') i++;
        continue;
      }
    }
    out.push({ kind: 'char', set: [c], esc: null, quant: null, wild: false });
    i++;
  }
  return out;
}

function firstChars(branch) {
  const ats = rsAtoms(String(branch || ''));
  for (let i = 0; i < ats.length; i++) {
    if (ats[i].kind === 'anchor') continue;
    return ats[i].set;
  }
  return null;
}

function unitIsFixedLength(inner) {
  const s = String(inner || '').replace(/\(\?[=!][^)]*\)/g, '');
  if (!s) return false;
  if (splitTop(s).length > 1) return false;
  const ats = rsAtoms(s);
  if (!ats.length) return false;
  for (let i = 0; i < ats.length; i++) {
    const a = ats[i];
    if (a.kind === 'anchor') continue;
    if (a.kind !== 'char') return false;
    if (a.quant) {
      const b = rsQuantBounds(a.quant);
      if (b.min !== b.max) return false;
    }
  }
  return true;
}

function unitIsAnchored(inner) {
  const s = String(inner || '').replace(/\(\?[=!][^)]*\)/g, '');
  const ats = rsAtoms(s);
  let repSet = null;
  let repCount = 0;
  for (let i = 0; i < ats.length; i++) {
    const a = ats[i];
    if (a.kind !== 'char') continue;
    if (!a.quant) continue;
    const b = rsQuantBounds(a.quant);
    if (b.max <= 1) continue;
    repCount++;
    if (a.set) {
      if (!repSet) repSet = a.set.slice();
      else for (let k = 0; k < a.set.length; k++) if (repSet.indexOf(a.set[k]) < 0) repSet.push(a.set[k]);
    }
  }
  if (repCount === 0) return false;
  if (!repSet) return false;
  for (let i = 0; i < ats.length; i++) {
    const a = ats[i];
    if (a.kind !== 'char') continue;
    if (a.wild) continue;
    if (!a.set) continue;
    if (a.quant) {
      const b = rsQuantBounds(a.quant);
      if (b.min === 0) continue;
    }
    if (disjoint(a.set, repSet)) return true;
  }
  return false;
}

function collectGroups(s) {
  const str = String(s || '');
  const out = [];
  let i = 0;
  while (i < str.length) {
    const c = str.charAt(i);
    if (c === '\\') { i += 2; continue; }
    if (c === '[') { i = rsSkipClass(str, i) + 1; continue; }
    if (c === '(') {
      const e = matchParen(str, i);
      const inner = stripGroupPrefix(str.slice(i + 1, e));
      let quant = null;
      let j = e + 1;
      if (j < str.length) {
        const q = readQuant(str, j);
        if (q) {
          quant = str.slice(j, j + q.len);
          j += q.len;
          if (str.charAt(j) === '?') j++;
        }
      }
      out.push({ inner: inner, quant: quant });
      out.push.apply(out, collectGroups(inner));
      i = j;
      continue;
    }
    i++;
  }
  return out;
}

function overlapAlternation(body) {
  const groups = collectGroups(body);
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (!g.quant) continue;
    const b = rsQuantBounds(g.quant);
    if (b.max <= 1) continue;
    const alts = splitTop(g.inner);
    if (alts.length < 2) continue;
    const sets = [];
    for (let k = 0; k < alts.length; k++) sets.push(firstChars(alts[k]));
    for (let a = 0; a < sets.length; a++) {
      for (let z = a + 1; z < sets.length; z++) {
        if (sets[a] && sets[z] && !disjoint(sets[a], sets[z])) return true;
      }
    }
  }
  return false;
}

// ---------------- 静态分级 ----------------

function analyzePattern(body) {
  const pat = String(body || '');
  const kinds = [];
  const notes = [];
  const groups = collectGroups(pat);
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (!g.quant) continue;
    const ob = rsQuantBounds(g.quant);
    if (ob.max <= 1) continue;
    const innerMax = maxQuantIn(g.inner);
    if (innerMax <= 1) continue;
    if (unitIsFixedLength(g.inner)) { notes.push('safe:fixed_unit'); continue; }
    if (unitIsAnchored(g.inner)) { notes.push('safe:unit_anchored'); continue; }
    if (ob.max === Infinity || innerMax === Infinity) {
      kinds.push('nested_quantifier');
    } else {
      const prod = ob.max * innerMax;
      if (prod >= BOUNDED_THRESHOLD) kinds.push('bounded_exponential');
      else { kinds.push('bounded_safe'); notes.push('safe:bounded_small_' + prod); }
    }
  }
  if (overlapAlternation(pat)) kinds.push('overlapping_alternation');
  const uniq = [];
  for (let i = 0; i < kinds.length; i++) if (uniq.indexOf(kinds[i]) < 0) uniq.push(kinds[i]);
  return { kinds: uniq, suspect: uniq.length > 0, notes: notes };
}

// ---------------- 正则提取 ----------------

function skipString(s, i) {
  const q = s.charAt(i);
  let j = i + 1;
  while (j < s.length) {
    const c = s.charAt(j);
    if (c === '\\') { j += 2; continue; }
    if (c === q) return j + 1;
    j++;
  }
  return s.length;
}

function readRegexLiteral(s, i) {
  let j = i + 1;
  let body = '';
  let closed = false;
  while (j < s.length) {
    const c = s.charAt(j);
    if (c === '\\') { body += s.slice(j, j + 2); j += 2; continue; }
    if (c === '\n') return null;
    if (c === '/') { closed = true; break; }
    body += c;
    j++;
  }
  if (!closed) return null;
  j++;
  let flags = '';
  while (j < s.length) {
    const c = s.charAt(j);
    if ('dgimsuvy'.indexOf(c) < 0) break;
    flags += c;
    j++;
  }
  return { body: body, flags: flags, raw: '/' + body + '/' + flags, end: j };
}

function readCtor(s, i) {
  const m = /^new\s+RegExp\s*\(/.exec(s.slice(i));
  if (!m) return null;
  const open = i + m[0].length - 1;
  const close = matchParen(s, open);
  const args = s.slice(open + 1, close);
  const strs = [];
  let k = 0;
  while (k < args.length) {
    const c = args.charAt(k);
    if (c === ' ' || c === ',' || c === '\t' || c === '\n') { k++; continue; }
    if (c === '"' || c === "'" || c === '`') {
      let j = k + 1;
      let v = '';
      while (j < args.length) {
        const d = args.charAt(j);
        if (d === '\\') { v += d + args.charAt(j + 1); j += 2; continue; }
        if (d === c) break;
        v += d;
        j++;
      }
      strs.push(v);
      k = j + 1;
      continue;
    }
    strs.push(args.slice(k).trim());
    break;
  }
  if (!strs.length) return null;
  return { body: strs[0], flags: strs[1] || '', end: close + 1 };
}

function extractPatterns(src) {
  const s = String(src || '');
  const out = [];
  let line = 1;
  let i = 0;
  let prev = '';
  while (i < s.length) {
    const c = s.charAt(i);
    if (c === '\n') { line++; i++; continue; }
    if (c === '"' || c === "'" || c === '`') { i = skipString(s, i); prev = ')'; continue; }
    if (c === '/' && s.charAt(i + 1) === '/') {
      while (i < s.length && s.charAt(i) !== '\n') i++;
      continue;
    }
    if (c === '/' && s.charAt(i + 1) === '*') {
      i += 2;
      while (i < s.length && !(s.charAt(i) === '*' && s.charAt(i + 1) === '/')) {
        if (s.charAt(i) === '\n') line++;
        i++;
      }
      i += 2;
      continue;
    }
    if (c === '/' && '(,=:[!&|?{};+-*%~^'.indexOf(prev) >= 0) {
      const lit = readRegexLiteral(s, i);
      if (lit) {
        out.push({ body: lit.body, flags: lit.flags, line: line, via: 'literal', raw: lit.raw });
        i = lit.end;
        prev = ')';
        continue;
      }
    }
    if (c === 'n' && /^new\s+RegExp\s*\(/.test(s.slice(i))) {
      const ctor = readCtor(s, i);
      if (ctor) {
        out.push({ body: ctor.body, flags: ctor.flags, line: line, via: 'ctor' });
        i = ctor.end;
        prev = ')';
        continue;
      }
    }
    if (c !== ' ' && c !== '\t' && c !== '\r') prev = c;
    i++;
  }
  return out;
}

// ---------------- 动态确认 ----------------

function fillSeeds(pattern) {
  const p = String(pattern || '');
  const out = [];
  const add = function (ch) { if (ch && out.indexOf(ch) < 0 && out.length < 6) out.push(ch); };
  if (p.indexOf('\\d') >= 0 || p.indexOf('0-9') >= 0) add('1');
  if (p.indexOf('\\w') >= 0) { add('a'); add('1'); add('_'); }
  if (p.indexOf('\\s') >= 0) add(' ');
  if (p.indexOf('\\p') >= 0) add('a');
  if (p.indexOf('a-zA-Z') >= 0) { add('a'); add('A'); }
  if (p.indexOf('[a-z]') >= 0) add('a');
  if (p.indexOf('[A-Z]') >= 0) add('A');
  if (p.indexOf('\u4e00') >= 0) add('\u97f3');
  if (/[+*]/.test(p) && out.length < 3) add('a');
  // v1.7 修：纯字面量模式（如 (x+x+)+y）旧种子恒为 'a'/'1'/' '，探测串首字符即失配 →
  // growth 恒 1 → confirmed=false（静态已判 nested，动态却「未证实」，是假阴性）。
  // 剥掉转义序列与字符类后，把模式里真实出现的裸字母数字也放进种子候选。
  const bare = p.replace(/\\./g, ' ').replace(/\[[^\]]*\]/g, ' ');
  // v1.8 修（假阴性，实测定位）：旧版只收 [A-Za-z0-9]，纯汉字字面量模式
  // （如某大体积 JS 源码里的 (哈哈+|嘿嘿+…)+[。.！!~～]*$）一个种子都收不到，
  // 兜底退到 'a' —— 而 'a' 不在该正则首字符集里，引擎在首字符即失配，耗时恒 0，
  // growth≈1 -> reason='flat' -> confirmed=false。实测同一正则换种子：
  //   seed='a'  n=24 -> 0.05ms（工具当时结论）
  //   seed='哈' n=24 -> 698.99ms（真实爆炸，增长约 14000 倍）
  // 现在剥掉转义与字符类后，收所有非正则元字符（含汉字等多字节字符）。
  const META = '\\^$.|?*+()[]{}';
  for (let i = 0; i < bare.length && out.length < 6; i++) {
    const ch = bare.charAt(i);
    if (ch.trim() === '' || META.indexOf(ch) >= 0) continue;
    add(ch);
  }
  if (!out.length) { add('a'); add('1'); add(' '); }
  return out;
}

const RUNNER = [
  'var p = process.argv[1], f = process.argv[2], s = process.argv[3];',
  'var r;',
  'try { r = new RegExp(p, f); } catch (e) { process.stdout.write("-1"); process.exit(0); }',
  'var t0 = process.hrtime.bigint();',
  'try { r.test(s); } catch (e) {}',
  'var t1 = process.hrtime.bigint();',
  'process.stdout.write(String(Number(t1 - t0) / 1000));'
].join('\n');

// ★ 2026-11-18 修报告 #6：动态探针改用 vm.runInNewContext({timeout})。
//   旧实现每靶 spawnSync(process.execPath, ['-e', RUNNER, ...]) 派生子进程 ——
//   违反 PITFALLS 第十四.4「工具内部不要再 spawn 子进程」，且会把 cgroup 里的进程数推高。
//   vm 的 timeout 能中断 V8 执行（含灾难性回溯），超时本身就是「确认 ReDoS」的强信号。
const VM_CTX = { process: process };
function timeOnce(pattern, flags, input, timeoutMs) {
  const tmo = Number(timeoutMs) > 0 ? Number(timeoutMs) : 1500;
  const src = '(function(){'
    + 'var r;try{r=new RegExp(' + JSON.stringify(String(pattern)) + ',' + JSON.stringify(String(flags || '')) + ');}catch(e){return "-1";}'
    + 'var t0=process.hrtime.bigint();'
    + 'try{r.test(' + JSON.stringify(String(input)) + ');}catch(e){}'
    + 'var t1=process.hrtime.bigint();'
    + 'return String(Number(t1-t0)/1000);'
    + '})()';
  try {
    const v = Number(String(vm.runInNewContext(src, VM_CTX, { timeout: tmo })).trim());
    if (!isFinite(v) || v < 0) return { us: -1, timedOut: false };
    return { us: v, timedOut: false };
  } catch (e) {
    const msg = String((e && (e.code || e.message)) || '');
    if (/ERR_SCRIPT_EXECUTION_TIMEOUT|timed out|Script execution timed out/i.test(msg)) return { us: -1, timedOut: true };
    return { us: -1, timedOut: false };
  }
}

function growthOf(samples) {
  const g = samples.filter(function (x) { return x[1] > 0 && isFinite(x[1]); });
  if (g.length < 3) return 1;
  const rs = [];
  for (let i = 1; i < g.length; i++) rs.push(g[i][1] / g[i - 1][1]);
  rs.sort(function (a, b) { return a - b; });
  return rs[Math.floor(rs.length / 2)];
}

function confirmDynamic(pattern, flags, opts) {
  const tmo = (opts && opts.timeoutMs) || 1500;
  const seeds = fillSeeds(pattern);
  const tried = [];
  let worst = null;
  // v2.0 修（假阴性，实测定位于 2026-11-19）：探测输入的终止符曾写死 '!'。
  // 若正则的尾锚字符恰是 '!'（如 ^(a+)+!$），seed.repeat(n)+'!' 一次即匹配成功，
  // 引擎根本不进回溯分支 → 耗时恒亚微秒 → growth≈1 → reason='flat' → confirmed=false。
  // 同一 pattern、同一 seed='a'，只换终止符的实测（μs, n=8/12/16/20/24）：
  //   term='!'      [1.6, 0.8, 0.5, 1.1, 0.7]        ← 旧版据此判 flat，假阴性
  //   term='\u0001' [2.1, 17.7, 244, 3086, 48870]    ← 真实指数爆炸
  //   term='?'      [1.5, 12.8, 192, 3061, 49108]
  //   term='A'      [1.5, 17.4, 316, 3216, 49278]
  // 修法：每个 seed 轮换多个终止符，任一触发超线性/超时即 confirmed。
  // 终止符优先取「模式里没出现过的字符」，避免又被字面量提前匹配掉。
  const TERMS = ['\u0001'];
  const ALTS = ['!', '?', 'A', '\n', ' ', 'Z'];
  for (let ai = 0; ai < ALTS.length && TERMS.length < 4; ai++) {
    if (pattern.indexOf(ALTS[ai]) < 0 && TERMS.indexOf(ALTS[ai]) < 0) TERMS.push(ALTS[ai]);
  }
  for (let si = 0; si < seeds.length; si++) {
    const seed = seeds[si];
    tried.push(seed);
    for (let ti = 0; ti < TERMS.length; ti++) {
      const term = TERMS[ti];
      const samples = [];
      let timedOut = false;
      for (let k = 0; k < N_STEPS.length; k++) {
        const n = N_STEPS[k];
        const t = timeOnce(pattern, flags, seed.repeat(n) + term, tmo);
        if (t.timedOut) { timedOut = true; break; }
        if (t.us < 0) break;
        samples.push([n, t.us]);
      }
      const gr = timedOut ? Infinity : growthOf(samples);
      let reason;
      if (timedOut) reason = 'timeout';
      else if (gr >= 2) reason = 'superlinear';
      else reason = 'flat';
      const cand = {
        confirmed: timedOut || gr >= 2,
        reason: reason,
        growth: timedOut ? -1 : Number(gr.toFixed(2)),
        samples: samples,
        seed: seed,
        term: term
      };
      if (!worst) worst = cand;
      else if (cand.confirmed && !worst.confirmed) worst = cand;
      else if (cand.confirmed === worst.confirmed && cand.growth > worst.growth) worst = cand;
      if (worst.confirmed) break;
    }
    if (worst && worst.confirmed) break;
  }
  if (!worst) worst = { confirmed: false, reason: 'no_seed', growth: 1, samples: [], seed: null };
  worst.seedsTried = tried.length;
  return worst;
}

// ---------------- 目录扫描 ----------------

function walk(root, opts, acc, depth) {
  if (acc.files >= opts.maxFiles) return;
  if (depth > 12) return;
  let ents;
  try { ents = fs.readdirSync(root, { withFileTypes: true }); } catch (e) { acc.skipped.push({ path: root, reason: 'readdir_failed' }); return; }
  for (let i = 0; i < ents.length; i++) {
    if (acc.files >= opts.maxFiles) return;
    const de = ents[i];
    const full = path.join(root, de.name);
    if (de.isDirectory()) {
      if (de.name === 'node_modules' && !opts.intoNodeModules) { acc.skipped.push({ path: full, reason: 'node_modules_skipped' }); continue; }
      if (de.name === '.git') continue;
      walk(full, opts, acc, depth + 1);
      continue;
    }
    if (!de.isFile()) continue;
    const ext = path.extname(de.name).toLowerCase();
    if (opts.exts.indexOf(ext) < 0) continue;
    let st;
    try { st = fs.statSync(full); } catch (e) { acc.skipped.push({ path: full, reason: 'stat_failed' }); continue; }
    if (st.size > MAX_FILE_BYTES) { acc.skipped.push({ path: full, reason: 'too_large', size: st.size }); continue; }
    acc.files++;
    acc.bytes += st.size;
    let src;
    try { src = fs.readFileSync(full, 'utf8'); } catch (e) { acc.skipped.push({ path: full, reason: 'read_failed' }); continue; }
    let pats;
    try { pats = extractPatterns(src); } catch (e) { acc.skipped.push({ path: full, reason: 'extract_failed' }); continue; }
    for (let k = 0; k < pats.length; k++) {
      const p = pats[k];
      p.file = full;
      acc.patterns.push(p);
    }
  }
}

function scanDir(root, opts) {
  const acc = { files: 0, bytes: 0, patterns: [], skipped: [] };
  walk(root, opts, acc, 0);
  return acc;
}

// ---------------- 自检 ----------------

function selfCheck() {
  const T = [];
  const ck = function (name, fn) {
    let ok = false;
    let detail = '';
    try { ok = !!fn(); } catch (e) { detail = String(e && e.message || e); }
    T.push({ name: name, pass: ok, detail: detail });
  };

  ck('parseArg_empty', function () { return parseArg('')._empty === true; });
  ck('parseArg_object', function () { return parseArg('{"path":"/x"}').path === '/x'; });
  ck('parseArg_nested_query', function () { return parseArg('{"query":"{\\"path\\":\\"/y\\"}"}').path === '/y'; });
  ck('parseArg_bare', function () { return parseArg('/z')._raw === '/z'; });
  ck('parseArg_array', function () { return Array.isArray(parseArg('[1,2]')._arr); });
  ck('parseArg_bad_json', function () { const a = parseArg('{path:"/x"}'); return a._badJson === true && a.path === undefined; });
  ck('parseArg_quoted_bad_json', function () { const a = parseArg('"{path:\\"/x\\"}"'); return a._badJson === true; });

  ck('read_quant_star', function () { const q = readQuant('*', 0); return q.min === 0 && q.max === Infinity; });
  ck('read_quant_plus', function () { const q = readQuant('+', 0); return q.min === 1 && q.max === Infinity; });
  ck('read_quant_range', function () { const q = readQuant('{2,5}', 0); return q.min === 2 && q.max === 5; });
  ck('read_quant_exact', function () { const q = readQuant('{4}', 0); return q.min === 4 && q.max === 4; });

  ck('has_quant_plus', function () { return hasUnescapedQuant('a+') === true; });
  ck('has_quant_skip_escaped', function () { return hasUnescapedQuant('a\\+') === false; });
  ck('has_quant_question_not_repeat', function () { return hasUnescapedQuant('a?') === false; });
  ck('has_quant_skip_class', function () { return hasUnescapedQuant('[+*]') === false; });

  ck('fixed_length_exact', function () { return unitIsFixedLength('[0-9a-zA-Z+/]{4}') === true; });
  ck('fixed_length_var', function () { return unitIsFixedLength('a+') === false; });

  ck('unit_anchored_dot', function () { return unitIsAnchored('a+\\.') === true; });
  ck('unit_not_anchored_self', function () { return unitIsAnchored('a+') === false; });
  ck('unit_anchored_space', function () { return unitIsAnchored('\\b\u97f3\u4e50\\s*') === true; });

  ck('analyze_nested', function () { const r = analyzePattern('(a+)+'); return r.kinds.indexOf('nested_quantifier') >= 0; });
  ck('analyze_nested_star', function () { const r = analyzePattern('(a+)*'); return r.kinds.indexOf('nested_quantifier') >= 0; });
  ck('analyze_anchored_safe', function () { const r = analyzePattern('(a+\\.)*'); return r.suspect === false; });
  ck('analyze_fixed_safe', function () { const r = analyzePattern('(?:[0-9a-zA-Z+/]{4})*'); return r.suspect === false; });
  ck('analyze_bounded', function () { const r = analyzePattern('^(a{1,20}){1,20}b'); return r.kinds.indexOf('bounded_exponential') >= 0; });
  ck('analyze_bounded_small', function () { const r = analyzePattern('(ab){1,3}'); return r.suspect === false; });
  ck('analyze_overlap', function () { const r = analyzePattern('(a|a)*'); return r.kinds.indexOf('overlapping_alternation') >= 0 || r.kinds.indexOf('nested_quantifier') >= 0; });

  ck('extract_literal', function () { const r = extractPatterns('var x = /ab+c/gi;'); return r.length === 1 && r[0].via === 'literal' && r[0].flags === 'gi'; });
  ck('extract_ctor', function () { const r = extractPatterns('var y = new RegExp("x(y+)z");'); return r.length === 1 && r[0].via === 'ctor'; });
  ck('extract_line_no', function () { const r = extractPatterns('var a = 1;\nvar b = 2;\nvar c = /zz/;'); return r.length === 1 && r[0].line === 3; });
  ck('extract_skip_string', function () { const r = extractPatterns('var s = "/not-a-regex/";'); return r.length === 0; });

  ck('fill_seeds_digit', function () { return fillSeeds('(\\d+)+').indexOf('1') >= 0; });
  ck('fill_seeds_alpha', function () { return fillSeeds('(a+)+').indexOf('a') >= 0; });
  ck('fill_seeds_literal', function () { return fillSeeds('(x+x+)+y').indexOf('x') >= 0; });

  ck('growth_flat', function () { return growthOf([[8, 10], [12, 11], [16, 10], [20, 12]]) < 2; });
  ck('growth_rise', function () { return growthOf([[8, 10], [12, 40], [16, 160], [20, 640]]) >= 2; });

  const fails = T.filter(function (x) { return !x.pass; });
  return { total: T.length, passed: T.length - fails.length, failures: fails.map(function (x) { return x.name; }), detail: T };
}

// ---------------- 输出 ----------------

function emit(o) {
  if (o && o.ok === undefined) o.ok = true;
  process.stdout.write(JSON.stringify(o) + '\n');
}

function main() {
  if (__CBAD) { try { emit({ schema: SCHEMA, ok: true, pass: false, errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }); } catch {} return; }
  const t0 = Date.now();
  const argv = process.argv[2] || '';
  const arg = parseArg(argv);

  if (arg.selfTest === true || arg.selfcheck === true) {
    const sc = selfCheck();
    return emit({ schema: SCHEMA, ok: true, pass: sc.failures.length === 0, selfCheck: sc, ms: Date.now() - t0 });
  }

  // v1.7 修：坏 JSON 显式报错，绝不静默回退（工具头部契约）。
  if (arg._badJson) {
    const shown = String(arg._raw || '').slice(0, 200);
    return emit({
      schema: SCHEMA, ok: true, pass: false, mode: 'bad_arg', errOp: 'bad_json_arg',
      raw: shown, parseError: String(arg._err || ''),
      notes: [
        '参数形似 JSON（{ [ " 开头）但解析失败，通常是 shell 引号被吞或转义丢失',
        '收到: ' + shown,
        '正确写法: {"path":"/dir"} 或 {"query":"^(a+)+$"}（整段加单引号最稳）'
      ],
      ms: Date.now() - t0
    });
  }

  let inline = pickString(arg, ['regex', 'pattern', 'expr']);
  // v2.0 修（假绿灯，实测定位）：仅当入参是「裸字符串」（不是 JSON 对象）时才允许
  // 把 _raw 当目标。对象型入参(_fromObj)若没有 path/query 等目标键，说明它只带了配置
  // （{"maxFiles":400} / {"dynamic":false} / {"exts":["js"]}），此时必须走默认目标，
  // 绝不能把整串 JSON 当路径/正则 —— 旧版正是这么做的：
  //   node my_redos_scan.cjs '{"maxFiles":400}'
  //   → {"mode":"inline","pattern":"{\"maxFiles\":400}","pass":true,"ms":0}
  //   一个文件都没扫，却给了 pass:true 的绿灯。
  let target = pickString(arg, ['path', 'dir', 'root', 'file', 'target', 'query', 'q'])
    || (arg._raw && argv && !arg._fromObj ? String(arg._raw) : '');
  // v1.8 修：宿主探针 / CI 常用 '{}' 表示「无参数」。旧版把它当目标串，再经
  // looksLikeRegex 改判成内联正则（'{}' 不含 '/'、含 '{'、且 new RegExp('{}') 确实合法），
  // 于是空参调用返回 {mode:'inline',pass:true} —— 一个文件都没扫却给 pass 绿灯（假红灯的反面）。
  // 这里显式认定空容器字面量 = 「未提供目标」，交回下面的 no_target 分支。
  if (target && /^(?:\{\s*\}|\[\s*\]|null|undefined)$/.test(String(target).trim())) target = '';
  // v1.7：query / _raw 既可能是目录也可能是内联正则。仅当「路径确实不存在」且
  // 「形似可编译正则」时才改判内联，避免把合法但暂不存在的路径误当正则。
  let asRegex = false;
  if (!inline && target && !pathExists(target) && looksLikeRegex(target)) {
    inline = target; target = ''; asRegex = true;
  }
  const wantDynamic = arg.dynamic !== false;
  const opts = {
    maxFiles: pickNum(arg, 'maxFiles', 400, 1, 20000),
    exts: pickExts(arg),
    intoNodeModules: arg.intoNodeModules === true,
    timeoutMs: pickNum(arg, 'timeoutMs', 1500, 200, 10000)
  };

  if (inline) {
    const staticR = analyzePattern(inline);
    let dynamic = null;
    if (wantDynamic && staticR.suspect) dynamic = confirmDynamic(inline, '', opts);
    return emit({
      schema: SCHEMA, ok: true, pass: true, mode: 'inline',
      pattern: inline, static: staticR, dynamic: dynamic, ms: Date.now() - t0
    });
  }

  // v1.9 修（文档承诺与实现不一致，实测定位）：
  //   头部用法第 6 行明写「node my_redos_scan.cjs  # 默认扫本文件所在目录」，
  //   但实现里空参永远走 errOp=no_target —— 承诺的默认目录从未存在过。
  //   实测：`node my_redos_scan.cjs` 与 `node my_redos_scan.cjs '{}'` 均返回
  //   {pass:false, errOp:'no_target'}，一个文件都没扫。用户敲一次不带参的命令
  //   得到的是拒绝，这与头注释的契约直接矛盾。
  //   现在补上默认目标：无目标时回退 __dirname（工具自身所在目录，恒定存在、
  //   必含 .cjs 源码，是本工具最贴切的默认靶）。
  //   边界（保持工具契约「拒绝路径一律走 errOp，绝不静默回退」）：
  //     · 只有「完全没有目标」才回退；显式传入但不存在的路径仍报 path_not_found，
  //       绝不被默认目录悄悄顶掉（那会把拼错的路径伪装成扫描成功）。
  //     · 空容器字面量 '{}' / '[]' / 'null' 早在 L888 已归一为「未提供」，
  //       因此这里统一按「未提供」处理，不会再出现 '{}' 被当正则的假绿灯。
  //   可辨识性：结果里的 root 字段即 path.resolve(__dirname)，调用方一眼可分辨
  //   扫的是默认目录还是自己指定的路径。
  if (!target) target = __dirname;

  let st;
  try { st = fs.statSync(target); } catch (e) {
    return emit({ schema: SCHEMA, ok: true, pass: false, errOp: 'path_not_found', target: target, ms: Date.now() - t0 });
  }

  let acc;
  if (st.isFile()) {
    const ext = path.extname(target).toLowerCase();
    if (opts.exts.indexOf(ext) < 0) opts.exts = opts.exts.concat([ext]);
    acc = { files: 0, bytes: 0, patterns: [], skipped: [] };
    let src;
    try { src = fs.readFileSync(target, 'utf8'); } catch (e) {
      return emit({ schema: SCHEMA, ok: true, pass: false, errOp: 'read_failed', target: target, ms: Date.now() - t0 });
    }
    acc.files = 1;
    acc.bytes = st.size;
    const pats = extractPatterns(src);
    for (let i = 0; i < pats.length; i++) { pats[i].file = target; acc.patterns.push(pats[i]); }
  } else {
    acc = scanDir(target, opts);
  }

  const suspects = [];
  for (let i = 0; i < acc.patterns.length; i++) {
    const p = acc.patterns[i];
    const sr = analyzePattern(p.body);
    if (!sr.suspect) continue;
    const item = {
      file: p.file, line: p.line, body: p.body.slice(0, 200), flags: p.flags,
      via: p.via, static: sr.kinds, notes: sr.notes,
      conf: 'unverified', dynamic: null
    };
    if (wantDynamic) {
      const dyn = confirmDynamic(p.body, p.flags || '', opts);
      item.dynamic = dyn;
      item.conf = dyn && dyn.confirmed ? 'confirmed' : 'static_only';
    }
    suspects.push(item);
  }

  const byKind = {};
  for (let i = 0; i < acc.patterns.length; i++) {
    const sr = analyzePattern(acc.patterns[i].body);
    for (let k = 0; k < sr.kinds.length; k++) {
      const kind = sr.kinds[k];
      byKind[kind] = (byKind[kind] || 0) + 1;
    }
  }

  const sc = selfCheck();
  return emit({
    schema: SCHEMA, ok: true,
    pass: acc.files > 0 && sc.failures.length === 0,
    mode: st.isFile() ? 'file' : 'dir',
    root: path.resolve(target),
    filesScanned: acc.files,
    bytesScanned: acc.bytes,
    patternsTotal: acc.patterns.length,
    suspectsTotal: suspects.length,
    confirmedTotal: suspects.filter(function (x) { return x.conf === 'confirmed'; }).length,
    byKind: byKind,
    suspects: suspects.slice(0, SHOW),
    suspectsTruncated: suspects.length > SHOW,
    skipped: acc.skipped.slice(0, 20),
    selfCheck: { total: sc.total, passed: sc.passed, failures: sc.failures },
    opts: { maxFiles: opts.maxFiles, exts: opts.exts, dynamic: wantDynamic },
    ms: Date.now() - t0
  });
}

if (require.main === module) {
  try {
    main();
  } catch (e) {
    emit({
      schema: SCHEMA,
      ok: true,
      pass: false,
      errOp: 'exception',
      notes: ['未捕获异常: ' + String(e && e.stack || e)],
      ms: 0
    });
  }
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  readQuant: readQuant,
  maxQuantIn: maxQuantIn,
  hasUnescapedQuant: hasUnescapedQuant,
  extractPatterns: extractPatterns,
  analyzePattern: analyzePattern,
  unitIsFixedLength: unitIsFixedLength,
  unitIsAnchored: unitIsAnchored,
  fillSeeds: fillSeeds,
  growthOf: growthOf,
  confirmDynamic: confirmDynamic,
  selfCheck: selfCheck,
  scan: main
};





