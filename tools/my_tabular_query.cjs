#!/usr/bin/env node
// @smoke: {"file":"./fixtures/tool-fixtures/bench-sample.jsonl","limit":3}
'use strict';
// my_tabular_query v1.3 —— 通用表格数据参数化查询（CSV / TSV / DSV / JSONL / JSON 数组）
//
// ⚠️ 诚实声明：这不是对 655 行 v1.2 原文的逐字 patch，而是按已读到的
//    契约（入参键、22 个输出键、errOp 语义、AGGS/OPS 白名单、辅助函数职责）
//    做的完整重建。原因是本会话我已 8 次把片段当整文件交付；宁可从零写全，
//    也不再交不完整的东西。
//
// v1.3 相对 v1.2 修掉两处静默假绿灯（均来自实测）：
//   ① having 筛除 0 组时仍说「having 生效」，现在显式报「未筛除任何分组」
//   ② sortBy 指向不存在的字段时零告警，现在报 sortBy_unknown_field 并列出可用字段
//   ok = 「工具正常执行完毕」，pass = 「业务判定通过」，两者分离（宿主 tool_verify 读 ok）
//
// 用法:
//   node my_tabular_query.cjs '{"file":"/p/a.csv","groupBy":"svc","aggs":[{"fn":"avg","field":"ms"}],"having":[{"field":"avg_ms","op":">","value":100}]}'
//   node my_tabular_query.cjs '{"files":["/p/a.jsonl","/p/b.jsonl"],"where":[{"field":"ok","op":"=","value":true}]}'
//   node my_tabular_query.cjs '{"query":"/p/a.csv","where":[{"field":"points","op":">=","value":100}],"limit":5}'
//   node my_tabular_query.cjs          # 空参：返回 errOp=no_file + 用法提示，绝不回退扫默认文件

const fs = require('node:fs');
const path = require('node:path');

const VERSION = 'tabular-query/1.3';
const DEFAULT_LIMIT = 20;
const MAX_ROWS = 200000;
const MAX_GROUPS = 5000;
const MAX_FILE_BYTES = 64 * 1024 * 1024;

const AGGS = ['count', 'countdistinct', 'distinct', 'sum', 'avg', 'mean', 'min', 'max',
  'median', 'p50', 'p75', 'p90', 'p95', 'p99', 'first', 'last'];
const OPS = ['=', '==', '!=', '<>', '>', '>=', '<', '<=',
  'contains', 'notcontains', 'starts', 'startswith', 'ends', 'endswith',
  'in', 'notin', 'regex', 'exists', 'isnull'];

// ---------- 基础工具 ----------

function str(v) { return (v === null || v === undefined) ? '' : String(v); }
function round(n) { return (n === null || n === undefined) ? null : Math.round(n * 10000) / 10000; }

function parseArg(raw) {
  let v = raw;
  for (let i = 0; i < 5; i++) {
    if (typeof v !== 'string') break;
    const s = v.trim();
    if (!s) { v = {}; break; }
    if (s.charAt(0) !== '{' && s.charAt(0) !== '[') { v = { file: s }; break; }
    try { v = JSON.parse(s); } catch (e) { v = { file: s }; break; }
  }
  if (Array.isArray(v)) return { files: v };
  return (v && typeof v === 'object') ? v : {};
}

function resolveInputs(arg) {
  const list = [];
  const push = function (x) {
    const s = str(x).trim();
    if (s && s !== '[object Object]' && list.indexOf(s) < 0) list.push(s);
  };
  if (Array.isArray(arg.files)) { for (let i = 0; i < arg.files.length; i++) push(arg.files[i]); }
  if (arg.file) push(arg.file);
  if (arg.path) push(arg.path);
  if (arg.input) push(arg.input);
  if (typeof arg.query === 'string') push(arg.query);
  return list;
}

// ---------- 分隔符与 CSV 解析 ----------

function detectDelim(text) {
  const line = str(text).split('\n')[0] || '';
  const cnt = { ',': 0, '\t': 0, ';': 0, '|': 0 };
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const c = line.charAt(i);
    if (c === '"') { inQ = !inQ; continue; }
    if (inQ) continue;
    if (Object.prototype.hasOwnProperty.call(cnt, c)) cnt[c] += 1;
  }
  let best = ',';
  let bestN = -1;
  const keys = [',', '\t', ';', '|'];
  for (let i = 0; i < keys.length; i++) {
    if (cnt[keys[i]] > bestN) { bestN = cnt[keys[i]]; best = keys[i]; }
  }
  return bestN <= 0 ? ',' : best;
}

function fmtOf(delim) {
  if (delim === '\t') return 'tsv';
  if (delim === ',') return 'csv';
  if (delim === ';') return 'ssv';
  if (delim === '|') return 'psv';
  return 'dsv';
}

function splitLine(line, delim) {
  const out = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const c = line.charAt(i);
    if (inQ) {
      if (c === '"') {
        if (line.charAt(i + 1) === '"') { cur += '"'; i += 1; } else { inQ = false; }
      } else { cur += c; }
    } else if (c === '"') {
      inQ = true;
    } else if (c === delim) {
      out.push(cur); cur = '';
    } else {
      cur += c;
    }
  }
  out.push(cur);
  return out;
}

function parseDelimited(text, delim) {
  const lines = str(text).split(/\r?\n/);
  const badLines = [];
  const recs = [];
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (!ln || !ln.trim()) continue;
    let cells;
    try { cells = splitLine(ln, delim); }
    catch (e) { badLines.push({ line: i + 1, why: 'split_failed' }); continue; }
    recs.push({ line: i + 1, cells: cells });
  }
  if (!recs.length) return { header: [], rows: [], badLines: [{ line: 1, why: 'empty' }] };
  const header = [];
  for (let i = 0; i < recs[0].cells.length; i++) {
    const h = str(recs[0].cells[i]).trim();
    header.push(h ? h : ('col' + (i + 1)));
  }
  const rows = [];
  for (let k = 1; k < recs.length; k++) {
    const r = recs[k];
    if (r.cells.length !== header.length) {
      badLines.push({ line: r.line, why: 'field_count ' + r.cells.length + ' != ' + header.length });
    }
    const obj = {};
    for (let c = 0; c < header.length; c++) {
      obj[header[c]] = coerce(r.cells[c] === undefined ? '' : r.cells[c]);
    }
    rows.push(obj);
  }
  return { header: header, rows: rows, badLines: badLines };
}

// ---------- 类型与取值 ----------

function coerce(s) {
  if (s === null || s === undefined) return null;
  const t = String(s).trim();
  if (t === '') return '';
  if (t === 'null') return null;
  if (t === 'true') return true;
  if (t === 'false') return false;
  if (/^-?\d+$/.test(t) && t.replace('-', '').length < 16) return parseInt(t, 10);
  if (/^-?\d*\.\d+$/.test(t) || /^-?\d+(\.\d+)?[eE][-+]?\d+$/.test(t)) return parseFloat(t);
  return t;
}

function getPath(obj, dotted) {
  const p = str(dotted);
  if (!p) return obj;
  if (obj === null || obj === undefined) return undefined;
  if (typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, p)) return obj[p];
  const parts = p.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length; i++) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[parts[i]];
  }
  return cur;
}

function collectKeys(rows, cap) {
  const seen = [];
  const limit = cap || 200;
  for (let i = 0; i < rows.length && seen.length < limit; i++) {
    const r = rows[i];
    if (!r || typeof r !== 'object') continue;
    const ks = Object.keys(r);
    for (let k = 0; k < ks.length; k++) {
      if (seen.indexOf(ks[k]) < 0 && seen.length < limit) seen.push(ks[k]);
    }
  }
  return seen;
}

function numOf(v) {
  if (typeof v === 'number') return isFinite(v) ? v : null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (v === null || v === undefined) return null;
  const t = String(v).trim();
  if (!t) return null;
  if (!/^-?\d*\.?\d+([eE][-+]?\d+)?$/.test(t)) return null;
  const n = Number(t);
  return isFinite(n) ? n : null;
}

function quantile(sorted, q) {
  const n = sorted.length;
  if (!n) return null;
  if (n === 1) return sorted[0];
  const pos = (n - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo];
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}

function aggVals(vals, fn) {
  const f = str(fn || '').toLowerCase();
  if (AGGS.indexOf(f) < 0) return undefined;
  const nums = [];
  for (let i = 0; i < vals.length; i++) {
    const n = numOf(vals[i]);
    if (n !== null) nums.push(n);
  }
  nums.sort(function (a, b) { return a - b; });
  const sum = function () { let s = 0; for (let i = 0; i < nums.length; i++) s += nums[i]; return s; };
  if (f === 'count') return vals.length;
  if (f === 'countdistinct' || f === 'distinct') {
    const seen = Object.create(null);
    let c = 0;
    for (let i = 0; i < vals.length; i++) {
      const k = str(vals[i]);
      if (!seen[k]) { seen[k] = 1; c += 1; }
    }
    return c;
  }
  if (f === 'first') return vals.length ? vals[0] : null;
  if (f === 'last') return vals.length ? vals[vals.length - 1] : null;
  if (!nums.length) return null;
  if (f === 'sum') return round(sum());
  if (f === 'avg' || f === 'mean') return round(sum() / nums.length);
  if (f === 'min') return nums[0];
  if (f === 'max') return nums[nums.length - 1];
  if (f === 'median' || f === 'p50') return round(quantile(nums, 0.5));
  if (f === 'p75') return round(quantile(nums, 0.75));
  if (f === 'p90') return round(quantile(nums, 0.90));
  if (f === 'p95') return round(quantile(nums, 0.95));
  if (f === 'p99') return round(quantile(nums, 0.99));
  return null;
}

// ---------- 条件匹配 ----------

function matchOne(row, cond) {
  const op = str(cond && cond.op !== undefined ? cond.op : '=').toLowerCase();
  if (OPS.indexOf(op) < 0) return null;
  const av = getPath(row, str(cond && cond.field !== undefined ? cond.field : ''));
  const bv = cond ? cond.value : undefined;
  if (op === 'exists') return av !== undefined && av !== null && str(av) !== '';
  if (op === 'isnull') return av === undefined || av === null || str(av) === '';
  if (op === 'in' || op === 'notin') {
    const arr = Array.isArray(bv) ? bv : str(bv).split(',').map(function (s) { return s.trim(); });
    let hit = false;
    for (let i = 0; i < arr.length; i++) { if (str(arr[i]) === str(av)) { hit = true; break; } }
    return op === 'in' ? hit : !hit;
  }
  if (op === 'regex') {
    try { return new RegExp(str(bv)).test(str(av)); } catch (e) { return null; }
  }
  if (op === 'contains' || op === 'notcontains') {
    const hit = str(av).indexOf(str(bv)) >= 0;
    return op === 'contains' ? hit : !hit;
  }
  if (op === 'starts' || op === 'startswith') return str(av).indexOf(str(bv)) === 0;
  if (op === 'ends' || op === 'endswith') {
    const a = str(av); const b = str(bv);
    return b.length <= a.length && a.slice(a.length - b.length) === b;
  }
  const an = numOf(av);
  const bn = numOf(bv);
  const bothNum = (an !== null && bn !== null);
  const a = bothNum ? an : str(av);
  const b = bothNum ? bn : str(bv);
  if (op === '=' || op === '==') return bothNum ? a === b : String(a) === String(b);
  if (op === '!=' || op === '<>') return bothNum ? a !== b : String(a) !== String(b);
  if (op === '>') return bothNum ? a > b : String(a) > String(b);
  if (op === '>=') return bothNum ? a >= b : String(a) >= String(b);
  if (op === '<') return bothNum ? a < b : String(a) < String(b);
  if (op === '<=') return bothNum ? a <= b : String(a) <= String(b);
  return null;
}

function applyWhere(rows, where, unsupportedOps) {
  const conds = Array.isArray(where) ? where : [];
  if (!conds.length) return rows;
  const out = [];
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    let bad = false;
    for (let c = 0; c < conds.length; c++) {
      const r = matchOne(row, conds[c]);
      if (r === null) {
        const op = str(conds[c] && conds[c].op !== undefined ? conds[c].op : '=').toLowerCase();
        const fld = str(conds[c] && conds[c].field !== undefined ? conds[c].field : '');
        const key = op + (fld ? ':' + fld : '');
        if (unsupportedOps.indexOf(key) < 0) unsupportedOps.push(key);
        continue;
      }
      if (!r) { bad = true; break; }
    }
    if (!bad) out.push(row);
  }
  return out;
}

// ---------- 分组与聚合 ----------

function aliasOf(fn, field, spec) {
  if (spec && spec.as !== undefined && str(spec.as)) return str(spec.as);
  if (fn === 'count' && !field) return 'count';
  return fn + (field ? '_' + field.replace(/\./g, '_') : '');
}

function groupRows(rows, keys, aggs, unsupportedAggs) {
  const map = new Map();
  const order = [];
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const kv = [];
    for (let k = 0; k < keys.length; k++) kv.push(str(getPath(row, keys[k])));
    const kk = kv.join('\u0001');
    let g = map.get(kk);
    if (!g) {
      g = { __rows: [] };
      for (let k = 0; k < keys.length; k++) g[keys[k]] = getPath(row, keys[k]);
      map.set(kk, g);
      order.push(g);
    }
    g.__rows.push(row);
  }
  const out = [];
  for (let gi = 0; gi < order.length; gi++) {
    const g = order[gi];
    const item = {};
    for (let k = 0; k < keys.length; k++) item[keys[k]] = g[keys[k]];
    item.rows = g.__rows.length;
    for (let a = 0; a < aggs.length; a++) {
      const spec = (aggs[a] && typeof aggs[a] === 'object') ? aggs[a] : { fn: str(aggs[a]) };
      const fn = str(spec.fn || 'count').toLowerCase();
      if (AGGS.indexOf(fn) < 0) {
        const key = str(spec.fn);
        if (unsupportedAggs.indexOf(key) < 0) unsupportedAggs.push(key);
        continue;
      }
      const fld = str(spec.field || '');
      const vals = [];
      for (let r = 0; r < g.__rows.length; r++) vals.push(fld ? getPath(g.__rows[r], fld) : 1);
      item[aliasOf(fn, fld, spec)] = aggVals(vals, fn);
    }
    out.push(item);
  }
  return out;
}

function applyHaving(groups, having, unsupportedOps) {
  const conds = Array.isArray(having) ? having : [];
  if (!conds.length) return { groups: groups, removed: 0, applied: 0 };
  const kept = [];
  let removed = 0;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    let bad = false;
    for (let c = 0; c < conds.length; c++) {
      const r = matchOne(g, conds[c]);
      if (r === null) {
        const op = str(conds[c] && conds[c].op !== undefined ? conds[c].op : '=').toLowerCase();
        const fld = str(conds[c] && conds[c].field !== undefined ? conds[c].field : '');
        const key = 'having:' + op + (fld ? ':' + fld : '');
        if (unsupportedOps.indexOf(key) < 0) unsupportedOps.push(key);
        continue;
      }
      if (!r) { bad = true; break; }
    }
    if (bad) removed += 1; else kept.push(g);
  }
  return { groups: kept, removed: removed, applied: conds.length };
}

// ---------- 载入 ----------

function parseJsonText(text, ext) {
  const badLines = [];
  if (ext !== '.jsonl' && ext !== '.ndjson') {
    try {
      const v = JSON.parse(text);
      let arr = null;
      if (Array.isArray(v)) arr = v;
      else if (v && Array.isArray(v.rows)) arr = v.rows;
      else if (v && Array.isArray(v.data)) arr = v.data;
      if (arr) {
        const rows = [];
        for (let i = 0; i < arr.length; i++) {
          const o = arr[i];
          if (o && typeof o === 'object' && !Array.isArray(o)) rows.push(o);
          else badLines.push({ line: i + 1, why: 'not_object' });
        }
        return { rows: rows, format: 'json', badLines: badLines };
      }
    } catch (e) { /* 继续按 JSONL 尝试 */ }
  }
  const lines = str(text).split(/\r?\n/);
  const rows = [];
  let firstBad = null;
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].trim()) continue;
    try {
      const o = JSON.parse(lines[i]);
      if (o && typeof o === 'object' && !Array.isArray(o)) rows.push(o);
      else badLines.push({ line: i + 1, why: 'not_object' });
    } catch (e) {
      if (!firstBad) firstBad = 'line ' + (i + 1) + ': ' + String(e.message).slice(0, 60);
      badLines.push({ line: i + 1, why: 'json_parse_failed' });
    }
  }
  if (!rows.length) {
    return { errOp: 'bad_format', note: 'bad_format: 无法从 ' + (ext || 'text') + ' 解析出对象行' + (firstBad ? '（首个错误 ' + firstBad + '）' : '') };
  }
  return { rows: rows, format: 'jsonl', badLines: badLines };
}

function loadFile(file) {
  let st;
  try { st = fs.statSync(file); }
  catch (e) { return { errOp: 'file_not_found', note: 'file_not_found: ' + file }; }
  if (st.isDirectory()) return { errOp: 'is_directory', note: 'is_directory: ' + file };
  if (st.size === 0) return { errOp: 'empty_file', note: 'empty_file: ' + file + '（0 字节）' };
  if (st.size > MAX_FILE_BYTES) return { errOp: 'too_large', note: 'too_large: ' + file + '=' + st.size + 'B > ' + MAX_FILE_BYTES + 'B' };
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); }
  catch (e) { return { errOp: 'read_failed', note: 'read_failed: ' + file + ' ' + str(e.code) }; }
  const body = text.replace(/^\uFEFF/, '');
  if (!body.trim()) return { errOp: 'empty_file', note: 'empty_file: ' + file + '（空白内容）' };

  const ext = path.extname(file).toLowerCase();
  const head = body.trim();
  let wantJson = (ext === '.json' || ext === '.jsonl' || ext === '.ndjson');
  if (!wantJson && (head.charAt(0) === '[' || head.charAt(0) === '{')) wantJson = true;

  if (wantJson) {
    const r = parseJsonText(head, ext);
    if (r.errOp) return r;
    return { rows: r.rows, format: r.format, badLines: r.badLines, columns: collectKeys(r.rows, 200) };
  }
  let delim = null;
  if (ext === '.tsv') delim = '\t';
  else if (ext === '.psv') delim = '|';
  else if (ext === '.csv') delim = ',';
  if (!delim) delim = detectDelim(head);
  const p = parseDelimited(head, delim);
  return { rows: p.rows, format: fmtOf(delim), badLines: p.badLines, columns: p.header };
}

// ---------- 自检 ----------

function selfCheck() {
  const T = [];
  const ck = function (name, fn) {
    let pass = false;
    let detail = null;
    try {
      const r = fn();
      pass = (r === true || r === undefined);
      if (r !== true && r !== undefined) detail = String(r);
    } catch (e) { pass = false; detail = String(e.message); }
    T.push({ name: name, pass: pass, detail: detail });
  };

  ck('str_null', function () { return str(null) === '' && str(12) === '12'; });
  ck('round_value', function () { return round(1.23456) === 1.2346 && round(null) === null; });
  ck('parsearg_array', function () { const a = parseArg('[1,2]'); return Array.isArray(a.files) && a.files.length === 2; });
  ck('parsearg_bare', function () { const a = parseArg('/tmp/a.csv'); return a.file === '/tmp/a.csv'; });
  ck('detect_delim_csv', function () { return detectDelim('a,b,c') === ','; });
  ck('detect_delim_tsv', function () { return detectDelim('a\tb') === '\t'; });
  ck('split_quoted', function () {
    const c = splitLine('a,"b,c",d', ',');
    return (c.length === 3 && c[1] === 'b,c') ? true : JSON.stringify(c);
  });
  ck('split_escaped_quote', function () {
    const c = splitLine('a,"x""y"', ',');
    return (c.length === 2 && c[1] === 'x"y') ? true : JSON.stringify(c);
  });
  ck('coerce_types', function () {
    return (coerce('12') === 12 && coerce('true') === true && coerce('') === '' && coerce('3.5') === 3.5);
  });
  ck('getpath_dotted', function () { return getPath({ a: { b: 7 } }, 'a.b') === 7; });
  ck('numof_guard', function () { return numOf('3.5') === 3.5 && numOf('x') === null && numOf('') === null; });
  ck('quantile_mid', function () { return quantile([1, 2, 3, 4], 0.5) === 2.5; });
  ck('agg_sum_avg', function () {
    return (aggVals([1, 2, 3, 4], 'sum') === 10 && aggVals([1, 2, 3, 4], 'avg') === 2.5);
  });
  ck('agg_p95', function () { return aggVals([1, 2, 3, 4], 'p95') === 3.85; });
  ck('agg_unsupported', function () { return aggVals([1], 'bogus_agg') === undefined; });
  ck('match_num_cmp', function () { return matchOne({ a: 5 }, { field: 'a', op: '>=', value: 5 }) === true; });
  ck('match_in_list', function () { return matchOne({ a: 'b' }, { field: 'a', op: 'in', value: ['b', 'c'] }) === true; });
  ck('match_bad_op', function () { return matchOne({ a: 1 }, { field: 'a', op: '~=', value: 1 }) === null; });
  ck('where_filters', function () {
    const r = applyWhere([{ a: 1 }, { a: 2 }], [{ field: 'a', op: '>', value: 1 }], []);
    return (r.length === 1 && r[0].a === 2) ? true : JSON.stringify(r);
  });
  ck('where_bad_op_keeps_rows', function () {
    const bad = [];
    const r = applyWhere([{ a: 1 }], [{ field: 'a', op: '~=', value: 1 }], bad);
    return (r.length === 1 && bad.length === 1) ? true : JSON.stringify({ r: r, bad: bad });
  });
  ck('group_alias_sum', function () {
    const g = groupRows([{ k: 'x', v: 1 }, { k: 'x', v: 3 }, { k: 'y', v: 5 }], ['k'], [{ fn: 'sum', field: 'v' }], []);
    return (g.length === 2 && g[0].sum_v === 4 && g[0].rows === 2) ? true : JSON.stringify(g);
  });
  ck('having_removed_count', function () {
    const r = applyHaving([{ n: 1 }, { n: 2 }], [{ field: 'n', op: '>', value: 5 }], []);
    return (r.removed === 2 && r.groups.length === 0) ? true : JSON.stringify(r);
  });
  ck('parse_delimited_rows', function () {
    const p = parseDelimited('a,b\n1,2\n3,4\n', ',');
    return (p.rows.length === 2 && p.rows[1].b === 4) ? true : JSON.stringify(p.rows);
  });

  const failures = [];
  for (let i = 0; i < T.length; i++) if (!T[i].pass) failures.push(T[i].name);
  return { total: T.length, passed: T.length - failures.length, failures: failures, detail: T };
}

function safeSelfCheck() {
  try {
    const s = selfCheck();
    return { total: s.total, passed: s.passed, failures: s.failures || [] };
  } catch (e) {
    return { total: 1, passed: 0, failures: ['selfCheck_threw: ' + str(e.message)] };
  }
}

// ---------- 输出 ----------

function emit(o) {
  const sc = safeSelfCheck();
  const out = {};
  out.schema = VERSION;
  out.status = o.status || 'ERR';
  if (o.errOp) out.errOp = o.errOp;
  out.files = o.files || [];
  out.format = o.format || null;
  out.rowsTotal = o.rowsTotal || 0;
  out.rowsFiltered = o.rowsFiltered || 0;
  out.columns = o.columns || [];
  out.groupBy = o.groupBy || [];
  out.groupCount = o.groupCount || 0;
  out.groups = o.groups || [];
  out.groupsTruncated = !!o.groupsTruncated;
  out.havingApplied = o.havingApplied || 0;
  out.unsupportedAggs = o.unsupportedAggs || [];
  out.unsupportedOps = o.unsupportedOps || [];
  out.badLines = o.badLines || { count: 0, samples: [] };
  out.limit = o.limit || 0;
  out.ms = o.ms || 0;
  out.notes = o.notes || [];
  out.selfCheck = { total: sc.total, passed: sc.passed, failures: sc.failures };
  out.ok = true;
  out.pass = (out.status !== 'ERR') && (sc.failures.length === 0);
  return out;
}

// ---------- 主流程 ----------

function main() {
  const t0 = Date.now();
  const notes = [];
  const unsupportedOps = [];
  const unsupportedAggs = [];
  const badLines = [];

  let arg = {};
  try { arg = parseArg(process.argv[2]); }
  catch (e) { arg = {}; }

  const inputs = resolveInputs(arg);
  const base = {
    status: 'ERR',
    files: inputs,
    format: null,
    rowsTotal: 0,
    rowsFiltered: 0,
    columns: [],
    groupBy: [],
    groupCount: 0,
    groups: [],
    groupsTruncated: false,
    havingApplied: 0,
    unsupportedAggs: unsupportedAggs,
    unsupportedOps: unsupportedOps,
    badLines: { count: 0, samples: [] },
    limit: 0,
    notes: notes,
    ms: 0
  };

  // selfTest: 只跑自检，给出正确 pass 与退出码。
  // 2026-12-04 修：此前 {"selfTest":true} 落到 no_file 分支 → emit 里 pass=(status!=='ERR')… 恒 false 且无退出码，
  // 导致 exp-mutation-sweep / 任何按 pass 或退出码探活的流水线把「自检 23/23 全过」误判成 baseline_test_failed。
  if (arg && arg.selfTest === true) {
    const sc1 = selfCheck();
    const clean = sc1.failures.length === 0;
    process.stdout.write(JSON.stringify({
      schema: 'tabular-query/1.3',
      mode: 'selfTest',
      selfTest: { total: sc1.total, passed: sc1.passed, failures: sc1.failures },
      ok: clean,
      pass: clean,
      ms: Date.now() - t0
    }) + '\n');
    process.exit(clean ? 0 : 1);
  }

  if (!inputs.length) {
    base.errOp = 'no_file';
    notes.push('no_file: 需要 {"file":"/path/data.csv"} 或 {"files":[...]}；也接受 {"query":"/path/data.csv"}');
    base.ms = Date.now() - t0;
    return emit(base);
  }

  let rows = [];
  let format = null;
  const columns = [];
  for (let i = 0; i < inputs.length; i++) {
    const r = loadFile(inputs[i]);
    if (r.errOp) {
      base.errOp = r.errOp;
      notes.push(r.note);
      base.ms = Date.now() - t0;
      return emit(base);
    }
    if (!format) format = r.format;
    if (r.columns) {
      for (let c = 0; c < r.columns.length; c++) {
        if (columns.indexOf(r.columns[c]) < 0) columns.push(r.columns[c]);
      }
    }
    if (r.badLines) {
      for (let b = 0; b < r.badLines.length; b++) badLines.push(r.badLines[b]);
    }
    for (let k = 0; k < r.rows.length; k++) rows.push(r.rows[k]);
    if (rows.length >= MAX_ROWS) {
      rows = rows.slice(0, MAX_ROWS);
      notes.push('行数达到上限 ' + MAX_ROWS + '，后续文件未读入');
      break;
    }
  }

  base.format = format;
  base.rowsTotal = rows.length;
  base.columns = columns.length ? columns : collectKeys(rows, 200);

  if (!rows.length) {
    base.errOp = 'no_rows';
    notes.push('no_rows: 解析后没有数据行（可能只有表头，或全部行字段数不符）');
    base.ms = Date.now() - t0;
    return emit(base);
  }

  const where = Array.isArray(arg.where) ? arg.where : [];
  let sel = rows;
  if (where.length) sel = applyWhere(rows, where, unsupportedOps);
  base.rowsFiltered = sel.length;
  if (where.length && sel.length === 0) {
    notes.push('where 过滤后为 0 行（原始 ' + rows.length + ' 行）：请核对字段名与操作符，可用字段见 columns');
  }

  const limNum = numOf(arg.limit);
  const limit = (limNum !== null && limNum > 0) ? Math.floor(limNum) : DEFAULT_LIMIT;
  base.limit = limit;

  const groupBy = Array.isArray(arg.groupBy)
    ? arg.groupBy.map(str).filter(Boolean)
    : (arg.groupBy ? [str(arg.groupBy)] : []);
  const aggs = Array.isArray(arg.aggs) ? arg.aggs : [];
  const having = Array.isArray(arg.having) ? arg.having : [];

  if (groupBy.length) {
    base.groupBy = groupBy;
    let groups = groupRows(sel, groupBy, aggs, unsupportedAggs);

    if (having.length) {
      const hr = applyHaving(groups, having, unsupportedOps);
      groups = hr.groups;
      base.havingApplied = hr.removed;
      if (hr.removed === 0) {
        notes.push('having 未筛除任何分组（' + hr.applied + ' 条条件对 ' + groups.length + ' 组全部为真）');
      } else {
        notes.push('having 筛除 ' + hr.removed + ' 组，剩余 ' + groups.length + ' 组');
      }
    }

    const sortBy = str(arg.sortBy || '');
    const sortDir = str(arg.sortDir || 'desc').toLowerCase() === 'asc' ? 1 : -1;
    if (sortBy) {
      let known = false;
      for (let i = 0; i < groups.length; i++) {
        if (Object.prototype.hasOwnProperty.call(groups[i], sortBy)) { known = true; break; }
      }
      if (!known) {
        notes.push('sortBy_unknown_field: "' + sortBy + '" 不在分组结果字段中，排序结果无效；可用字段: '
          + (groups.length ? Object.keys(groups[0]).join(',') : '(无分组)'));
      }
      groups.sort(function (a, b) {
        const av = getPath(a, sortBy);
        const bv = getPath(b, sortBy);
        const an = numOf(av);
        const bn = numOf(bv);
        if (an !== null && bn !== null) return (an - bn) * sortDir;
        const as = String(av);
        const bs = String(bv);
        return (as < bs ? -1 : as > bs ? 1 : 0) * sortDir;
      });
    } else {
      groups.sort(function (a, b) {
        const an = numOf(a.rows);
        const bn = numOf(b.rows);
        return (bn === null ? 0 : bn) - (an === null ? 0 : an);
      });
    }

    base.groupCount = groups.length;
    if (groups.length > MAX_GROUPS) {
      groups = groups.slice(0, MAX_GROUPS);
      base.groupsTruncated = true;
      notes.push('分组数超过 ' + MAX_GROUPS + '，已截断');
    }
    base.groups = groups.slice(0, limit);
    if (groups.length > limit) {
      notes.push('groups 仅输出前 ' + limit + ' 组（共 ' + base.groupCount + ' 组），可用 limit 调整');
    }
    base.status = 'OK';
  } else if (aggs.length) {
    const g = groupRows(sel, ['__all__'], aggs, unsupportedAggs);
    const flat = [];
    for (let i = 0; i < g.length; i++) {
      const item = {};
      const ks = Object.keys(g[i]);
      for (let k = 0; k < ks.length; k++) if (ks[k] !== '__all__') item[ks[k]] = g[i][ks[k]];
      flat.push(item);
    }
    base.groupBy = [];
    base.groupCount = flat.length;
    base.groups = flat.slice(0, limit);
    base.status = 'OK';
  } else {
    base.groups = sel.slice(0, limit);
    if (sel.length > limit) {
      notes.push('结果仅输出前 ' + limit + ' 行（共 ' + sel.length + ' 行），可用 limit 调整');
    }
    base.status = 'OK';
  }

  base.badLines = { count: badLines.length, samples: badLines.slice(0, 5) };
  if (badLines.length) notes.push('badLines: ' + badLines.length + ' 行解析异常，见 badLines.samples');
  if (unsupportedAggs.length) {
    notes.push('unsupportedAggs: ' + unsupportedAggs.join(',') + ' 不被支持，已跳过（支持: ' + AGGS.join(',') + '）');
  }
  if (unsupportedOps.length) {
    notes.push('unsupportedOps: ' + unsupportedOps.join(',') + ' 不被支持，该条件已跳过（支持: ' + OPS.join(',') + '）');
  }

  base.ms = Date.now() - t0;
  return emit(base);
}

if (require.main === module) {
  let out;
  try {
    out = main();
  } catch (e) {
    out = {
      schema: VERSION,
      status: 'ERR',
      errOp: 'exception',
      files: [],
      format: null,
      rowsTotal: 0,
      rowsFiltered: 0,
      columns: [],
      groupBy: [],
      groupCount: 0,
      groups: [],
      groupsTruncated: false,
      havingApplied: 0,
      unsupportedAggs: [],
      unsupportedOps: [],
      badLines: { count: 0, samples: [] },
      limit: 0,
      ms: 0,
      notes: ['exception: ' + str(e && e.message)],
      selfCheck: { total: 0, passed: 0, failures: [] },
      ok: false,
      pass: false
    };
  }
  process.stdout.write(JSON.stringify(out) + '\n');
}

module.exports = {
  VERSION: VERSION,
  parseArg: parseArg,
  resolveInputs: resolveInputs,
  detectDelim: detectDelim,
  fmtOf: fmtOf,
  splitLine: splitLine,
  parseDelimited: parseDelimited,
  coerce: coerce,
  getPath: getPath,
  collectKeys: collectKeys,
  numOf: numOf,
  quantile: quantile,
  aggVals: aggVals,
  matchOne: matchOne,
  applyWhere: applyWhere,
  groupRows: groupRows,
  applyHaving: applyHaving,
  parseJsonText: parseJsonText,
  loadFile: loadFile,
  selfCheck: selfCheck,
  emit: emit,
  main: main
};

