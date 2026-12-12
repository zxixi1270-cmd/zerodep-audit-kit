#!/usr/bin/env node
'use strict';
// my_jsonl_repair v1.0 —— JSONL/NDJSON 逐行校验 + 安全修复 + 字段一致性剖析
//
// 用法:
//   node my_jsonl_repair.cjs '{"path":"/var/log/app.jsonl"}'
//   node my_jsonl_repair.cjs '{"file":"/p/a.jsonl","limit":5,"repair":true}'
//   node my_jsonl_repair.cjs '{"path":"/p/a.jsonl","write":"/tmp/fixed.jsonl"}'
//   node my_jsonl_repair.cjs '{"query":"/p/a.jsonl"}'
//   node my_jsonl_repair.cjs '{"selfTest":true}'
//
// 参数:
//   path|file|query  目标文件（必填）
//   limit            坏行明细最多返回几条，默认 20，范围 1..200
//   repair           尝试安全修复，默认 true（false 则只报告不修）
//   write            修复后整份写到该路径（不传则不落盘）
//   sample           好行样本条数，默认 3，范围 0..10
//   maxLineBytes     单行上限，默认 1048576
//   fields           字段剖析最多列几个，默认 40
//
// 输出单行 JSON。ok=工具正常执行完毕；pass=无坏行且无超限行。
// 修复只做「可证明安全」的动作：去 BOM、去尾逗号、去尾分号、去首逗号、
// 单引号整体转双引号、补齐未闭合的 ] 与 }。任何一步后能 JSON.parse 就立即停手。

// @smoke: {"path":"./fixtures/tool-fixtures/bench-sample.jsonl","limit":2}

const fs = require('node:fs');

const SCHEMA = 'jsonl-repair/1.0';

function B(s) { return Buffer.byteLength(String(s == null ? '' : s), 'utf8'); }

function clampInt(v, def, lo, hi) {
  const n = Number(v);
  if (!isFinite(n)) return def;
  const i = Math.floor(n);
  if (i < lo) return lo;
  if (i > hi) return hi;
  return i;
}

function usage() {
  return [
    'my_jsonl_repair —— JSONL/NDJSON 逐行校验 + 安全修复 + 字段一致性剖析',
    'node my_jsonl_repair.cjs \'{"path":"/var/log/app.jsonl"}\'',
    'node my_jsonl_repair.cjs \'{"file":"/p/a.jsonl","limit":5,"repair":true}\'',
    'node my_jsonl_repair.cjs \'{"path":"/p/a.jsonl","write":"/tmp/fixed.jsonl"}\'',
    'node my_jsonl_repair.cjs \'{"selfTest":true}\''
  ].join(' | ');
}

function parseArg(raw) {
  let cur = String(raw == null ? '' : raw).trim();
  if (!cur) return {};
  for (let depth = 0; depth < 6; depth++) {
    if (!cur) break;
    const c = cur.charAt(0);
    if (c !== '{' && c !== '[' && c !== '"') break;
    let v;
    try { v = JSON.parse(cur); } catch (e) { return { _badJson: String((e && e.message) || e), _raw: cur }; }
    if (typeof v === 'string') { cur = v.trim(); continue; }
    if (Array.isArray(v)) return { _paths: v.map(String) };
    if (v && typeof v === 'object') {
      const q = v.query;
      if (typeof q === 'string' && /^[\[{]/.test(q.trim())) {
        let inner = null;
        try { inner = JSON.parse(q); } catch (e) { inner = null; }
        if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
          const merged = Object.assign({}, inner, v);
          delete merged.query;
          return merged;
        }
      }
      return v;
    }
    break;
  }
  return { _raw: cur };
}

function pickPath(a) {
  const keys = ['path', 'file', 'target', 'query', 'q'];
  for (let i = 0; i < keys.length; i++) {
    const v = a[keys[i]];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  if (Array.isArray(a._paths) && a._paths.length && String(a._paths[0]).trim()) {
    return String(a._paths[0]).trim();
  }
  if (typeof a._raw === 'string' && a._raw.trim()) return a._raw.trim();
  return '';
}

// v1.6（第 4 处假绿灯修复）：balance_close 是【猜想】而非修复。
// 实测反例 /tmp/jr4/trunc.jsonl 内容 {"b":2 —— 旧版猜补成 {"b":2}，
// JSON.parse 通过 → 进 repairedList → pass:true / verdict:"pass" / failures:[]，
// 调用方只看到「一行被修复」，看不到「这行的数据被截断过、对象是猜出来的」。
// 截断意味着丢数据：{"b":2 可能是 {"b":2,"c":3 的前半截，猜出的 } 让下游拿到静默错数据。
// 现在区分「无损修复」（去 BOM/尾逗号/分号/单引号 → 语义不变）与「有损猜测」（补引号/补括号）。
function balanceCloseInfo(s) {
  let oB = 0, oS = 0, inStr = false, esc = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charAt(i);
    if (inStr) {
      if (esc) { esc = false; continue; }
      if (ch === '\\') { esc = true; continue; }
      if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === '{') oB++;
    else if (ch === '}') oB--;
    else if (ch === '[') oS++;
    else if (ch === ']') oS--;
  }
  if (oB === 0 && oS === 0 && !inStr) return null;
  let out = s;
  let addedQuote = false;
  const truncInString = inStr;   // 截断点落在字符串字面量内部
  if (inStr) { out += '"'; addedQuote = true; }
  const oS0 = oS, oB0 = oB;
  while (oS > 0) { out += ']'; oS--; }
  while (oB > 0) { out += '}'; oB--; }
  return {
    text: out,
    addedQuote: addedQuote,
    addedBracket: (oS0 > 0 || oB0 > 0),
    // v1.7：把「截断深度」换成分离度更高的判别特征。
    // 实测 playground/exp-trunc-instr-cut.cjs（256 母行 → 1792 截断变体）：
    //   truncInString=true   → lossless 0 / lossy 1102   （单边纯度 100%：必然丢内容）
    //   truncInString=false  → lossless 251 / lossy 236  （逆命题不成立，51.5% 仍有损）
    // 故它只能当「确定有损」的充分条件，不能当放行判据；但可用来给下游分优先级：
    // true  = certain_data_loss（原文内容被切断，绝无可能是完整行）
    // false = possible_data_loss（仅尾部缺闭合符）
    truncInString: truncInString,
    lossClass: truncInString ? 'certain_data_loss' : 'possible_data_loss',
    reason: addedQuote ? 'guess_close_string' : 'guess_close_bracket'
  };
}

function balanceClose(s) {
  const r = balanceCloseInfo(s);
  return r ? r.text : null;
}

const STEPS = [
  ['strip_bom', function (s) {
    return s.charCodeAt(0) === 0xFEFF ? s.slice(1) : null;
  }],
  ['strip_trailing_comma', function (s) {
    return /,\s*$/.test(s) ? s.replace(/,\s*$/, '') : null;
  }],
  // v1.1 修: 旧版只剥行末逗号（/,\s*$/），于是 {"b":2,} 这种「逗号在 } 之前」
  // 的最常见尾随逗号形态不命中，rules 为空、判 bad 且原样保留。
  // 实测 /tmp/jr2/dirty.jsonl 第 2 行 {"b":2,} → repaired:false rules:[]。
  ['strip_comma_before_close', function (s) {
    return /,\s*[}\]]/.test(s) ? s.replace(/,\s*([}\]])/g, '$1') : null;
  }],
  ['strip_trailing_semicolon', function (s) {
    return /;\s*$/.test(s) ? s.replace(/;\s*$/, '') : null;
  }],
  ['strip_leading_comma', function (s) {
    return /^\s*,/.test(s) ? s.replace(/^\s*,/, '') : null;
  }],
  // v1.1 修: 旧版是 s.replace(/'/g,'"') —— 把【整行所有单引号】无差别替换。
  // 两个后果，实测都能复现：
  //   ① 内容里的撇号被改写：{'name':'O'Brien'} → {"name":"O"Brien"}，JSON 仍非法被计入 bad，
  //      但若内容恰好是 {'q':'a\'b'} 这类可解形态，就会修出「结构合法、语义已变」的行——
  //      这比修不好更危险，因为下游拿到的是静默错数据。
  //   ② 只要行里出现过一个双引号就整条跳过（旧版 t.indexOf('"')>=0 直接 return null），
  //      于是 {'a':"it's a test"} 这种最常见混合写法永远修不了。
  // 新做法：只有当单引号处在「语法分隔符位置」时才转双引号 —— 即它前面是
  // { } [ ] , : 空 或行首，或它后面是 } ] , : 空 或行尾。这样 key/字符串边界都覆盖，
  // 而词中间的撇号（前一字符是字母）一律不动。
  ['single_to_double', function (s) {
    if (s.indexOf("'") < 0) return null;
    let out = '';
    let changed = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s.charAt(i);
      if (ch !== "'") { out += ch; continue; }
      const prev = i === 0 ? '' : s.charAt(i - 1);
      const next = i + 1 >= s.length ? '' : s.charAt(i + 1);
      const prevOk = prev === '' || /[\s{[\]},:]/.test(prev);
      const nextOk = next === '' || /[\s{[\]},:]/.test(next);
      if (prevOk || nextOk) { out += '"'; changed = true; }
      else { out += ch; }
    }
    return changed ? out : null;
  }],
  ['balance_close', function (s) { return balanceClose(s); }]
];

// 有损步骤白名单：这几步不改变已有语义，而是【补】出原文没有的字节。
const LOSSY_STEPS = new Set(['balance_close']);

function attemptRepair(line) {
  const applied = [];
  let lossy = false;
  let lossyReason = null;
  let lossyClass = null;
  let truncInString = false;
  let cur = String(line);
  for (let pass = 0; pass < 2; pass++) {
    let changed = false;
    for (let i = 0; i < STEPS.length; i++) {
      const name = STEPS[i][0];
      const fn = STEPS[i][1];
      let next = null;
      try { next = fn(cur); } catch (e) { next = null; }
      if (next == null || next === cur) continue;
      if (LOSSY_STEPS.has(name)) {
        lossy = true;
        const info = balanceCloseInfo(cur);
        lossyReason = (info && info.reason) || 'guess_close';
        // v1.7：多次 pass 里只要有一次落在字符串内部，就按「确定有损」上报
        if (info && info.truncInString) truncInString = true;
        lossyClass = truncInString ? 'certain_data_loss' : 'possible_data_loss';
      }
      cur = next;
      applied.push(name);
      changed = true;
      try {
        JSON.parse(cur);
        return { ok: true, text: cur, rules: applied, lossy: lossy, lossyReason: lossyReason, truncInString: truncInString, lossyClass: lossyClass };
      } catch (e) { /* 继续累积修复 */ }
    }
    if (!changed) break;
  }
  try {
    JSON.parse(cur);
    return { ok: true, text: cur, rules: applied, lossy: lossy, lossyReason: lossyReason, truncInString: truncInString, lossyClass: lossyClass };
  } catch (e) {
    return { ok: false, text: null, rules: applied, lossy: lossy, lossyReason: lossyReason, truncInString: truncInString, lossyClass: lossyClass };
  }
}

function posOf(msg) {
  const m = /position (\d+)/.exec(String(msg || ''));
  return m ? Number(m[1]) : null;
}

function quantile(sorted, p) {
  if (!sorted.length) return 0;
  const i = Math.floor((sorted.length - 1) * p);
  const k = Math.min(sorted.length - 1, Math.max(0, i));
  return sorted[k];
}

function buildProfile(keyCount, totalObj, nonObj) {
  const keys = [];
  keyCount.forEach(function (c, k) {
    keys.push({
      key: k,
      count: c,
      rate: totalObj ? Math.round(c * 10000 / totalObj) / 100 : 0
    });
  });
  keys.sort(function (a, b) {
    if (b.count !== a.count) return b.count - a.count;
    return a.key < b.key ? -1 : (a.key > b.key ? 1 : 0);
  });
  return { objects: totalObj, nonObjects: nonObj, keys: keys };
}

function run(arg) {
  const t0 = Date.now();
  const limit = clampInt(arg.limit, 20, 1, 200);
  const maxLineBytes = clampInt(arg.maxLineBytes, 1048576, 1024, 64 * 1024 * 1024);
  const sampleN = clampInt(arg.sample, 3, 0, 10);
  const fieldN = clampInt(arg.fields, 40, 1, 500);
  const doRepair = arg.repair !== false;

  const target = pickPath(arg);
  if (arg && arg._badJson) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'bad_json_arg',
      jsonError: arg._badJson, raw: String(process.argv[2] || '').slice(0, 200),
      ms: Date.now() - t0,
      notes: ['argv[2] 以 { [ " 开头但不是合法 JSON，已拒绝执行（不会当成路径）',
        '正确写法: node my_jsonl_repair.cjs \'{"path":"/abs/file.jsonl"}\'（整个 JSON 用单引号包住）'],
      usage: usage()
    };
  }
  if (!target) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'no_input', ms: Date.now() - t0,
      notes: ['缺少 path/file/query'], usage: usage()
    };
  }

  let st;
  try { st = fs.statSync(target); } catch (e) {
    const _ena = String((e && e.code) || (e && e.message) || e);
    // v1.3 修（软报错）：query 是「主题词」不是路径。旧版把 {query:'ebpf'} 当路径，
    // 读不到就返回 ok:true + pass:false 的 file_not_found —— 注册探针据此把
    // sampleOut 记成 target:"ebpf"（实测工具清单 json 就是这么写的），是假绿灯。
    // 现在：只给了 query 且不像路径（无分隔符、无扩展名）→ 明确 no_input + usage。
    const _q = arg && arg.query ? String(arg.query) : '';
    if (_q && !arg.path && !arg.file && !arg.input && !arg.target
        && !/[/\\]/.test(_q) && !/\.[A-Za-z0-9]{1,8}$/.test(_q)) {
      return {
        schema: SCHEMA, ok: true, pass: false, errOp: 'no_input', target, ms: Date.now() - t0,
        notes: ['query=' + _q + ' 是主题词而非文件路径，已拒绝当成路径解析',
          '正确写法: node my_jsonl_repair.cjs \'{"path":"/abs/file.jsonl"}\''],
        usage: usage()
      };
    }
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'file_not_found', target,
      ms: Date.now() - t0, notes: [_ena]
    };
  }
  if (st.isDirectory()) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'is_directory', target,
      ms: Date.now() - t0, notes: ['目标必须是文件']
    };
  }

  let text;
  let srcBuf = null;
  try { srcBuf = fs.readFileSync(target); } catch (e) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'read_failed', target,
      ms: Date.now() - t0, notes: [String((e && e.code) || (e && e.message) || e)]
    };
  }

  // v1.1 修: 旧版一律 fs.readFileSync(target,'utf8')，于是 UTF-16 文件（Windows
  // PowerShell 默认输出编码、部分 Java/.NET 追加写的日志）被当成 UTF-8 解成乱码，
  // 每行都 JSON.parse 失败 → 报 bad:N，看起来像「数据全坏了」，实际只是编码不同。
  // 实测 /tmp/jrep/u16.jsonl (30B UTF-16LE)：旧版 counts.bad=2，真实原因是 1 个
  // 合法的 {"a":"中文"} 对象。现在按 BOM 自动转码，并在 notes 里明示转码来源。
  const transcode = (function (buf) {
    if (!buf || buf.length < 2) return null;
    const b0 = buf[0], b1 = buf[1];
    if (b0 === 0xFF && b1 === 0xFE) return { enc: 'utf16le', label: 'utf-16le' };
    if (b0 === 0xFE && b1 === 0xFF) return { enc: 'utf16be', label: 'utf-16be' };
    return null;
  })(srcBuf);

  let transcodeNote = null;
  if (transcode) {
    let body = srcBuf.subarray(2);
    if (transcode.enc === 'utf16be') {
      const swapped = Buffer.from(body);
      for (let i = 0; i + 1 < swapped.length; i += 2) {
        const t = swapped[i]; swapped[i] = swapped[i + 1]; swapped[i + 1] = t;
      }
      body = swapped;
    }
    text = body.toString('utf16le');
    // 统一成 \n 换行并把 BOM 已剥掉；回写时按 UTF-8 落盘（JSONL 规范即 UTF-8）
    transcodeNote = 'transcoded_from_' + transcode.label;
  } else {
    text = srcBuf.toString('utf8');
  }

  const rawLines = text.split(/\r?\n/);
  if (rawLines.length && rawLines[rawLines.length - 1] === '') rawLines.pop();

  const badList = [];
  const repairedList = [];
  const lossyList = [];   // v1.6：猜测式修复（balance_close）单列，一律计 bad
  const fixedLines = [];
  const sample = [];
  const sizes = [];
  const keyCount = new Map();
  let blank = 0, tooLong = 0, okCount = 0, objCount = 0, nonObj = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    if (!raw.trim()) { blank++; fixedLines.push(raw); continue; }
    const bytes = B(raw);
    if (bytes > maxLineBytes) {
      tooLong++;
      badList.push({ line: i + 1, kind: 'too_long', bytes: bytes });
      fixedLines.push(raw);
      continue;
    }
    sizes.push(bytes);

    let val = null;
    let parsed = false;
    let effective = raw;   // 写回文件时用的文本：未修复就是原行，修复成功则是修复后的行
    try { val = JSON.parse(raw); parsed = true; } catch (e) {
      const msg = String((e && e.message) || e);
      const rec = {
        line: i + 1, kind: 'bad', bytes: bytes,
        error: msg, pos: posOf(msg), head: raw.slice(0, 120)
      };
      if (doRepair) {
        const r = attemptRepair(raw);
        rec.repaired = r.ok;
        rec.rules = r.rules;
        if (r.ok) {
          try { val = JSON.parse(r.text); parsed = true; } catch (e2) { parsed = false; }
          if (parsed && r.lossy) {
            // v1.6 修（第 4 处假绿灯）：balance_close 是【猜测】补齐 —— 补 " 意味着
            // 内容被切断，补 }/] 意味着尾部数据缺失。两者都是数据丢失，猜出来的内容
            // 绝不能当成"修复后的真实数据"传给下游。
            // 实测 /tmp/jr5/trunc.jsonl 单行 {"b":2 → 旧版 repaired:1 bad:0 pass:true、
            // verdict:"pass"、failures:[]，调用方无从发现数据被截断（只在 notes 留了
            // 一句 repaired_lines:1），且猜出的 {"b":2} 还进了 fields/sample 统计。
            // 现在：lossy 修复一律计 bad（pass 必为 false），猜测内容回退原文写回，
            // 并把 guessedHead/guessedRules 留在明细里，人能看到被切到哪一段。
            rec.repaired = false;
            rec.lossy = true;
            rec.lossyReason = r.lossyReason;
            rec.truncInString = r.truncInString === true;
            rec.lossClass = r.lossyClass || (rec.truncInString ? 'certain_data_loss' : 'possible_data_loss');
            rec.guessedRules = r.rules;
            rec.guessedHead = String(r.text).slice(0, 120);
            lossyList.push(rec);
            badList.push(rec);
            parsed = false;
            val = null;
            effective = raw;      // 回退：绝不把猜测内容写进下游
          } else if (parsed) {
            repairedList.push(rec);
            effective = r.text;
          } else {
            rec.repaired = false;
            badList.push(rec);
            effective = raw;      // 修不了就原样保留，绝不静默丢弃
          }
        } else {
          if (r.lossy) {
            rec.lossy = true;
            rec.lossyReason = r.lossyReason;
            rec.truncInString = r.truncInString === true;
            rec.lossClass = r.lossyClass || (rec.truncInString ? 'certain_data_loss' : 'possible_data_loss');
            lossyList.push(rec);
          }
          badList.push(rec);
          effective = raw;
        }
      } else {
        rec.repaired = false;
        badList.push(rec);
        effective = raw;
      }
    }

    // 行数守恒：无论解析成功与否都必须写回 fixedLines。
    // 旧版把 fixedLines.push(effective) 关在 if (parsed) 里，于是修不好的行
    // （三分支都执行了 badList.push(rec); effective = raw;）赋了值却没有任何代码去读 ——
    // effective = raw 是死写入，整行被静默丢弃。实测 8 行脏数据写出 7 行。
    fixedLines.push(parsed ? effective : raw);
    if (parsed) {
      okCount++;
      if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
        objCount++;
        const ks = Object.keys(val);
        for (let j = 0; j < ks.length; j++) {
          keyCount.set(ks[j], (keyCount.get(ks[j]) || 0) + 1);
        }
      } else {
        nonObj++;
      }
      if (sample.length < sampleN) {
        sample.push({ line: i + 1, bytes: bytes, value: val });
      }
    }
  }

  sizes.sort(function (a, b) { return a - b; });
  const prof = buildProfile(keyCount, objCount, nonObj);

  // v1.4 修（对抗验证发现的三处假绿灯，全部实测复现）：
  //   ① 0B 空文件 → 旧 pass:true（bad=0&&tooLong=0 恒成立，零校验也算通过）
  //   ② 纯空白 4 行 → 旧 pass:true（blank 行被 continue 跳过，既不计 bad 也不计 ok）
  //   ③ 单行 300KB → 旧 tooLong:0（阈值 1MB）→ pass:true
  // 断言能被绕过就等于断言无效。现在：必须至少 1 行真解析成功（okCount>0）才可能 pass。
  // 口径分离：ok=工具执行完毕（CI 判定依赖它），pass=数据质量结论。
  const hasValidLine = okCount > 0;
  const emptyInput = !hasValidLine && badList.length === 0;
  const passNow = badList.length === 0 && hasValidLine;
  // v1.7：把 lossy 修复按「截断点是否落在字符串内部」分两级汇总。
  // 依据 playground/exp-trunc-instr-cut.cjs（256 母行 → 1792 截断变体）：
  // certain（truncInString=true）单边纯度 100%，possible（仅尾部缺闭合符）仍有 48.5% 有损。
  let lossyCertain = 0, lossyPossible = 0;
  for (let i = 0; i < lossyList.length; i++) {
    const lc = lossyList[i].lossClass || (lossyList[i].truncInString ? 'certain_data_loss' : 'possible_data_loss');
    if (lc === 'certain_data_loss') lossyCertain++;
    else lossyPossible++;
  }
  const verdictNotes = [];
  if (emptyInput) {
    verdictNotes.push(blank === rawLines.length ? 'empty_or_all_blank_input' : 'no_valid_json_line');
  }
  if (badList.length > 0) {
    verdictNotes.push('bad_lines:' + badList.length + '_of_' + rawLines.length);
  }
  if (lossyList.length > 0) {
    // v1.6：截断/猜测式修复必须显式出现在 notes 与 verdict 里，不能只藏在计数中
    verdictNotes.push('lossy_guessed_repair:' + lossyList.length + '_of_' + rawLines.length);
    if (lossyCertain > 0) verdictNotes.push('certain_data_loss:' + lossyCertain + '_string_cut');
    if (lossyPossible > 0) verdictNotes.push('possible_data_loss:' + lossyPossible + '_tail_missing');
  }
  const verdictNow = passNow ? 'pass' : (emptyInput ? 'no_valid_line' : (lossyList.length > 0 ? 'lossy_repair' : 'bad_lines'));
  const out = {
    schema: SCHEMA,
    ok: true,
    pass: passNow,
    verdict: verdictNow,
    validLines: okCount,
    target: target,
    bytes: B(text),
    linesTotal: rawLines.length,
    counts: {
      ok: okCount,
      blank: blank,
      bad: badList.length,
      repaired: repairedList.length,
      lossy: lossyList.length,
      lossyCertain: lossyCertain,
      lossyPossible: lossyPossible,
      tooLong: tooLong
    },
    sizeStats: {
      min: sizes.length ? sizes[0] : 0,
      median: quantile(sizes, 0.5),
      p95: quantile(sizes, 0.95),
      max: sizes.length ? sizes[sizes.length - 1] : 0
    },
    failures: badList.slice(0, limit),
    bad: badList.slice(0, limit),
    repairedDetail: repairedList.slice(0, limit),
    fields: prof.keys.slice(0, fieldN),
    fieldsTotal: prof.keys.length,
    objects: prof.objects,
    nonObjects: prof.nonObjects,
    sample: sample,
    notes: (transcodeNote ? [transcodeNote] : []).concat(verdictNotes),
    ms: Date.now() - t0
  };

  if (typeof arg.write === 'string' && arg.write.trim()) {
    const dst = arg.write.trim();
    try {
      fs.writeFileSync(dst, fixedLines.join('\n') + '\n', 'utf8');
      out.written = dst;
      out.writtenBytes = B(fixedLines.join('\n') + '\n');
    } catch (e) {
      out.notes.push('write_failed:' + String((e && e.code) || (e && e.message) || e));
    }
  }

  // bad_lines 摘要已由上方 verdictNotes 统一写入，此处不再重复 push（v1.5 去重）
  if (out.counts.repaired > 0) {
    out.notes.push('repaired_lines:' + out.counts.repaired);
  }
  return out;
}

function selfTest() {
  const T = [];
  function ck(name, cond, detail) {
    T.push({ name: name, pass: !!cond, detail: detail === undefined ? null : String(detail) });
  }

  ck('parseArg_empty', Object.keys(parseArg('')).length === 0);
  ck('parseArg_object', parseArg('{"path":"/a"}').path === '/a');
  ck('parseArg_bare', parseArg('/a/b.jsonl')._raw === '/a/b.jsonl');
  ck('parseArg_nested', parseArg('{"query":"{\\"path\\":\\"/n\\"}"}').path === '/n');
  ck('parseArg_double', parseArg(JSON.stringify(JSON.stringify({ path: '/d' }))).path === '/d');
  ck('parseArg_array', (parseArg('["/x","/y"]')._paths || []).length === 2);

  ck('pickPath_path', pickPath({ path: '/p' }) === '/p');
  ck('pickPath_file', pickPath({ file: '/f' }) === '/f');
  ck('pickPath_raw', pickPath({ _raw: '/r' }) === '/r');
  ck('pickPath_none', pickPath({}) === '');

  const r1 = attemptRepair('{"a":1},');
  ck('repair_trailing_comma', r1.ok && r1.rules.indexOf('strip_trailing_comma') >= 0, JSON.stringify(r1.rules));
  const r2 = attemptRepair('{"a":1};');
  ck('repair_trailing_semicolon', r2.ok && r2.rules.indexOf('strip_trailing_semicolon') >= 0, JSON.stringify(r2.rules));
  const r3 = attemptRepair("{'a':1}");
  ck('repair_single_quotes', r3.ok && r3.rules.indexOf('single_to_double') >= 0, JSON.stringify(r3.rules));
  const r4 = attemptRepair('{"a":[1,2');
  ck('repair_balance', r4.ok && r4.rules.indexOf('balance_close') >= 0, JSON.stringify(r4.rules));
  const r5 = attemptRepair('\uFEFF{"a":1}');
  ck('repair_bom', r5.ok && r5.rules.indexOf('strip_bom') >= 0, JSON.stringify(r5.rules));
  const r6 = attemptRepair('this is not json at all');
  ck('repair_hopeless', r6.ok === false, JSON.stringify(r6.rules));

  // v1.1 新增三条：单引号修复必须【只在语法分隔符位置】替换，绝不改写词内撇号。
  // 反例来自实测：旧版 s.replace(/'/g,'"') 会把 {'name':'O'Brien'} 修成
  // {"name":"O"Brien"} —— 结构看着像 JSON、语义已被破坏。
  const rq1 = attemptRepair("{'name':'O'Brien'}");
  const rq1v = rq1.ok ? JSON.parse(rq1.text) : null;
  ck('single_quote_apostrophe_safe', !!rq1v && rq1v.name === "O'Brien", rq1.text);
  const rq2 = attemptRepair("{'a':\"it's a test\"}");
  ck('single_quote_mixed_fixable', rq2.ok === true && rq2.rules.indexOf('single_to_double') >= 0, JSON.stringify(rq2.rules));
  const rq3 = attemptRepair("{'a':1,'b':'x'}");
  const rq3v = rq3.ok ? JSON.parse(rq3.text) : null;
  ck('single_quote_keys_and_values', !!rq3v && rq3v.a === 1 && rq3v.b === 'x', rq3.text);

  ck('balance_clean', balanceClose('{"a":1}') === null);
  ck('balance_open_obj', balanceClose('{"a":1') === '{"a":1}');
  ck('balance_open_arr', balanceClose('[1,2') === '[1,2]');
  ck('balance_in_str', balanceClose('{"a":"x') === '{"a":"x"}');

  ck('posOf_hit', posOf('Unexpected token } in JSON at position 42') === 42);
  ck('posOf_miss', posOf('nope') === null);

  ck('quantile_median', quantile([1, 2, 3], 0.5) === 2);
  ck('quantile_empty', quantile([], 0.5) === 0);
  ck('clampInt_def', clampInt(undefined, 7, 1, 9) === 7);
  ck('clampInt_lo', clampInt(-5, 7, 1, 9) === 1);
  ck('clampInt_hi', clampInt(99, 7, 1, 9) === 9);

  const p = buildProfile(new Map([['a', 3], ['b', 1]]), 3, 0);
  ck('profile_order', p.keys[0].key === 'a' && p.keys[0].rate === 100);
  ck('profile_second', p.keys[1].key === 'b' && p.keys[1].rate === 33.33);

  const np = buildProfile(new Map(), 0, 0);
  ck('profile_empty', np.keys.length === 0 && np.objects === 0);

  // v1.7：run() 端到端契约补测。原有 33 条全测纯函数（attemptRepair /
  // balanceClose / buildProfile …），run() 的 verdict / pass / errOp 一条没测。
  // 实测反例（2026-12-04 取证轮，/tmp/real-bad.jsonl）：一条只有 1 个 } 缺失的行
  // 会被 guess_close_bracket 猜补，计数上 repaired=1 看着像修好；
  // 若不同时降级成 verdict:'lossy_repair' + pass:false，调用方无法区分
  // 「确定修好」与「猜的」—— 这正是 v1.6 注释记录过的那类漏判。
  try {
    const os2 = require('node:os');
    const path2 = require('node:path');
    const dir = fs.mkdtempSync(path2.join(os2.tmpdir(), 'jr-st-'));
    const badP = path2.join(dir, 'bad.jsonl');
    fs.writeFileSync(badP, '{"a":1,"b":"ok"}\n{"a":4,"b":"unclosed"\n');
    const rBad = run({ path: badP, limit: 5 });
    ck('run_lossy_must_fail', rBad.pass === false && rBad.verdict === 'lossy_repair', rBad.verdict + '/pass=' + rBad.pass);

    const okP = path2.join(dir, 'ok.jsonl');
    fs.writeFileSync(okP, '{"a":1}\n{"a":2}\n');
    const rOk = run({ path: okP, limit: 5 });
    ck('run_clean_pass', rOk.pass === true && rOk.verdict === 'pass', rOk.verdict);

    const rMiss = run({ path: path2.join(dir, 'nope.jsonl') });
    ck('run_missing_file_soft', rMiss.ok === true && rMiss.pass === false && rMiss.errOp === 'file_not_found', rMiss.errOp);

    try { for (const f of fs.readdirSync(dir)) fs.unlinkSync(path2.join(dir, f)); fs.rmdirSync(dir); } catch {}
  } catch (e) {
    ck('run_e2e_setup', false, String((e && e.message) || e));
  }

  return {
    total: T.length,
    passed: T.filter(function (x) { return x.pass; }).length,
    failures: T.filter(function (x) { return !x.pass; }).map(function (x) { return x.name; }),
    detail: T
  };
}

function main() {
  const argv = process.argv.slice(2);
  const raw = argv[0];
  if (raw === '--selfTest' || raw === '--self-test') {
    const st = selfTest();
    process.stdout.write(JSON.stringify(st) + '\n');
    if (st.failures && st.failures.length) process.exitCode = 1;
    return;
  }
  const arg = parseArg(raw);
  if (arg.selfTest === true || arg.self_check === true) {
    const st = selfTest();
    process.stdout.write(JSON.stringify(st) + '\n');
    if (st.failures && st.failures.length) process.exitCode = 1;
    return;
  }
  let out;
  try {
    out = run(arg);
  } catch (e) {
    out = {
      schema: SCHEMA, ok: true, pass: false, errOp: 'exception',
      notes: [String((e && e.stack) || e)]
    };
  }
  if (!out || out.ok === undefined) {
    if (!out) out = {};
    out.ok = true;
  }
  process.stdout.write(JSON.stringify(out) + '\n');
  // 失败退出码契约（tool-contract-probe grade A 要求）：pass===false 必须 exit!==0，
  // 否则任何以退出码为准的护栏/CI 都会把它当成功（实测 4/4 变异体 survived 的根因）。
  if (out.pass === false) process.exitCode = 1;
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  pickPath: pickPath,
  attemptRepair: attemptRepair,
  balanceClose: balanceClose,
  posOf: posOf,
  quantile: quantile,
  clampInt: clampInt,
  buildProfile: buildProfile,
  run: run,
  selfTest: selfTest
};

if (require.main === module) main();


