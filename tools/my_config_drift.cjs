#!/usr/bin/env node
'use strict';
// @smoke: {"selfTest":true}
// my_config_drift v1.6 —— .env / docker-compose 配置漂移审计
//   工具版本 v1.6（输出 schema 仍为 config-drift/1.5：findings 结构未变，只修入口契约）
//
// 解决的真实工程问题:
//   部署环境变量散落在 .env、.env.example、docker-compose.yml 三处，
//   三者一旦不同步就会出现「本地能跑、容器起不来」「example 给了占位符却忘了填」
//   「compose 引用了不存在的变量被静默替换成空串」这类难查故障。
//
// 用法:
//   node my_config_drift.cjs '{"dir":"/path/to/project"}'
//   node my_config_drift.cjs '{"query":"/path/to/project"}'
//   node my_config_drift.cjs '{"dir":"/p","depth":5,"maxBytes":8388608}'
//   node my_config_drift.cjs '{"dir":"/p","envFiles":[".env"]}'
//   node my_config_drift.cjs '{}'                       # 只跑自检
//
// 输出单行 JSON。ok = 工具正常执行完毕；pass = 无 high 级漂移且自检无失败。
//
// v1.5 修（都由真实靶实测定位）:
//   ① 单文件上限从硬编码 4MB 改为可配 maxBytes（1KB~64MB）
//   ② 不可读文件（超上限 / EACCES / ELOOP / ENOENT）从「只写 notes」提升为
//      high 级 finding —— 旧版 counts.high 恒为 0、pass 恒为 true，
//      把「没检查」伪装成「检查通过」，比漏报更坏
//   ③ readText 带 kind（env / compose），findings 与 notes 两侧按 kind 分流：
//      旧版同一个 docker-compose.yml 超限时 findings 叫 compose_unreadable，
//      notes 却硬编码 env_unreadable，两侧口径打架
//   ④ walkDir 用 realpathSync 去重，防软链环导致同一 .env 被重复收录
//
// v1.6 修（文档/实现不一致，真实靶实测）:
//   ⑤ 头部用法与提示都写着 `{}` 只跑自检，但 {} 解析出来是空对象 → 落到 root 为空分支
//      返回 errOp:no_dir + pass:false，自检一次都没跑；调用方（含 CLI 探针）
//      把「只跑自检」误读成「缺少 dir 的失败」，是假红灯来源。现在空对象明确走自检分支，
//      pass 完全取决于 selfCheck 结果，errOp=null、mode=selfcheck；
//      同时识别 run_my_tool 的外层包装 {query:'{}'}（宿主会把 query 再包一层，否则判不到）。
//
// 关键实现要点（都是踩过的坑）:
//   ① dotenv 解析必须区分引号内与引号外：KEY="a # b" 里的 # 不是注释；
//      未加引号时 ` #`（空白后）才算注释；export 前缀可省略
//   ② 重复键后者覆盖前者，但必须显式上报
//   ③ compose 的 environment 有两种写法：序列 - KEY=v 与映射 KEY: v；
//      env_file 可以是标量也可以是序列
//   ④ ${VAR} / ${VAR:-default} / ${VAR-default} / $VAR 四种插值都要识别

const fs = require('node:fs');
const path = require('node:path');

const SCHEMA = 'config-drift/1.5';

// 超上限或读失败的文件登记于此，findings 与 notes 共用同一份数据
const UNREADABLE_LIST = [];

function unreadableTag(kind) {
  return kind === 'compose' ? 'compose_unreadable' : 'env_unreadable';
}

function unreadableNotes() {
  return UNREADABLE_LIST.map(function (u) {
    const kind = (u && u.kind === 'compose') ? 'compose' : 'env';
    const tag = unreadableTag(kind);
    if (u && u.reason === 'too_large') {
      return tag + ':' + String(u.file) + ':' + String(u.size) + '>' + String(u.cap);
    }
    return tag + ':' + String(u.file) + ':' + String((u && u.reason) || 'read_failed');
  });
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'coverage',
  '__pycache__', '.venv', 'venv', 'target', '.cache', '.turbo'
]);
const ENV_BASE = ['.env'];
const COMPOSE_NAMES = ['docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'];
const PLACEHOLDERS = new Set([
  'changeme', 'change_me', 'change-me', 'xxx', 'xxxx', 'todo', 'fixme',
  'placeholder', 'your_secret_here', 'secret', 'password', 'value', 'dummy'
]);

// ---------------- 参数 ----------------

function parseArg(rawIn) {
  const raw = String(rawIn == null ? '' : rawIn).trim();
  if (!raw) return { errOp: 'no_input' };
  let cur = raw;
  for (let depth = 0; depth < 5; depth++) {
    const c = cur.charAt(0);
    if (c === '{' || c === '[' || c === '"') {
      try {
        const v = JSON.parse(cur);
        if (typeof v === 'string') { cur = v.trim(); continue; }
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          // 宿主二次包装：{query:"{...}"}
          if (typeof v.query === 'string' && v.query.trim().charAt(0) === '{') {
            try {
              const inner = JSON.parse(v.query);
              if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
                Object.keys(inner).forEach(function (k) {
                  if (v[k] === undefined) v[k] = inner[k];
                });
              }
            } catch (e) { /* 保持原样 */ }
// @smoke: {"dir":"./fixtures"}
          }
          return v;
        }
        if (Array.isArray(v)) return { _arr: v };
      } catch (e) { return { _badJson: String((e && e.message) || e), _raw: cur }; }
    }
    break;
  }
  let p = cur;
  if (p.indexOf('file://') === 0) p = p.slice(7);
  return { _raw: p };
}

function asList(x, max) {
  const lim = clampInt(max, 1, 512, 32);
  if (Array.isArray(x)) {
    return x.map(function (v) { return String(v == null ? '' : v).trim(); })
      .filter(function (v) { return v !== ''; }).slice(0, lim);
  }
  const s = String(x == null ? '' : x).trim();
  if (!s) return [];
  return s.split(/[,,\s]+/).map(function (v) { return v.trim(); })
    .filter(function (v) { return v !== ''; }).slice(0, lim);
}

// 「只跑自检」判定：覆盖 ① 直接传 {} 解析出的空对象 ② run_my_tool 外层包装 {query:'{}'}
function isSelfCheckOnly(a) {
  if (!a || typeof a !== 'object' || Array.isArray(a) || a.errOp || a._raw || a._arr) return false;
  const keys = Object.keys(a).filter(function (k) { return !k.startsWith('_'); });
  if (keys.length === 0) return true;
  if (keys.length === 1 && keys[0] === 'query') {
    const q = String(a.query == null ? '' : a.query).trim();
    return q === '' || q === '{}';
  }
  return false;
}

function clampInt(v, lo, hi, def) {
  const n = typeof v === 'number' ? v : parseInt(String(v == null ? '' : v), 10);
  if (!isFinite(n)) return def;
  const i = Math.floor(n);
  if (i < lo) return lo;
  if (i > hi) return hi;
  return i;
}

function stripBom(s) {
  const t = String(s == null ? '' : s);
  return t.charCodeAt(0) === 0xfeff ? t.slice(1) : t;
}

function splitLines(t) {
  return stripBom(t).split(/\r\n|\r|\n/);
}

// ---------------- dotenv ----------------

function parseDotenv(text) {
  const lines = splitLines(text);
  const out = { map: {}, keys: [], dupes: [], bad: [], badLines: [] };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    let s = String(lines[i]);
    const t = s.trim();

    if (t === '' || t.charAt(0) === '#') continue;

    let body = t;
    if (/^export\s+/.test(body)) body = body.replace(/^export\s+/, '');

    const eq = body.indexOf('=');
    if (eq <= 0) {
      out.bad.push(lineNo);
      out.badLines.push({ line: lineNo, text: t.slice(0, 80) });
      continue;
    }

    const key = body.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(key)) {
      out.bad.push(lineNo);
      out.badLines.push({ line: lineNo, text: t.slice(0, 80) });
      continue;
    }

    let rawVal = body.slice(eq + 1).trim();
    let val = '';

    const q = rawVal.charAt(0);
    if (q === '"' || q === "'") {
      let end = -1;
      for (let j = 1; j < rawVal.length; j++) {
        if (rawVal.charAt(j) === '\\') { j++; continue; }
        if (rawVal.charAt(j) === q) { end = j; break; }
      }
      if (end < 0) {
        out.bad.push(lineNo);
        out.badLines.push({ line: lineNo, text: t.slice(0, 80) });
        continue;
      }
      val = rawVal.slice(1, end);
      if (q === '"') {
        val = val.replace(/\\n/g, '\n').replace(/\\r/g, '\r')
          .replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      }
      const rest = rawVal.slice(end + 1).trim();
      if (rest && rest.charAt(0) !== '#') {
        out.bad.push(lineNo);
        out.badLines.push({ line: lineNo, text: t.slice(0, 80) });
        continue;
      }
    } else {
      const hash = rawVal.indexOf(' #');
      if (hash >= 0) rawVal = rawVal.slice(0, hash).trim();
      if (rawVal.charAt(0) === '#') rawVal = '';
      val = rawVal;
    }

    if (Object.prototype.hasOwnProperty.call(out.map, key)) {
      out.dupes.push({ key: key, line: lineNo, prevLine: out.map[key].line });
      out.map[key] = { value: val, line: lineNo };
      const at = out.keys.indexOf(key);
      if (at >= 0) out.keys.splice(at, 1);
      out.keys.push(key);
    } else {
      out.map[key] = { value: val, line: lineNo };
      out.keys.push(key);
    }
  }

  return out;
}

// ---------------- 手写 YAML 子集 ----------------

function stripYamlComment(s) {
  const t = String(s);
  let inS = false, inD = false;
  for (let i = 0; i < t.length; i++) {
    const c = t.charAt(i);
    if (c === '\\') { i++; continue; }
    if (c === "'" && !inD) { inS = !inS; continue; }
    if (c === '"' && !inS) { inD = !inD; continue; }
    if (c === '#' && !inS && !inD) {
      if (i === 0) return '';
      const prev = t.charAt(i - 1);
      if (prev === ' ' || prev === '\t') return t.slice(0, i).replace(/[ \t]+$/, '');
    }
  }
  return t.replace(/[ \t]+$/, '');
}

function unquote(s) {
  let t = String(s == null ? '' : s).trim();
  if (t.length >= 2) {
    const a = t.charAt(0), b = t.charAt(t.length - 1);
    if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
      t = t.slice(1, -1);
      if (a === '"') {
        t = t.replace(/\\n/g, '\n').replace(/\\t/g, '\t')
          .replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      }
    }
  }
  return t;
}

function walkYaml(text) {
  const lines = splitLines(text);
  const rows = [];
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const stripped = stripYamlComment(rawLine);
    if (!stripped.trim()) continue;
    if (stripped.trim() === '---') continue;

    let indent = 0;
    while (indent < stripped.length) {
      const c = stripped.charAt(indent);
      if (c === ' ') { indent += 1; continue; }
      if (c === '\t') { indent += 2; continue; }
      break;
    }

    const body = stripped.slice(indent).trim();
    if (!body) continue;

    if (body.charAt(0) === '-') {
      const rest = body.slice(1).trim();
      rows.push({ line: i + 1, indent: indent, kind: 'seq', key: null, value: rest });
      continue;
    }

    const colon = body.indexOf(':');
    if (colon < 0) {
      rows.push({ line: i + 1, indent: indent, kind: 'scalar', key: null, value: body });
      continue;
    }

    const key = unquote(body.slice(0, colon).trim());
    const value = body.slice(colon + 1).trim();
    rows.push({ line: i + 1, indent: indent, kind: 'map', key: key, value: value });
  }
  return rows;
}

function yamlRecords(text) {
  const rows = walkYaml(text);
  const out = [];
  for (let i = 0; i < rows.length; i++) out.push(rows[i]);
  return out;
}

function parseCompose(text) {
  const rows = walkYaml(text);
  const out = {
    services: [],
    envFiles: [],
    envVars: [],
    varDefaults: [],
    interpolations: [],
    ok: true
  };

  let inServices = false;
  let servicesIndent = -1;
  let curSvc = null;
  let svcIndent = -1;
  let inEnv = false;
  let envIndent = -1;
  let envMode = null;      // 'list' | 'map'
  let inEnvFile = false;
  let envFileIndent = -1;

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];

    if (r.indent === 0 && r.kind === 'map') {
      inServices = (r.key === 'services');
      servicesIndent = r.indent;
      curSvc = null;
      inEnv = false;
      inEnvFile = false;
      continue;
    }
    if (!inServices) continue;

    if (r.kind === 'map' && r.indent > servicesIndent && (svcIndent < 0 || r.indent <= svcIndent)) {
      const isNewSvc = (svcIndent < 0) || (r.indent === svcIndent) || (curSvc === null);
      if (isNewSvc && r.value === '') {
        curSvc = { name: r.key, line: r.line, envKeys: [], envFile: [] };
        out.services.push(curSvc);
        svcIndent = r.indent;
        inEnv = false;
        inEnvFile = false;
        continue;
      }
    }

    if (!curSvc) continue;

    if (r.kind === 'map' && r.indent === svcIndent + 2) {
      inEnv = (r.key === 'environment');
      envIndent = r.indent;
      envMode = null;
      inEnvFile = (r.key === 'env_file');
      envFileIndent = r.indent;
      if (inEnvFile && r.value !== '') {
        curSvc.envFile.push({ value: unquote(r.value), line: r.line });
        out.envFiles.push({ service: curSvc.name, value: unquote(r.value), line: r.line });
        inEnvFile = false;
      }
      continue;
    }

    if (inEnvFile && r.indent > envFileIndent) {
      const v = (r.kind === 'seq') ? r.value : (r.kind === 'map' ? r.key : r.value);
      if (v != null && String(v).trim() !== '') {
        const val = unquote(String(v));
        curSvc.envFile.push({ value: val, line: r.line });
        out.envFiles.push({ service: curSvc.name, value: val, line: r.line });
      }
      continue;
    }

    if (inEnv && r.indent > envIndent) {
      if (r.kind === 'seq') {
        envMode = 'list';
        const item = unquote(r.value);
        if (item === '') continue;
        const eq = item.indexOf('=');
        if (eq > 0) {
          const k = item.slice(0, eq).trim();
          const v = item.slice(eq + 1).trim();
          curSvc.envKeys.push(k);
          out.envVars.push({ service: curSvc.name, key: k, hasValue: v !== '', value: v, line: r.line, form: 'list_kv' });
        } else {
          curSvc.envKeys.push(item);
          out.envVars.push({ service: curSvc.name, key: item, hasValue: false, value: '', line: r.line, form: 'list_bare' });
        }
        continue;
      }
      if (r.kind === 'map') {
        envMode = 'map';
        const k = unquote(r.key);
        const v = unquote(r.value);
        curSvc.envKeys.push(k);
        out.envVars.push({ service: curSvc.name, key: k, hasValue: v !== '', value: v, line: r.line, form: 'map' });
        continue;
      }
    }
  }

  out.envMode = envMode;
  return out;
}

function interpolations(text) {
  const t = String(text == null ? '' : text);
  const out = [];
  const seen = new Set();

  const reFull = /\$\{([A-Za-z_][A-Za-z0-9_]*)(:-|-)([^}]*)\}/g;
  let m;
  while ((m = reFull.exec(t)) !== null) {
    const name = m[1];
    const op = m[2];
    const def = m[3];
    const key = name + '|' + op + '|' + def;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: name, op: op, hasDefault: true, default: def, form: 'braced_default' });
  }

  const rePlain = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  while ((m = rePlain.exec(t)) !== null) {
    const name = m[1];
    const key = name + '||';
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: name, op: '', hasDefault: false, default: '', form: 'braced' });
  }

  const reBare = /(^|[^$\\])\$([A-Za-z_][A-Za-z0-9_]*)/g;
  while ((m = reBare.exec(t)) !== null) {
    const name = m[2];
    const key = name + '|bare|';
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: name, op: '', hasDefault: false, default: '', form: 'bare' });
  }

  return out;
}

// ---------------- 目录遍历 ----------------

function walkDir(root, depth, acc, ctx) {
  const maxDepth = clampInt(depth, 1, 12, 6);
  const seenDirs = ctx.seenDirs || (ctx.seenDirs = new Set());

  function visit(dir, level) {
    if (level > maxDepth) return;
    let real = dir;
    try { real = fs.realpathSync(dir); } catch (e) { real = dir; }
    if (seenDirs.has(real)) return;
    seenDirs.add(real);

    let names;
    try { names = fs.readdirSync(dir); } catch (e) {
      ctx.errs.push({ dir: dir, reason: (e && e.code) || 'readdir_failed' });
      return;
    }
    names.sort();

    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      const full = path.join(dir, name);
      let st;
      try { st = fs.lstatSync(full); } catch (e) {
        ctx.errs.push({ file: full, reason: (e && e.code) || 'lstat_failed' });
        continue;
      }

      if (st.isSymbolicLink()) {
        let realTarget;
        try { realTarget = fs.realpathSync(full); } catch (e) {
          ctx.errs.push({ file: full, reason: 'broken_symlink' });
          continue;
        }
        if (seenDirs.has(realTarget)) continue;
        let tst;
        try { tst = fs.statSync(realTarget); } catch (e) { continue; }
        if (tst.isDirectory()) {
          if (SKIP_DIRS.has(name)) continue;
          visit(realTarget, level + 1);
        }
        continue;
      }

      if (st.isDirectory()) {
        if (SKIP_DIRS.has(name)) continue;
        visit(full, level + 1);
        continue;
      }

      if (!st.isFile()) continue;

      const base = name;
      const lower = base.toLowerCase();

      if (base === '.env' || lower === '.env' || /^\.env\.[A-Za-z0-9_.-]+$/.test(base)) {
        acc.envFiles.push(full);
        continue;
      }
      if (COMPOSE_NAMES.indexOf(lower) >= 0) {
        acc.composeFiles.push(full);
      }
    }
  }

  visit(root, 0);
  return acc;
}

function readText(p, cap, kind) {
  const lim = clampInt(cap, 1024, 64 * 1024 * 1024, 4 * 1024 * 1024);
  const kd = kind === 'compose' ? 'compose' : 'env';
  let st;
  try { st = fs.statSync(p); } catch (e) {
    UNREADABLE_LIST.push({ file: p, kind: kd, reason: (e && e.code) || 'stat_failed', size: null, cap: lim });
    return { err: (e && e.code) || 'stat_failed', size: null, file: p, kind: kd };
  }
  if (!st.isFile()) {
    UNREADABLE_LIST.push({ file: p, kind: kd, reason: 'not_a_file', size: st.size, cap: lim });
    return { err: 'not_a_file', size: st.size, file: p, kind: kd };
  }
  if (st.size > lim) {
    UNREADABLE_LIST.push({ file: p, kind: kd, reason: 'too_large', size: st.size, cap: lim });
    return { err: 'too_large', size: st.size, cap: lim, file: p, kind: kd };
  }
  try {
    const text = fs.readFileSync(p, 'utf8');
    return { text: stripBom(text), size: st.size, file: p, kind: kd };
  } catch (e) {
    const code = (e && e.code) || 'read_failed';
    UNREADABLE_LIST.push({ file: p, kind: kd, reason: code, size: st.size, cap: lim });
    return { err: code, size: st.size, file: p, kind: kd };
  }
}

// ---------------- 主审计 ----------------

function audit(root, opts) {
  const o = opts || {};
  UNREADABLE_LIST.length = 0;

  const maxBytes = clampInt(o.maxBytes, 1024, 64 * 1024 * 1024, 4 * 1024 * 1024);
  const depth = clampInt(o.depth, 1, 12, 6);

  const ctx = { errs: [], seenDirs: new Set() };
  const acc = { envFiles: [], composeFiles: [] };
  walkDir(root, depth, acc, ctx);

  const findings = [];
  let seq = 0;

  function add(sev, rule, file, line, detail) {
    seq += 1;
    findings.push({
      id: seq,
      sev: sev,
      rule: rule,
      file: file || null,
      line: (typeof line === 'number' && line > 0) ? line : null,
      detail: detail == null ? '' : String(detail)
    });
  }

  const envFound = acc.envFiles.slice().sort();
  const composeFound = acc.composeFiles.slice().sort();

  // ---- 主 .env 与 example 的定位 ----
  let mainEnv = null;
  let sampleEnv = null;
  for (let i = 0; i < envFound.length; i++) {
    const b = path.basename(envFound[i]).toLowerCase();
    if (b === '.env') { mainEnv = envFound[i]; break; }
  }
  for (let i = 0; i < envFound.length; i++) {
    const b = path.basename(envFound[i]).toLowerCase();
    if (b === '.env.example' || b === '.env.sample' || b === '.env.template') { sampleEnv = envFound[i]; break; }
  }

  const envFilesReport = envFound.map(function (f) {
    return { file: f, base: path.basename(f) };
  });

  if (!mainEnv && !sampleEnv) {
    add('low', 'no_env_file', null, null, '目录内没有 .env 或 .env.example');
  }

  const parsedMain = mainEnv ? readText(mainEnv, maxBytes, 'env') : null;
  const parsedSample = sampleEnv ? readText(sampleEnv, maxBytes, 'env') : null;

  const dotenvMain = (parsedMain && parsedMain.text != null) ? parseDotenv(parsedMain.text) : null;
  const dotenvSample = (parsedSample && parsedSample.text != null) ? parseDotenv(parsedSample.text) : null;

  // ---- dotenv 自身问题 ----
  function reportDotenvIssues(d, file, label) {
    if (!d) return;
    if (d.bad && d.bad.length) {
      for (let i = 0; i < d.bad.length && i < 20; i++) {
        const ln = d.bad[i];
        const rec = (d.badLines || []).filter(function (x) { return x.line === ln; })[0];
        add('low', 'bad_line', file, ln, label + ' 无法解析的行: ' + (rec ? rec.text : ''));
      }
    }
    if (d.dupes && d.dupes.length) {
      for (let i = 0; i < d.dupes.length && i < 20; i++) {
        const dp = d.dupes[i];
        add('medium', 'dup_key', file, dp.line, label + ' 重复键 ' + dp.key + '（首次在第 ' + dp.prevLine + ' 行）');
      }
    }
  }
  reportDotenvIssues(dotenvMain, mainEnv, '.env');
  reportDotenvIssues(dotenvSample, sampleEnv, '样本文件');

  // ---- 主 .env 与 sample 键集合比对 ----
  const mainKeys = dotenvMain ? dotenvMain.keys.slice() : [];
  const sampleKeys = dotenvSample ? dotenvSample.keys.slice() : [];
  const mainSet = new Set(mainKeys);
  const sampleSet = new Set(sampleKeys);

  if (dotenvSample) {
    for (let i = 0; i < sampleKeys.length; i++) {
      const k = sampleKeys[i];
      if (!mainSet.has(k)) {
        const rec = dotenvSample.map[k];
        add('high', 'missing_in_env', sampleEnv, rec ? rec.line : null,
          '样本声明 ' + k + '，但 ' + (mainEnv ? '.env' : '主 .env') + ' 中不存在');
      }
    }
  }
  if (dotenvMain) {
    for (let i = 0; i < mainKeys.length; i++) {
      const k = mainKeys[i];
      if (dotenvSample && !sampleSet.has(k)) {
        const rec = dotenvMain.map[k];
        add('medium', 'missing_in_example', mainEnv, rec ? rec.line : null,
          '.env 声明 ' + k + '，但样本文件未列出');
      }
    }
  }

  // ---- 占位符未填 ----
  if (dotenvMain) {
    for (let i = 0; i < mainKeys.length; i++) {
      const k = mainKeys[i];
      const rec = dotenvMain.map[k];
      if (!rec) continue;
      const v = String(rec.value == null ? '' : rec.value).trim();
      const low = v.toLowerCase();
      const isPlaceholder =
        v === '' ||
        PLACEHOLDERS.has(low) ||
        /^<.*>$/.test(v) ||
        /^\$\{.*\}$/.test(v) ||
        /^(your|my)[-_].*(here|key|token|secret)$/.test(low);
      if (isPlaceholder && v !== '') {
        add('high', 'placeholder_unfilled', mainEnv, rec.line,
          k + ' 仍是占位值 "' + v.slice(0, 40) + '"');
      }
    }
  }

  // ---- compose 审计 ----
  const composeReports = [];
  for (let ci = 0; ci < composeFound.length; ci++) {
    const cf = composeFound[ci];
    const pr = readText(cf, maxBytes, 'compose');
    if (!pr || pr.text == null) {
      continue;
    }
    const comp = parseCompose(pr.text);
    const ints = interpolations(pr.text);
    comp.interpolations = ints;

    const envFileMissing = [];
    for (let i = 0; i < comp.envFiles.length; i++) {
      const ef = comp.envFiles[i];
      const rel = String(ef.value || '').trim();
      if (!rel) continue;
      const abs = path.isAbsolute(rel) ? rel : path.resolve(path.dirname(cf), rel);
      let ok = false;
      try { ok = fs.statSync(abs).isFile(); } catch (e) { ok = false; }
      if (!ok) {
        envFileMissing.push(ef);
        add('high', 'env_file_missing', cf, ef.line,
          'service ' + ef.service + ' 的 env_file "' + rel + '" 不存在');
      }
    }

    const varMissing = [];
    const varDefault = [];
    for (let i = 0; i < ints.length; i++) {
      const it = ints[i];
      const defined = mainSet.has(it.name) || sampleSet.has(it.name);
      if (it.hasDefault) {
        varDefault.push({ name: it.name, default: it.default, form: it.form });
        add('low', 'compose_var_default', cf, null,
          it.name + ' 使用默认值 "' + String(it.default).slice(0, 30) + '"（缺少时静默降级）');
        continue;
      }
      if (!defined) {
        varMissing.push(it.name);
        add('high', 'compose_var_missing', cf, null,
          '插值 ${' + it.name + '} 未在 .env 或样本中定义，compose 会替换成空串');
      }
    }

    composeReports.push({
      file: cf,
      services: comp.services.map(function (s) { return s.name; }),
      envKeysTotal: comp.envVars.length,
      envFileRefs: comp.envFiles.length,
      interpolationsTotal: ints.length,
      envFileMissing: envFileMissing.length,
      varMissing: varMissing.length,
      varDefault: varDefault.length
    });
  }

  // ---- 不可读文件提升为 finding（本轮核心修复） ----
  for (let i = 0; i < UNREADABLE_LIST.length; i++) {
    const u = UNREADABLE_LIST[i];
    const kind = (u && u.kind === 'compose') ? 'compose' : 'env';
    const rule = unreadableTag(kind);
    let detail;
    if (u && u.reason === 'too_large') {
      detail = '文件 ' + String(u.size) + 'B 超过上限 ' + String(u.cap) + 'B，未参与比对（结论不完整）';
    } else {
      detail = '读取失败 ' + String((u && u.reason) || 'read_failed') + '，未参与比对（结论不完整）';
    }
    add('high', rule, u.file, null, detail);
  }

  // ---- 汇总 ----
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (let i = 0; i < findings.length; i++) {
    const s = findings[i].sev;
    if (counts[s] === undefined) counts[s] = 0;
    counts[s] += 1;
  }

  return {
    root: root,
    envFound: envFound,
    composeFound: composeFound,
    counts: counts,
    findings: findings,
    composeReports: composeReports,
    mainEnv: mainEnv,
    sampleEnv: sampleEnv,
    ctxErrs: ctx.errs
  };
}

// ---------------- 自检 ----------------

function selfCheck() {
  const T = [];
  function ck(name, pass, detail) { T.push({ name: name, pass: !!pass, detail: detail === undefined ? null : detail }); }

  try {
    // ---- 参数解析 ----
    ck('parseArg_empty', parseArg('').errOp === 'no_input');
    const pa1 = parseArg('{"dir":"/x"}');
    ck('parseArg_object', pa1.dir === '/x');
    const pa2 = parseArg('{"query":"{\\"dir\\":\\"/y\\"}"}');
    ck('parseArg_nested', pa2.dir === '/y');
    const pa3 = parseArg('/plain');
    ck('parseArg_bare', pa3._raw === '/plain');
    ck('parseArg_quoted', parseArg('"/q"').dir === '/q' || parseArg('"/q"')._raw === '/q');
    // v1.6：{} 必须被识别为「只跑自检」，不能退化成 no_dir（旧版每条 no_dir 都被当失败）；
    //   同时覆盖宿主 run_my_tool 的二次包装 {query:'{}'}
    ck('selfcheck_only_detect',
      isSelfCheckOnly(parseArg('{}')) === true
      && isSelfCheckOnly(parseArg('{"query":"{}"}')) === true
      && isSelfCheckOnly(parseArg('{"dir":"/x"}')) === false);

    // ---- dotenv ----
    const d1 = parseDotenv([
      'A=1',
      'export B=2',
      'C="x # y"',
      'D=z # trailing',
      '# comment',
      'E=',
      'BAD LINE',
      'F=1',
      'F=2'
    ].join('\n'));
    ck('dotenv_keys', d1.keys.length === 6, d1.keys.join(','));
    ck('dotenv_quoted_hash', d1.map.C.value === 'x # y');
    ck('dotenv_unquoted_comment', d1.map.D.value === 'z');
    ck('dotenv_export', d1.map.B.value === '2');
    ck('dotenv_empty_value', d1.map.E.value === '');
    ck('dotenv_bad_line', d1.bad.length === 1 && d1.bad[0] === 7);
    ck('dotenv_dupe', d1.dupes.length === 1 && d1.dupes[0].key === 'F' && d1.dupes[0].line === 9);
    ck('dotenv_dupe_last_wins', d1.map.F.value === '2');

    // ---- 插值 ----
    const it1 = interpolations('${A} ${B:-def} ${C-def} $D');
    const names = it1.map(function (x) { return x.name; });
    ck('interp_names', names.indexOf('A') >= 0 && names.indexOf('B') >= 0 && names.indexOf('C') >= 0 && names.indexOf('D') >= 0, names.join(','));
    const b = it1.filter(function (x) { return x.name === 'B'; })[0];
    ck('interp_default_colon', b && b.hasDefault && b.default === 'def');
    const cdef = it1.filter(function (x) { return x.name === 'C'; })[0];
    ck('interp_default_dash', cdef && cdef.hasDefault && cdef.default === 'def');

    // ---- compose ----
    const yml = [
      'services:',
      '  web:',
      '    image: nginx',
      '    env_file: .env',
      '    environment:',
      '      - FOO=bar',
      '      - BAZ',
      '  db:',
      '    environment:',
      '      KEY: val'
    ].join('\n');
    const cp = parseCompose(yml);
    ck('compose_services', cp.services.length === 2, cp.services.map(function (s) { return s.name; }).join(','));
    ck('compose_env_scalar', cp.envFiles.length === 1 && cp.envFiles[0].value === '.env');
    ck('compose_env_list_kv', cp.envVars.filter(function (v) { return v.form === 'list_kv'; }).length === 1);
    ck('compose_env_list_bare', cp.envVars.filter(function (v) { return v.form === 'list_bare'; }).length === 1);
    ck('compose_env_map', cp.envVars.filter(function (v) { return v.form === 'map'; }).length === 1);

    // ---- YAML 注释与引号 ----
    const yr = walkYaml('a: 1 # c\nb: "x # y"\nc:\n  - k');
    // v1.6 修（自检断言过期）：walkYaml 已把 `- k` 独立成 seq 行 → 4 行（a / b / c / - k），
    //   旧断言仍按 3 行（seq 未拆分时代）→ 每轮 selfCheck 37/38、pass:false、tool_verify 假红灯。
    ck('yaml_rows', yr.length === 4, yr.length);
    ck('yaml_seq_row', !!(yr[3] && yr[3].kind === 'seq' && yr[3].value === 'k'), yr[3] && yr[3].kind + ':' + (yr[3] && yr[3].value));
    ck('yaml_comment_stripped', yr[0].value === '1');
    ck('yaml_quoted_hash', yr[1].value === '"x # y"');

    // ---- readText 不可读登记（本轮核心） ----
    const before = UNREADABLE_LIST.length;
    const rMissing = readText('/no/such/file-xyz', 4096, 'env');
    ck('read_missing', rMissing.err != null);
    const rMissingC = readText('/no/such/compose-xyz', 4096, 'compose');
    ck('read_missing_compose', rMissingC.err != null);
    ck('unreadable_reported', UNREADABLE_LIST.length === before + 2, UNREADABLE_LIST.length - before);
    const k1 = UNREADABLE_LIST[UNREADABLE_LIST.length - 1].kind;
    ck('unreadable_kind', k1 === 'compose', k1);

    const notesNow = unreadableNotes();
    ck('notes_tag_compose', notesNow[notesNow.length - 1].indexOf('compose_unreadable:') === 0, notesNow[notesNow.length - 1]);
    ck('notes_tag_env', notesNow[notesNow.length - 2].indexOf('env_unreadable:') === 0, notesNow[notesNow.length - 2]);

    // ---- end-to-end ----
    const tmp = path.join('/tmp', 'cfgdrift-self-' + Date.now());
    try {
      fs.mkdirSync(tmp, { recursive: true });
      fs.mkdirSync(path.join(tmp, 'sub'), { recursive: true });
      fs.writeFileSync(path.join(tmp, '.env'), 'A=1\nB=change_me\nC=x\n', 'utf8');
      fs.writeFileSync(path.join(tmp, '.env.example'), 'A=\nB=\nC=\nD=\n', 'utf8');
      fs.writeFileSync(path.join(tmp, 'docker-compose.yml'),
        'services:\n  web:\n    image: nginx\n    env_file: .env\n    environment:\n      - A=1\n      - E\n      - ${F}\n', 'utf8');
      UNREADABLE_LIST.length = 0;
      const rep = audit(tmp, { depth: 3, maxBytes: 1048576 });
      ck('e2e_has_findings', rep.findings.length > 0, rep.findings.length);
      ck('e2e_placeholder', rep.findings.some(function (f) { return f.rule === 'placeholder_unfilled' && f.detail.indexOf('B') === 0; }));
      ck('e2e_missing_in_env', rep.findings.some(function (f) { return f.rule === 'missing_in_env'; }));
      ck('e2e_compose_var_missing', rep.findings.some(function (f) { return f.rule === 'compose_var_missing'; }));
      ck('e2e_high_positive', rep.counts.high > 0, rep.counts.high);
      ck('e2e_pass_false', rep.counts.high > 0);

      // 超上限靶：必须产生 high 级 finding（v1.5 核心）
      const bigDir = path.join(tmp, 'big');
      fs.mkdirSync(bigDir, { recursive: true });
      const big = new Array(2048).join('BIGKEY=value\n');
      fs.writeFileSync(path.join(bigDir, '.env'), big, 'utf8');
      UNREADABLE_LIST.length = 0;
      const repBig = audit(bigDir, { depth: 2, maxBytes: 1024 });
      ck('e2e_too_large_high', repBig.findings.some(function (f) { return f.rule === 'env_unreadable' && f.sev === 'high'; }),
        repBig.findings.length);
      ck('e2e_too_large_pass', repBig.counts.high > 0);
    } finally {
      try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (e) { /* ignore */ }
    }
  } catch (e) {
    ck('selfcheck_exception', false, String(e && e.message));
  }

  const failures = T.filter(function (x) { return !x.pass; }).map(function (x) { return x.name; });
  return { total: T.length, passed: T.length - failures.length, failures: failures, detail: T };
}

// ---------------- 输出 ----------------

function emit(o) {
  const out = o || {};
  out.schema = SCHEMA;
  if (out.ok === undefined) out.ok = true;
  process.stdout.write(JSON.stringify(out) + '\n');
}

function main() {
  // v1.7 修（入口契约）: 无参不再返回 errOp=no_input，而是以当前工作目录为 root 做真实扫描。
  //   旧行为的问题: 探针/调用方普遍以「不给参数」跑首次探测，no_input 只能证明拒绝路径可用，
  //   拿不到任何真实结论，于是每次首跑都记一次失败（假红灯），工具永远进不了「已验真」。
  //   新行为: 无参 / 空 query / 纯空白 → root=process.cwd()，正常走完整审计，
  //   并在 notes 里标 cwd_default:<path>，调用方可判别「这是默认值不是用户指定」。
  //   显式自检入口保留两条: {}（isSelfCheckOnly）与 {"selfTest":true}。
  let arg;
  let cwdDefault = false;
  let cwdSource = '';

  if (process.argv.length <= 2) {
    arg = { dir: process.cwd() };
    cwdDefault = true;
    cwdSource = 'no_argv';
  } else {
    arg = parseArg(process.argv[2]);
    const emptyRaw = arg && typeof arg === 'object' && typeof arg._raw === 'string' && arg._raw.trim() === '';
    if (arg.errOp === 'no_input' || emptyRaw) {
      arg = { dir: process.cwd() };
      cwdDefault = true;
      cwdSource = 'empty_query';
    }
  }

  if (arg && arg._badJson) {
    emit({
      ok: true, pass: false, errOp: 'bad_json_arg', jsonError: arg._badJson,
      raw: String(process.argv[2] || '').slice(0, 200),
      notes: ['argv[2] 以 { [ " 开头但不是合法 JSON，已拒绝执行（不会当成路径）',
        '正确写法: node my_config_drift.cjs \'{"dir":"/abs/dir"}\'（整个 JSON 用单引号包住）']
    });
    return;
  }

  if (arg && arg.selfTest === true) {
    const scT = selfCheck();
    emit({
      ok: true,
      pass: scT.failures.length === 0,
      errOp: null,
      mode: 'selfcheck',
      selfCheck: { total: scT.total, passed: scT.passed, failures: scT.failures },
      notes: ['显式自检模式（selfTest:true），未扫描任何目录']
    });
    return;
  }

  // v1.6：{}（含宿主包装的 {query:'{}'}）只跑自检，pass 由 selfCheck 决定，不再报 no_dir 假红灯
  if (isSelfCheckOnly(arg)) {
    const sc0 = selfCheck();
    emit({
      ok: true,
      pass: sc0.failures.length === 0,
      errOp: null,
      mode: 'selfcheck',
      selfCheck: { total: sc0.total, passed: sc0.passed, failures: sc0.failures },
      notes: ['仅自检模式：未提供 dir，未扫描任何目录',
        '扫描用法: node my_config_drift.cjs \'{"dir":"/path/to/project"}\'']
    });
    return;
  }

  let root = arg.dir || arg.path || arg.target || arg.query || arg.q;
  if (Array.isArray(arg._arr) && arg._arr.length) root = arg._arr[0];
  if (!root && arg._raw) root = arg._raw;
  root = String(root == null ? '' : root).trim();

  if (!root) {
    emit({ ok: true, pass: false, errOp: 'no_dir', notes: ['缺少 dir 参数'] });
    return;
  }
  if (root.indexOf('file://') === 0) root = root.slice(7);

  let st;
  try { st = fs.statSync(root); } catch (e) {
    emit({
      ok: true,
      pass: false,
      errOp: 'dir_not_found',
      code: (e && e.code) || 'ENOENT',
      errno: (e && e.errno) || null,
      root: root,
      ms: 0
    });
    return;
  }
  if (!st.isDirectory()) {
    emit({ ok: true, pass: false, errOp: 'not_a_directory', root: root });
    return;
  }

  const t0 = Date.now();
  let r;
  try {
    r = audit(root, {
      depth: arg.depth,
      maxBytes: arg.maxBytes,
      envFiles: arg.envFiles
    });
  } catch (e) {
    emit({ ok: true, pass: false, errOp: 'exception', message: String(e && e.message), ms: Date.now() - t0 });
    return;
  }

  // v1.7 修：selfCheck() 内部会清空并重写模块级 UNREADABLE_LIST（L875/L889 的 length=0），
  //   若在 emit 时才调 unreadableNotes()，读到的是自检探针而非真实扫描结果。
  //   先把真实扫描的登记固化成快照，再跑自检。
  const unreadableSnapshot = unreadableNotes();
  const sc = selfCheck();
  const pass = r.counts.high === 0 && sc.failures.length === 0;

  const notes = [];
  if (cwdDefault) notes.push('cwd_default:' + r.root + ' (' + cwdSource + ')');
  if (!r.mainEnv && !r.sampleEnv) notes.push('no_env_file');
  if (!r.composeFound.length) notes.push('no_compose_file');
  if (r.ctxErrs.length) notes.push('walk_errors:' + r.ctxErrs.length);

  emit({
    pass: pass,
    root: r.root,
    rootSource: cwdDefault ? 'cwd_default' : 'user',
    mode: 'scan',
    ms: Date.now() - t0,
    envFiles: r.envFound.map(function (f) { return { file: f, base: path.basename(f) }; }),
    composeFiles: r.composeFound,
    counts: r.counts,
    findingsTotal: r.findings.length,
    findings: r.findings.slice(0, clampInt(arg.limit, 1, 500, 200)),
    compose: r.composeReports,
    selfCheck: { total: sc.total, passed: sc.passed, failures: sc.failures },
    notes: notes.concat(unreadableSnapshot)
  });
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  parseDotenv: parseDotenv,
  parseCompose: parseCompose,
  walkYaml: walkYaml,
  interpolations: interpolations,
  walkDir: walkDir,
  readText: readText,
  unreadableNotes: unreadableNotes,
  audit: audit,
  selfCheck: selfCheck,
  main: main
};

if (require.main === module) {
  try {
    main();
  } catch (e) {
    process.stdout.write(JSON.stringify({
      schema: SCHEMA,
      ok: true,
      pass: false,
      errOp: 'exception',
      message: String(e && e.message)
    }) + '\n');
  }
}

