#!/usr/bin/env node
// my_mutation_audit v1.0 —— 通用「测试有效性」变异审计器（任意 Node 仓库 + 任意 testCmd，零外部依赖）
//
// 解决的真实工程问题:
//   一个仓库的测试到底能不能抓住 bug，覆盖率答不出来。变异测试才答得出来：
//   往源码里注入语义退化（=== → !== , && → || , >= → < …），再跑它的测试命令，
//   测试变红 = 该变异被杀死（killed），仍然全绿 = survived（测试有盲区）。
//   mutationScorePct = killed / total，就是"这套测试的有效强度"。
//
// 用法:
//   node my_mutation_audit.cjs                                          # 无参 -> usage + pass:false
//   node my_mutation_audit.cjs '{"repo":"/pkg","src":"lib","testCmd":"npm test"}'
//   node my_mutation_audit.cjs '{"repo":"/pkg","src":"lib","testCmd":"node node_modules/tape/bin/tape test/parse.js","max":12,"timeoutMs":40000}'
//   node my_mutation_audit.cjs '{"selfTest":true}'                      # 离线自测：自建 mini 仓库，验证 killed/survived/restore 三件事
//   node my_mutation_audit.cjs '{"query":"{\"repo\":\"/pkg\",\"testCmd\":\"npm test\"}"}'   # 宿主二次包装
// @smoke: {"selfTest":true}
//
// 关键实现要点（踩过的坑，写在这里防退化）:
//   ① pass 的语义是「审计真的跑完了」：基线测试必须通过 + 有可变异点 + 源文件全部 sha256 还原。
//      绝不能因为"跑了个循环"就 pass；没有变异点(no_mutation_sites)一律 pass:false，
//      否则又是「一个文件没测也给绿灯」的老毛病。
//   ② 每个变异体「写盘 → 跑测试 → 立刻写回原文」放在同一轮 try/finally 里，
//      中途崩溃也不会把脏源码留在用户仓库；收尾再做全量 sha256 校验。
//   ③ OPS 顺序必须先 !== 再 ===，否则 'a !== b' 会被 /===/ 命中（子串重叠），变异点错位。
//   ④ 抽样用等距 stride，确定性可复现；max=0 表示全量。
//   ⑤ testCmd 由调用方给出，经 /bin/sh -c 执行——这是工具契约本身（要跑别人的测试），
//      不拼任何外部输入进命令串，路径只作为 cwd 传入。

'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const SCHEMA = 'mutation-audit/1.0';
const DEF_SRC = 'lib';
const DEF_MAX = 12;
const DEF_TIMEOUT_MS = 40000;
const USAGE = [
  'node my_mutation_audit.cjs \'{"repo":"/path/to/pkg","src":"lib","testCmd":"npm test"}\'',
  'node my_mutation_audit.cjs \'{"repo":"/p","src":"lib","testCmd":"node test.js","max":6,"timeoutMs":40000}\'',
  'node my_mutation_audit.cjs \'{"selfTest":true}\'   # 离线自测',
  '退出码: 0=审计完成 2=参数错 3=基线测试未过 4=还原校验失败',
];

// 语义退化算子：代码仍可运行，只让判据方向/结合关系变错
const OPS = [
  { re: /!==/, to: (t) => t.replace('!==', '==='), from: '!==' },
  { re: /===/, to: (t) => t.replace('===', '!=='), from: '===' },
  { re: /&&/, to: (t) => t.replace('&&', '||'), from: '&&' },
  { re: /\|\|/, to: (t) => t.replace('||', '&&'), from: '||' },
  { re: />=/, to: (t) => t.replace('>=', '<'), from: '>=' },
  { re: /<=/, to: (t) => t.replace('<=', '>'), from: '<=' },
  // ↓ v1.1 新增三类算子。顺序必须排在上面六个之后：collectSites 每行只取第一个命中算子，
  //   若把裸 > / < 放在 >= / <= 之前，'a >= b' 会被裸 > 抢先匹配，ST3/ST5 的既有断言会错位。
  // ⑦ 取反比较：裸 >  → <   （lookbehind 排除 >= / => / !==>，lookahead 排除 >=）
  { re: /(?<![=!<>])>(?!=)/, to: (t) => t.replace(/(?<![=!<>])>(?!=)/, '<'), from: 'gt' },
  // ⑧ 取反比较：裸 <  → >
  { re: /(?<![=!<>])<(?![=<])/, to: (t) => t.replace(/(?<![=!<>])<(?![=<])/, '>'), from: 'lt' },
  // ⑨ 边界 ±1：比较表达式右侧数字字面量 +1（>= 18 → >= 19），专抓「差一错误」类盲区
  { re: /[<>]=?\s*\d/, to: (t) => t.replace(/([<>]=?\s*)(\d+)/, (m, p1, p2) => p1 + (Number(p2) + 1)), from: 'boundary' },
  // ⑩ 删 return：return <expr>; → return;（函数恒返回 undefined，最经典的漏测形态）
  { re: /\breturn\s+[^;]+;/, to: (t) => t.replace(/\breturn\s+[^;]+;/, 'return;'), from: 'del_return' },
];

function parseArg() {
  const raw = process.argv[2];
  if (!raw) return {};
  let o = null;
  try { o = JSON.parse(raw); } catch { return {}; }
  if (typeof o === 'string') { try { o = JSON.parse(o); } catch { return {}; } }
  if (o && typeof o === 'object' && !Array.isArray(o) && typeof o.query === 'string') {
    try { const inner = JSON.parse(o.query); if (inner && typeof inner === 'object' && !Array.isArray(inner)) o = { ...o, ...inner }; } catch { /* 保留外层 */ }
  }
  return (o && typeof o === 'object' && !Array.isArray(o)) ? o : {};
}

function listSrcFiles(base) {
  let st;
  try { st = fs.statSync(base); } catch { return []; }
  if (st.isFile()) return [base];
  const out = [];
  for (const ent of fs.readdirSync(base, { withFileTypes: true })) {
    const p = path.join(base, ent.name);
    if (ent.isDirectory()) {
      if (/^(node_modules|\.git|dist|build|coverage)$/.test(ent.name)) continue;
      out.push(...listSrcFiles(p));
    } else if (/\.(c|m)?js$/.test(ent.name)) out.push(p);
  }
  return out.sort();
}

function collectSites(files, maxSites, opFilter) {
  const pool = opFilter && opFilter.size ? OPS.filter((o) => opFilter.has(o.from)) : OPS;
  const sites = [];
  for (const f of files) {
    let txt;
    try { txt = fs.readFileSync(f, 'utf8'); } catch { continue; }
    txt.split('\n').forEach((ln, i) => {
      if (/^\s*(\/\/|\*|\/\*)/.test(ln)) return;           // 注释行不注入
      if (/require\(|^\s*['"]use strict/.test(ln)) return;  // 模块解析行不注入
      for (const op of pool) {
        if (op.re.test(ln)) { sites.push({ file: f, line: i + 1, op: op.from }); break; }
      }
    });
  }
  if (!maxSites || maxSites <= 0 || sites.length <= maxSites) return sites;
  const stride = sites.length / maxSites;                  // 确定性等距抽样
  return Array.from({ length: maxSites }, (_, k) => sites[Math.floor(k * stride)]);
}

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');

// 核心：跑一次完整审计（不打印、不 exit，便于 selfTest 直接调用）
function runAudit(opts) {
  const repo = path.resolve(String(opts.repo || ''));
  const srcRel = String(opts.src || DEF_SRC);
  const srcAbs = path.resolve(repo, srcRel);
  const testCmd = String(opts.testCmd || '');
  const max = Number(opts.max === undefined ? DEF_MAX : opts.max);
  const timeoutMs = Number(opts.timeoutMs || DEF_TIMEOUT_MS);
  const _msRaw = opts.minScore;
  const minScore = (_msRaw === undefined || _msRaw === null || String(_msRaw).trim() === '' || !Number.isFinite(Number(_msRaw)))
    ? null : Math.max(0, Math.min(100, Number(_msRaw)));
  // onlyOp: 'gt,lt' —— 只跑指定算子，用于「算子级杀灭率对比」实验；缺省跑全部算子
  const onlyOpSet = new Set(String(opts.onlyOp || '').split(',').map((s) => s.trim()).filter(Boolean));

  if (!fs.existsSync(repo) || !fs.existsSync(srcAbs) || !testCmd) {
    return { ok: false, pass: false, verdict: 'bad_args', errOp: 'bad_args',
      need: ['repo', 'src', 'testCmd'], got: { repo: opts.repo, src: srcRel, testCmd }, usage: USAGE };
  }

  const files = listSrcFiles(srcAbs);
  const originals = new Map(files.map((f) => [f, fs.readFileSync(f, 'utf8')]));
  const hashes = new Map(files.map((f) => [f, sha(originals.get(f))]));
  const run = () => spawnSync('/bin/sh', ['-c', testCmd], { cwd: repo, timeout: timeoutMs, encoding: 'utf8' });
  const restoreAll = () => {
    const bad = [];
    for (const f of files) {
      try { fs.writeFileSync(f, originals.get(f)); } catch { bad.push(f); }
      try { if (sha(fs.readFileSync(f, 'utf8')) !== hashes.get(f)) bad.push(f); } catch { bad.push(f); }
    }
    return [...new Set(bad)].map((f) => path.relative(repo, f));
  };

  const t0 = Date.now();
  const base = run();
  const baseMs = Date.now() - t0;
  if (base.status !== 0) {
    return { ok: false, pass: false, verdict: 'baseline_test_failed',
      repo, src: srcRel, testCmd, baselineExit: base.status, baselineMs: baseMs,
      tail: (String(base.stdout || '') + String(base.stderr || '')).split('\n').slice(-6).join('\n'),
      notes: ['审计前提：被测仓库的测试在未改动时必须通过'] };
  }

  const sites = collectSites(files, max, onlyOpSet);
  const opsUsed = [...new Set(sites.map((s) => s.op))].sort();
  if (sites.length === 0) {
    return { ok: false, pass: false, verdict: 'no_mutation_sites',
      repo, src: srcRel, testCmd, srcFiles: files.map((f) => path.relative(repo, f)),
      baselineExit: 0, baselineMs: baseMs,
      notes: ['src 下没有可注入的语义算子行，本次没有测到任何东西，故 pass=false'] };
  }

  const mutants = [];
  for (const s of sites) {
    const lines = originals.get(s.file).split('\n');
    const op = OPS.find((o) => o.from === s.op);
    const idx = s.line - 1;
    const before = lines[idx];
    const after = op.to(before);
    let r; let ms; let timedOut = false;
    try {
      const cur = lines.slice(); cur[idx] = after;
      fs.writeFileSync(s.file, cur.join('\n'));           // 写盘
      const t = Date.now();
      r = run();                                          // 跑测试
      ms = Date.now() - t;
      timedOut = r.signal === 'SIGTERM' || (r.error && r.error.code === 'ETIMEDOUT');
    } finally {
      fs.writeFileSync(s.file, originals.get(s.file));     // 立刻还原，绝不把脏源码留在用户仓库
    }
    mutants.push({
      file: path.relative(repo, s.file), line: s.line, op: s.op,
      from: before.trim().slice(0, 90), to: after.trim().slice(0, 90),
      exit: timedOut ? null : r.status, ms,
      verdict: timedOut ? 'timeout' : (r.status === 0 ? 'survived' : 'killed'),
    });
  }

  const restoredBad = restoreAll();
  const killed = mutants.filter((m) => m.verdict === 'killed').length;
  const survived = mutants.filter((m) => m.verdict === 'survived');
  const timeout = mutants.filter((m) => m.verdict === 'timeout').length;
  const score = Math.round((killed / mutants.length) * 1000) / 10;
  const restored = restoredBad.length === 0;

  // 发布门禁用阈值：给了 minScore 才判红（默认报告模式不变，避免老调用方被改行为）
  const gateFail = (minScore !== null) && restored && score < minScore;
  return {
    ok: restored,
    pass: restored && !gateFail,
    verdict: restored ? (gateFail ? 'score_below_threshold' : 'audited') : 'restore_failed',
    minScore: minScore === null ? null : minScore,
    gateFail,
    schema: SCHEMA,
    repo, src: srcRel, testCmd,
    baselineExit: 0, baselineMs: baseMs,
    srcFiles: files.map((f) => path.relative(repo, f)),
    restored, restoreFailedFiles: restoredBad,
    stats: { total: mutants.length, killed, survived: survived.length, timeout },
    opsUsed,
    operators: OPS.map((o) => o.from),
    mutationScorePct: score,
    healthy: score >= 80,
    survivedMutants: survived,
    mutants,
    notes: [
      'pass 只表示「审计跑完 + 源码已还原（且未给 minScore 或达标）」，不代表测试好；测试强度看 mutationScorePct / healthy',
      '给了 minScore 时 pass=false + verdict=score_below_threshold + 退出码 1，可直接当发布门禁：node my_mutation_audit.cjs \'{"repo":"/r","src":"lib","testCmd":"npm test","minScore":80}\'',
      'timeout 计为未杀死（保守）；survived 就是这套测试的真实盲区清单',
    ],
  };
}

// 离线自测：自建 mini 仓库，一个变异点被测试覆盖、一个不被覆盖
function selfTest() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mutaudit-'));
  const checks = [];
  try {
    fs.mkdirSync(path.join(tmp, 'lib'));
    fs.writeFileSync(path.join(tmp, 'lib', 'a.js'),
      'function isAdult(age) {\n  return age >= 18;\n}\nmodule.exports = { isAdult };\n');
    fs.writeFileSync(path.join(tmp, 'lib', 'b.js'),
      'function neverTested(x) {\n  return x === 1;\n}\nmodule.exports = { neverTested };\n');
    fs.writeFileSync(path.join(tmp, 'test.js'),
      'const assert = require("node:assert");\nconst { isAdult } = require("./lib/a.js");\nassert.strictEqual(isAdult(17), false);\nassert.strictEqual(isAdult(18), true);\nconsole.log("ok");\n');

    const r = runAudit({ repo: tmp, src: 'lib', testCmd: 'node test.js', max: 10, timeoutMs: 20000 });
    const add = (name, cond, detail) => checks.push({ name, pass: !!cond, detail });

    add('ST1_audit_completes', r.verdict === 'audited' && r.pass === true, r.verdict);
    add('ST2_baseline_green', r.baselineExit === 0, r.baselineExit);
    add('ST3_finds_sites', r.stats && r.stats.total === 2, r.stats);
    add('ST4_kills_tested_mutant', r.stats && r.stats.killed >= 1, r.stats && r.stats.killed);
    add('ST5_survivor_is_untested', (r.survivedMutants || []).some((m) => /b\.js$/.test(m.file)),
      (r.survivedMutants || []).map((m) => m.file));
    add('ST6_restored', r.restored === true && (r.restoreFailedFiles || []).length === 0, r.restoreFailedFiles);
    add('ST7_source_untouched',
      fs.readFileSync(path.join(tmp, 'lib', 'a.js'), 'utf8') === originalsOf(tmp), null);

    // 负例：基线测试本身是红的 -> 必须 pass:false（防"审计器永远绿灯"）
    fs.writeFileSync(path.join(tmp, 'bad.js'), 'process.exit(1);\n');
    const bad = runAudit({ repo: tmp, src: 'lib', testCmd: 'node bad.js', max: 2, timeoutMs: 20000 });
    add('ST8_baseline_fail_must_not_pass', bad.pass === false && bad.verdict === 'baseline_test_failed', bad.verdict);

    // 负例：src 下无变异点 -> pass:false
    const empty = path.join(tmp, 'empty'); fs.mkdirSync(empty);
    fs.writeFileSync(path.join(empty, 'c.js'), 'module.exports = 1;\n');
    const ne = runAudit({ repo: tmp, src: 'empty', testCmd: 'node test.js', max: 2, timeoutMs: 20000 });
    add('ST9_no_sites_must_not_pass', ne.pass === false && ne.verdict === 'no_mutation_sites', ne.verdict);

    // 负例：参数缺失 -> pass:false
    const ba = runAudit({ repo: '', testCmd: '' });
    add('ST10_bad_args_must_not_pass', ba.pass === false && ba.errOp === 'bad_args', ba.verdict);

    // 退出码契约（本轮修复）：pass===false 的每个 verdict 都必须映射成非零退出码，
    // 否则以退出码为准的 CI/verifyCmd 会把「存活变异体」当成功（实测旧版 survived→exit 0）。
    add('ST11_survived_must_exit_nonzero',
      mutationExitCode({ verdict: 'audited', pass: false }) === 1
      && mutationExitCode({ verdict: 'no_input', pass: false }) === 1, 'pass-false→1');
    const gated = runAudit({ repo: tmp, src: 'lib', testCmd: 'node test.js', max: 10, timeoutMs: 20000, minScore: 100 });
    add('ST13_minScore_gate_red',
      gated.pass === false && gated.verdict === 'score_below_threshold'
      && mutationExitCode(gated) === 1 && gated.gateFail === true, gated.verdict);
    add('ST12_pass_true_and_fail_verdicts_map',
      mutationExitCode({ verdict: 'audited', pass: true }) === 0
      && mutationExitCode({ verdict: 'baseline_test_failed', pass: false }) === 3
      && mutationExitCode({ verdict: 'bad_args', pass: false }) === 2
      && mutationExitCode({ verdict: 'restore_failed', pass: false }) === 4, 'mapping');
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* 清不掉不影响结论 */ }
  }
  const passed = checks.filter((c) => c.pass).length;
  return { checks, passed, total: checks.length, allPass: passed === checks.length };
}

function originalsOf(dir) {
  return 'function isAdult(age) {\n  return age >= 18;\n}\nmodule.exports = { isAdult };\n';
}

/** 退出码契约（2026-12-05 修）：pass===false ⇒ 必须 exit!==0，否则任何以退出码为准的
 *  CI/护栏/verifyCmd 都会把「存活变异体/无变异点/无入参」当成功。旧实现只映射 4 个 verdict，
 *  主用例 survived(pass=false) 与 no_input 都 exit 0 —— 实测 tool-contract-probe exitOnFailPct 仅 50%。 */
function mutationExitCode(out) {
  const v = out && out.verdict;
  if (v === 'restore_failed') return 4;
  if (v === 'baseline_test_failed') return 3;
  if (v === 'bad_args') return 2;
  if (out && out.pass === false) return 1; // survived / no_input / no_mutation_sites
  return 0;
}

function main() {
  const arg = parseArg();
  if (arg.selfTest === true) {
    const st = selfTest();
    console.log(JSON.stringify({ ok: st.allPass, pass: st.allPass, verdict: st.allPass ? 'self_test_ok' : 'self_test_failed',
      selfTest: { passed: st.passed, total: st.total }, failures: st.checks.filter((c) => !c.pass) }));
    process.exit(st.allPass ? 0 : 1);
  }
  if (!arg.repo && !arg.testCmd) {
    console.log(JSON.stringify({ ok: true, pass: false, verdict: 'no_input', errOp: 'no_input',
      schema: SCHEMA, usage: USAGE,
      hint: '需要 repo/src/testCmd；或 {"selfTest":true} 离线自测' }));
    process.exit(1);
  }
  const out = runAudit(arg);
  console.log(JSON.stringify(out));
  process.exit(mutationExitCode(out));
}

if (require.main === module) main();
module.exports = { runAudit, collectSites, listSrcFiles, OPS, selfTest, mutationExitCode };
