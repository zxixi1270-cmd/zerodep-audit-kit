#!/usr/bin/env node
'use strict';
/**
 * smoke.cjs — 自造 fixture 跑通全部 16 个工具（零外部依赖、零固定本机路径）
 * 输出：{tmp, passed, total, rows:[{tool,ok,code,ms,bytes}]}；任一失败 exit 1
 *
 * 为什么不用各工具源码里的 // @smoke 行：那些行指向作者本机 ./fixtures/... 路径，
 * 外部用户没有这些文件。本测试在 os.tmpdir() 里现造 jsonl/log/git/sqlite/HTTP fixture，
 * 因此「别人拿到 tarball 也能验证」这件事是可执行的，而不只是一句话。
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');
const http = require('node:http');

const PKG = path.resolve(__dirname, '..');
const TOOLS = path.join(PKG, 'tools');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'zdaudit-'));

function mk(rel, body) {
  const p = path.join(TMP, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, body);
  return p;
}

// ---------------- fixtures ----------------
const jsonl = mk('data/bench.jsonl', [
  JSON.stringify({ lang: 'js', ms: 12, ok: true }),
  JSON.stringify({ lang: 'js', ms: 30, ok: false }),
  JSON.stringify({ lang: 'py', ms: 7, ok: true }),
  JSON.stringify({ lang: 'go', ms: 44, ok: true }),
  '{broken json',
  JSON.stringify({ lang: 'js', ms: 19, ok: true }),
].join('\n') + '\n');

const logFile = mk('data/app.log', [
  '2026-01-01T00:00:01Z INFO  started',
  '2026-01-01T00:00:02Z ERROR connection refused 127.0.0.1:5432',
  '2026-01-01T00:00:03Z WARN  retry 1',
  '2026-01-01T00:00:04Z ERROR connection refused 127.0.0.1:5432',
  '2026-01-01T00:00:05Z INFO  recovered',
].join('\n') + '\n');

const srcDir = path.join(TMP, 'repo');
mk('repo/a.js', "const b = require('./b');\nmodule.exports = () => b(1);\n");
mk('repo/b.js', "const a = require('./a');\nmodule.exports = (x) => x + 1;\n");
mk('repo/c.js', "const r = /(a+)+$/;\nmodule.exports = (s) => r.test(s);\n");
mk('repo/d.js', "function f(x){ if(x){ for(let i=0;i<3;i++){ if(i>1){ return i; } } } return 0; }\nmodule.exports = f;\n");
mk('repo/e.js', "const arg = JSON.parse(process.argv[2] || '{}');\nconst {decoyUnused} = arg;\nconsole.log('x');\n");
mk('repo/.env', 'API_KEY=aaa\nDB_URL=postgres://x\n');
mk('repo/.env.example', 'API_KEY=bbb\nDB_URL=postgres://x\n');

// 未使用依赖审计的最小真实仓库：leftpad 零引用，rimraf 只出现在 scripts 里（工具链通道）
const pkgRepo = path.join(TMP, 'pkgrepo');
mk('pkgrepo/package.json', JSON.stringify({
  name: 'fixture-pkg', version: '1.0.0',
  scripts: { clean: 'rimraf dist' },
  dependencies: { leftpad: '^1.0.0' },
  devDependencies: { rimraf: '^3.0.2' },
}, null, 2) + '\n');
mk('pkgrepo/index.js', 'module.exports = 1;\n');

const gitBin = (() => {
  const w = cp.spawnSync('which', ['git'], { encoding: 'utf8' });
  return w.status === 0 ? 'git' : null;
})();
const gitRepo = path.join(TMP, 'gitrepo');
fs.mkdirSync(gitRepo, { recursive: true });
if (gitBin) {
  const g = (args) => cp.spawnSync(gitBin, args, { cwd: gitRepo, encoding: 'utf8' });
  g(['init', '-q']);
  g(['config', 'user.email', 'smoke@example.com']);
  g(['config', 'user.name', 'smoke']);
  fs.writeFileSync(path.join(gitRepo, 'f.txt'), 'hello\n');
  g(['add', '.']);
  g(['commit', '-q', '-m', 'init']);
}

const dbPath = path.join(TMP, 'app.db');
const sqliteBin = cp.spawnSync('which', ['sqlite3'], { encoding: 'utf8' }).status === 0 ? 'sqlite3' : null;
if (sqliteBin) {
  cp.spawnSync(sqliteBin, [dbPath], {
    input: "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);\nINSERT INTO t(v) VALUES ('a'),('b');\n",
    encoding: 'utf8',
  });
}

// ---------------- local HTTP server ----------------
const server = http.createServer((req, res) => {
  if (req.url === '/status') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, service: 'smoke', ts: Date.now() }));
  }
  if (req.url === '/feed.xml') {
    res.writeHead(200, { 'content-type': 'application/rss+xml' });
    return res.end('<?xml version="1.0"?><rss version="2.0"><channel><title>smoke</title>' +
      '<item><title>one</title><link>http://127.0.0.1/1</link></item></channel></rss>');
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<html><head><title>Smoke Page</title></head><body><article><h1>Hello</h1><p>' +
    'Clean article text for the smoke test. '.repeat(20) + '</p></article></body></html>');
});

const CASES = [
  ['my_url_digest', (p) => ({ url: 'http://127.0.0.1:' + p + '/page' })],
  ['my_config_drift', () => ({ dir: srcDir })],
  ['my_git_repo_audit', () => ({ repo: gitBin ? gitRepo : srcDir })],
  ['my_tabular_query', () => ({ file: jsonl, groupBy: 'lang', aggs: ['count'], limit: 5 })],
  ['my_tls_cert_audit', (p) => ({ host: '127.0.0.1:' + p, localHandshake: true, insecure: true })],
  ['my_feed_diff', () => ({ localFixture: true })],
  ['my_memory_router', () => ({ query: 'connection refused postgres', budget: 1200, dir: path.join(TMP, 'data') })],
  ['my_http_probe', (p) => ({ urls: ['http://127.0.0.1:' + p + '/status'], timeout: 6000, proxy: false })],
  ['my_dep_cycle', () => ({ path: srcDir })],
  ['my_redos_scan', () => ({ path: srcDir })],
  ['my_code_complexity', () => ({ dir: srcDir, threshold: 3 })],
  ['my_jsonl_repair', () => ({ path: jsonl, limit: 3 })],
  ['my_mutation_audit', () => ({ repo: srcDir, selfTest: true })],
  ['my_log_analyzer', () => ({ file: logFile, sinceHours: 876000 })],
  ['my_dead_param', () => ({ dir: srcDir, top: 5, write: false })],
  ['my_sqlite_snapshot', () => ({ db: sqliteBin ? dbPath : path.join(TMP, 'app.db'), mode: 'report' })],
  ['my_unused_deps', () => ({ root: pkgRepo })],
];

/**
 * judge — 判「工具可用」，不判「退出码为 0」。
 *
 * 为什么不能只看退出码：部分工具的退出码承载语义而非成败。
 * 例如 jsonl_repair 发现坏行时 exit 1（与 grep 无匹配 exit 1 同理），
 * 这是它在正常工作并在报告问题 —— 用 r.status===0 当可用性判据会把它
 * 误判为 broken，于是 `npm test` 在工具全部正常时退出 1（v0.1.0 的真实缺陷）。
 *
 * 但同时不许放水，以下任一仍判失败：
 *   - 无 stdout
 *   - 输出里有 fatal（脚本自身炸了）
 *   - 输出 JSON 自陈 ok:false（工具报告自己没做成）
 *   - 非 JSON 输出且退出码非 0
 *   - 退出码非 0 且 JSON 的 ok 不是字面 true
 */
function judge(code, out) {
  if (!out) return { ok: false, why: 'empty_stdout' };
  let j = null;
  const lastLine = out.split('\n').filter((l) => l.trim()).pop() || '';
  try { j = JSON.parse(lastLine); } catch (_) { j = null; }
  if (!j || typeof j !== 'object') {
    return code === 0
      ? { ok: true, why: 'exit0_text_output' }
      : { ok: false, why: 'non_json_output_exit_' + code };
  }
  if (j.fatal) return { ok: false, why: 'json_fatal' };
  if (j.ok === false) return { ok: false, why: 'json_ok_false' };
  if (code !== 0) {
    return j.ok === true
      ? { ok: true, why: 'json_self_ok_exit_' + code, semanticExit: true }
      : { ok: false, why: 'exit_' + code + '_json_ok_not_true' };
  }
  return { ok: true, why: 'json_ok_exit0' };
}

server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  const rows = [];
  for (const c of CASES) {
    const name = c[0];
    const mkArgs = c[1];
    const file = path.join(TOOLS, name + '.cjs');
    const t0 = Date.now();
    const r = cp.spawnSync(process.execPath, [file, JSON.stringify(mkArgs(port))], {
      encoding: 'utf8', timeout: 120000, cwd: TMP,
    });
    const out = (r.stdout || '').trim();
    const j = judge(r.status, out);
    const row = { tool: name.replace(/^my_/, ''), ok: j.ok, code: r.status, ms: Date.now() - t0, bytes: out.length };
    if (j.semanticExit) row.semanticExit = true;
    if (!j.ok) {
      row.err = (j.why + ' | ' + ((r.stderr || '').trim() || out)).slice(0, 300);
    }
    rows.push(row);
  }
  server.close();
  const passed = rows.filter((r) => r.ok).length;
  fs.writeFileSync(path.join(TMP, 'smoke-result.json'), JSON.stringify(rows, null, 2));
  console.log(JSON.stringify({ tmp: TMP, passed: passed, total: rows.length, rows: rows }));
  process.exit(passed === rows.length ? 0 : 1);
});

process.on('uncaughtException', (e) => {
  console.log(JSON.stringify({ fatal: String(e && e.message || e) }));
  process.exit(2);
});
