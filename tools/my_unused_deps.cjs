#!/usr/bin/env node
// my_unused_deps — 判定 package.json 里哪些依赖真没被用（knip/depcheck 思路，但证据分级 + 全仓词面复检）
// 设计要点（2026-12-13 实测教训固化）：
//  1) L1 强证据：解析 import/require/dynamic-import/export-from/@use 得到的说明符，按「本包目录」隔离统计
//  2) L2 词面复检必须扫「全仓」而非本包：依赖常被根级/兄弟包的 .storybook/main.js、babel、eslint、tsconfig types 引用
//  3) 不按拼接 blob 前 N 字符截断（旧实现 blob<400k 导致 43% 假阳性），改为单遍 token 索引，不截断、不漏点目录
//  4) lock 文件与 package.json 自身不参与词面复检（否则每个依赖都自命中）
//  5) 判 UNUSED（可删）要求：全仓任何非 manifest 文本文件中包名 token 出现 0 次
const fs = require('node:fs');
const path = require('node:path');

const raw = process.argv[2];
let arg = {};
try { arg = JSON.parse(raw || '{}'); } catch { arg = { root: String(raw || '') }; }
if (raw === '--selftest' || arg.selftest) { runSelfTest(); process.exit(process.exitCode || 0); }
const root = path.resolve(String(arg.root || arg.query || process.cwd()));
const out = arg.out ? path.resolve(arg.out) : '';
const MAX_BYTES = Number(arg.maxBytes || 2 * 1024 * 1024);
const WANT_DETAIL = !!arg.detail || !!out;

const HARD_SKIP = new Set(['node_modules', '.git', '.hg', '.svn', 'coverage', '.nyc_output', '.next', '.nuxt',
  '.turbo', '.cache', 'dist', 'build', 'out', 'vendor', 'target', '__pycache__', '.venv', 'venv']);
const SOFT_SKIP = new Set(['dist', 'build', 'out']); // 仅当包内无源码时回退扫描
const LOCK_RE = /^(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb|composer\.lock|Cargo\.lock)$/;
const SRC_EXT = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte']);
const TEXT_EXT = new Set([...SRC_EXT, '.scss', '.sass', '.css', '.less', '.json', '.jsonc', '.json5', '.yml', '.yaml',
  '.toml', '.md', '.mdx', '.html', '.txt', '.sh', '.snap', '.graphql', '.gql', '.env', '.ini', '.cfg', '.conf']);
const TEXT_NAME_RE = /^(\.babelrc|\.eslintrc|\.npmrc|\.nvmrc|\.prettierrc|Dockerfile|Makefile|Procfile|Jenkinsfile|Brewfile)$/i;

// ── 第二处缺陷修（2026-12-13 实测）：工具链依赖从不出现在 import 里
//   实测 qapihub 仓库：rimraf/dpdm/cross-env/webpack-cli/nodemon 全仓 0 处非 package.json 引用，
//   但它们由 scripts 调用；@types/jest 由 tsconfig "types":["jest"] 引入；
//   eslint-plugin-storybook 由 .eslintrc "plugins":["storybook"] 引入。三条通道都要单列。
const TOOL_FIELDS = ['scripts', 'eslintConfig', 'babel', 'jest', 'mocha', 'prettier', 'stylelint', 'lint-staged',
  'nano-staged', 'husky', 'simple-git-hooks', 'commitlint', 'browserslist', 'wireit', 'xo', 'ava', 'nyc', 'c8',
  'postcss', 'vitest', 'playwright', 'ts-node', 'release', 'np'];
const CFG_NAME_RE = /^(?:\.?eslintrc[^/]*|eslint\.config\.[cm]?[jt]s|\.?babelrc[^/]*|babel\.config\.[cm]?[jt]s|jest\.config\.[cm]?[jt]s|tsconfig[^/]*\.json|\.?mocharc[^/]*|\.?prettierrc[^/]*|prettier\.config\.[cm]?[jt]s|\.?stylelintrc[^/]*|stylelint\.config\.[cm]?[jt]s|postcss\.config\.[cm]?[jt]s|\.?lintstagedrc[^/]*|commitlint\.config\.[cm]?[jt]s|vitest\.config\.[cm]?[jt]s|playwright\.config\.[cm]?[jt]s)$/i;
const STORYBOOK_RE = /[\\/]\.storybook[\\/](?:main|preview|manager)\.[cm]?[jt]s$/i;
function isToolConfig(file) { const b = path.basename(file); return CFG_NAME_RE.test(b) || STORYBOOK_RE.test(file); }
function tokensOf(s) { const r = []; TOKEN_RE.lastIndex = 0; let m; while ((m = TOKEN_RE.exec(s))) r.push(m[0]); return r; }

function isTextLike(name) {
  const ext = path.extname(name).toLowerCase();
  if (TEXT_EXT.has(ext)) return true;
  if (TEXT_NAME_RE.test(name)) return true;
  return /^\.(babelrc|eslintrc|prettierrc|stylelintrc)$/i.test(name) || /rc(\.[a-z]+)?$/.test(name);
}

function walk(dir, acc, opts) {
  let ents;
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return acc; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (HARD_SKIP.has(e.name) && !(opts.allowSoft && SOFT_SKIP.has(e.name))) { acc.skipped.push(p); continue; }
      walk(p, acc, opts);
    } else if (e.isFile()) acc.files.push(p);
  }
  return acc;
}

// 说明符提取（严格只看模块引用，不看普通字符串）
const SPEC_RES = [
  /(?:^|[^.\w$])import\s+(?:type\s+)?(?:[\w$*{}\s,]+?\s+from\s+)?['"]([^'"\n]+)['"]/g,
  /(?:^|[^.\w$])import\s*\(\s*['"]([^'"\n]+)['"]/g,
  /(?:^|[^.\w$])require\s*\(\s*['"]([^'"\n]+)['"]/g,
  /(?:^|[^.\w$])export\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s+from\s+['"]([^'"\n]+)['"]/g,
  /@(?:use|forward|import)\s+['"]([^'"\n]+)['"]/g,
];
const TYPE_ONLY_RE = /(?:^|[^.\w$])(?:import|export)\s+type\s+(?:[\w$*{}\s,]+?\s+from\s+)?['"]([^'"\n]+)['"]/g;
const TEST_FILE_RE = /(?:^|[\\/])(?:__tests__|__mocks__|test|tests|spec|e2e)[\\/]|[.\-](?:test|spec|stories)\.(?:[cm]?[jt]sx?|vue|svelte)$/i;

function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// 包名 token 提取：@scope/name/sub/path 与 name/sub 都要能回退到 dep
const TOKEN_RE = /(@[A-Za-z0-9._\-]+\/)?[A-Za-z0-9_][\w.\-]*(?:\/[\w.\-]+)*/g;

// 缓存必须按 depSet 分桶：同一 token 在不同包（不同 depSet）里解析结果不同，
// 共享一个 Map 会让「A 包声明了 x」污染「B 包未声明 x」的判定（实测假阳性根因）。
const depCacheBySet = new WeakMap();
function cacheFor(depSet) {
  let m = depCacheBySet.get(depSet);
  if (!m) depCacheBySet.set(depSet, m = new Map());
  return m;
}
function tokenToDep(tok, depSet, _ignored) {
  const cache = cacheFor(depSet);
  if (cache.has(tok)) return cache.get(tok);
  let segs = tok.split('/');
  let res = null;
  if (tok.startsWith('@') && segs.length >= 2) {
    for (let n = segs.length; n >= 2; n--) {
      const cand = segs.slice(0, n).join('/');
      if (depSet.has(cand)) { res = cand; break; }
    }
  } else {
    for (let n = segs.length; n >= 1; n--) {
      const cand = segs.slice(0, n).join('/');
      if (depSet.has(cand)) { res = cand; break; }
    }
  }
  cache.set(tok, res);
  return res;
}

// ── 1) 收集所有 manifest
const tree = walk(root, { files: [], skipped: [] }, { allowSoft: false });
const manifests = [];
for (const f of tree.files) {
  if (path.basename(f) !== 'package.json') continue;
  let j;
  try { j = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { continue; }
  if (!j || typeof j !== 'object') continue;
  const dir = path.dirname(f);
  const deps = { ...(j.optionalDependencies || {}), ...(j.peerDependencies || {}), ...(j.devDependencies || {}), ...(j.dependencies || {}) };
  manifests.push({ dir, rel: path.relative(root, dir) || '.', name: j.name || path.basename(dir), json: j, declared: deps });
}
const manifestDirs = new Set(manifests.map(m => m.dir));
const manifestByDir = new Map(manifests.map(m => [m.dir, m]));
const allDeps = new Set();
for (const m of manifests) for (const d of Object.keys(m.declared)) allDeps.add(d);
const depSetByDir = new Map();
for (const m of manifests) depSetByDir.set(m.dir, new Set(Object.keys(m.declared)));
function depSetOf(dir) { return depSetByDir.get(dir) || allDeps; }

// 包归属：文件 -> 最深 manifest 目录
function ownerOf(file) {
  let d = path.dirname(file);
  while (d.length >= root.length) {
    if (manifestDirs.has(d)) return d;
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return root;
}

// ── 2) 单遍全仓词面索引（不截断、含点目录）
const hitsByDep = new Map();     // dep -> Set(files)
const scanStats = { files: 0, textFiles: 0, bytes: 0, tokenHits: 0 };
for (const f of tree.files) {
  scanStats.files++;
  const base = path.basename(f);
  if (base === 'package.json' || LOCK_RE.test(base)) continue;
  if (/^pnpm-workspace\.ya?ml$/i.test(base)) continue; // catalog 段只是版本集中声明，不是使用证据
  if (!isTextLike(base)) continue;
  let st;
  try { st = fs.statSync(f); } catch { continue; }
  if (st.size > MAX_BYTES) continue;
  let src;
  try { src = fs.readFileSync(f, 'utf8'); } catch { continue; }
  if (src.includes('\u0000')) continue;
  scanStats.textFiles++; scanStats.bytes += st.size;
  TOKEN_RE.lastIndex = 0;
  let mt;
  while ((mt = TOKEN_RE.exec(src))) {
    const dep = tokenToDep(mt[0], allDeps);
    if (!dep) continue;
    scanStats.tokenHits++;
    let s = hitsByDep.get(dep);
    if (!s) hitsByDep.set(dep, s = new Set());
    if (s.size < 40) s.add(f);
  }
}

// ── 2.5) 工具链调用面索引（scripts / 工具字段 / 配置文件），带依赖名归一化
//   归一化只在「配置面」生效：源码里写 import 'jest' 不能算 @types/jest 被使用
function depAliases(dep) {
  const a = [dep];
  let m;
  if ((m = /^@types\/(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^@([^/]+)\/(?:eslint-plugin|eslint-config)-(.+)$/.exec(dep))) a.push(`@${m[1]}/${m[2]}`);
  if ((m = /^@([^/]+)\/eslint-config$/.exec(dep))) a.push(`@${m[1]}`);
  if ((m = /^eslint-plugin-(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^eslint-config-(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^(?:babel-plugin|babel-preset)-(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^@babel\/(?:plugin|preset)-(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^(?:prettier|postcss)-plugin-(.+)$/.exec(dep))) a.push(m[1]);
  if ((m = /^postcss-(.+)$/.exec(dep))) a.push(m[1]);
  return [...new Set(a)].filter(x => x && x !== '');
}
// 别名表同样必须按 depSet 构建：`jest` 若是本包已声明依赖，
// 全局表会把 @types/jest 的别名 jest 判成 alias_is_own_dep 丢掉，
// 于是 tsconfig "types":["jest"] 永远算不到 @types/jest 头上（实测假阳性根因之二）。
const aliasMaps = new WeakMap();
const aliasConflicts = [];
const aliasConflictSeen = new Set();
function noteConflict(alias, dep, reason) {
  const k = `${alias}\u0000${dep}\u0000${reason}`;
  if (aliasConflictSeen.has(k)) return;
  aliasConflictSeen.add(k);
  if (aliasConflicts.length < 400) aliasConflicts.push({ alias, dep, reason });
}
function aliasMapFor(depSet) {
  let m = aliasMaps.get(depSet);
  if (m) return m;
  m = new Map();
  for (const dep of depSet) {
    for (const al of depAliases(dep)) {
      if (al === dep) continue;
      // 别名恰好是本包另一个已声明依赖 -> 无法区分归属，拒绝使用（精度优先于召回）
      if (depSet.has(al)) { noteConflict(al, dep, 'alias_is_own_dep'); continue; }
      const prev = m.get(al);
      if (prev && prev !== dep) { noteConflict(al, dep, `alias_taken_by_${prev}`); m.delete(al); continue; }
      m.set(al, dep);
    }
  }
  aliasMaps.set(depSet, m);
  return m;
}
function resolveToolToken(tok, depSet) {
  const direct = tokenToDep(tok, depSet);
  if (direct) return { dep: direct, alias: direct };
  const table = aliasMapFor(depSet);
  const segs = tok.split('/');
  const min = tok.startsWith('@') ? 2 : 1;
  for (let n = segs.length; n >= min; n--) {
    const cand = segs.slice(0, n).join('/');
    const d = table.get(cand);
    if (d) return { dep: d, alias: cand };
  }
  return null;
}
const toolHits = new Map(); // dep -> [{dir, where, alias}]
function addTool(dep, dir, where, alias) {
  let arr = toolHits.get(dep); if (!arr) toolHits.set(dep, arr = []);
  if (arr.length < 24 && !arr.some(x => x.dir === dir && x.where === where && x.alias === alias)) arr.push({ dir, where, alias });
}
for (const m of manifests) {
  for (const fld of TOOL_FIELDS) {
    const v = m.json[fld];
    if (v === undefined || v === null) continue;
    const s = typeof v === 'string' ? v : JSON.stringify(v);
    if (!s || s.length > MAX_BYTES) continue;
    for (const tok of tokensOf(s)) {
      const r = resolveToolToken(tok, depSetOf(m.dir));
      if (r) addTool(r.dep, m.dir, `pkgjson:${fld}`, r.alias);
    }
  }
}
for (const f of tree.files) {
  if (!isToolConfig(f)) continue;
  let st; try { st = fs.statSync(f); } catch { continue; }
  if (st.size > MAX_BYTES) continue;
  let src; try { src = fs.readFileSync(f, 'utf8'); } catch { continue; }
  if (src.includes('\u0000')) continue;
  const dir = ownerOf(f);
  const rel = path.relative(root, f);
  for (const tok of tokensOf(src)) {
    const r = resolveToolToken(tok, depSetOf(dir));
    if (r) addTool(r.dep, dir, `cfg:${rel}`, r.alias);
  }
}

// ── 3) 逐包判定
const report = { root, generatedAt: new Date().toISOString(), tool: 'my_unused_deps', version: 2,
  scanStats, manifests: manifests.length, depsTotal: allDeps.size, aliasConflictCount: aliasConflicts.length,
  aliasConflicts: arg.detail ? aliasConflicts : undefined, packages: [], moveTo: [], notes: [] };

for (const m of manifests) {
  const declared = m.declared;
  const names = Object.keys(declared);
  if (!names.length) continue;
  const depSet = new Set(names);
  const subDirs = [...manifestDirs].filter(d => d !== m.dir && d.startsWith(m.dir + path.sep));
  // 只排除「比本包更深的子 manifest 目录」；否则根目录 manifest 会把所有文件都算成子包
  const underSub = f => subDirs.some(d => f.startsWith(d + path.sep));

  // 本包源码文件（无源码时回退扫 soft 目录，避免 dist-only 包全量误判）
  let own = tree.files.filter(f => f.startsWith(m.dir + path.sep) && !underSub(f));
  let ownSrc = own.filter(f => SRC_EXT.has(path.extname(f).toLowerCase()));
  let softFallback = false;
  if (!ownSrc.length) {
    const soft = walk(m.dir, { files: [], skipped: [] }, { allowSoft: true }).files
      .filter(f => !subDirs.some(d => f.startsWith(d + path.sep)));
    ownSrc = soft.filter(f => SRC_EXT.has(path.extname(f).toLowerCase()));
    softFallback = ownSrc.length > 0;
  }

  const impl = new Map();   // dep -> {runtime:[], type:[], test:[]}
  const put = (dep, kind, rel) => {
    let e = impl.get(dep); if (!e) impl.set(dep, e = { runtime: [], type: [], test: [] });
    const arr = e[kind];
    if (arr.length < 5 && !arr.includes(rel)) arr.push(rel);
  };
  for (const f of ownSrc) {
    let src;
    try { src = fs.readFileSync(f, 'utf8'); } catch { continue; }
    const rel = path.relative(m.dir, f);
    const isTest = TEST_FILE_RE.test(rel);
    const typeOnly = new Set();
    TYPE_ONLY_RE.lastIndex = 0;
    let tm;
    while ((tm = TYPE_ONLY_RE.exec(src))) {
      const d = tokenToDep(tm[1], depSet);
      if (d) typeOnly.add(d);
    }
    for (const re of SPEC_RES) {
      re.lastIndex = 0;
      let mt;
      while ((mt = re.exec(src))) {
        const spec = mt[1];
        if (!spec || spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('node:') || spec.startsWith('data:')) continue;
        const dep = tokenToDep(spec, depSet);
        if (!dep) continue;
        put(dep, isTest ? 'test' : (typeOnly.has(dep) ? 'type' : 'runtime'), rel);
      }
    }
  }

  const rows = [];
  for (const dep of names) {
    const e = impl.get(dep);
    const scope = m.json.dependencies && m.json.dependencies[dep] ? 'dependencies'
      : m.json.devDependencies && m.json.devDependencies[dep] ? 'devDependencies'
        : m.json.peerDependencies && m.json.peerDependencies[dep] ? 'peerDependencies' : 'optionalDependencies';
    const wordFiles = [...(hitsByDep.get(dep) || [])];
    const inPkg = wordFiles.filter(f => f.startsWith(m.dir + path.sep));
    const cross = wordFiles.filter(f => !f.startsWith(m.dir + path.sep));
    const tl = toolHits.get(dep) || [];
    const tlIn = tl.filter(x => x.dir === m.dir);
    const tlCross = tl.filter(x => x.dir !== m.dir);
    const fmtTl = x => `${x.where}${x.alias !== dep ? `→${x.alias}` : ''}`;
    let verdict, why;
    if (e && e.runtime.length) { verdict = 'USED'; why = `import in ${e.runtime.length} file(s)`; }
    else if (e && (e.type.length || e.test.length)) { verdict = 'USED_TYPE_OR_TEST'; why = `type/test-only import (${e.type.length} type, ${e.test.length} test)`; }
    else if (tlIn.length) { verdict = 'USED_TOOLCHAIN'; why = `toolchain/config call-site (${tlIn.slice(0, 3).map(fmtTl).join(', ')})`; }
    else if (inPkg.length) { verdict = 'CONFIG_ONLY'; why = `name referenced in ${inPkg.length} in-package file(s) (config/script/comment)`; }
    else if (tlCross.length) { verdict = 'CROSS_PACKAGE_ONLY'; why = `toolchain/config only in other package (${tlCross.slice(0, 3).map(fmtTl).join(', ')})`; }
    else if (cross.length) { verdict = 'CROSS_PACKAGE_ONLY'; why = `name only referenced outside this package (${cross.length} file(s))`; }
    else { verdict = 'UNUSED'; why = 'no import, no toolchain/config call-site, no textual reference anywhere in repo'; }
    rows.push({ dep, version: declared[dep], scope, verdict, why,
      evidence: { imports: e ? { ...e } : null, toolchain: tl.slice(0, 6), inPkg: inPkg.slice(0, 5), cross: cross.slice(0, 5) } });

    // 幽灵依赖检测：子包 import 了本包声明、子包未声明
    for (const sd of subDirs) {
      const sj = manifests.find(x => x.dir === sd);
      if (!sj || sj.declared[dep]) continue;
      const subHit = wordFiles.some(f => f.startsWith(sd + path.sep) && SRC_EXT.has(path.extname(f).toLowerCase()));
      if (subHit) report.moveTo.push({ dep, declaredIn: m.rel, usedIn: sj.rel, version: declared[dep] });
    }
  }
  const cnt = k => rows.filter(r => r.verdict === k).length;
  report.packages.push({ dir: m.rel, name: m.name, declared: names.length, srcFiles: ownSrc.length,
    softFallback, summary: {
      USED: cnt('USED'), USED_TYPE_OR_TEST: cnt('USED_TYPE_OR_TEST'), USED_TOOLCHAIN: cnt('USED_TOOLCHAIN'), CONFIG_ONLY: cnt('CONFIG_ONLY'),
      CROSS_PACKAGE_ONLY: cnt('CROSS_PACKAGE_ONLY'), UNUSED: cnt('UNUSED') }, rows });
  if (softFallback) report.notes.push(`${m.rel}: no source outside skipped dirs, fell back to scanning dist/build/out`);
}

// 去重 moveTo
const seen = new Set();
report.moveTo = report.moveTo.filter(x => { const k = x.declaredIn + '|' + x.dep + '|' + x.usedIn; if (seen.has(k)) return false; seen.add(k); return true; });

// ── 已知盲区（2026-12-13 在真实仓库上跑出来的，写进报告本身而不是只写在 README）
// 判 UNUSED 只代表「全仓静态文本里没找到引用」，不等于「安全可删」：下列通道结构性地不产生 import/字符串
report.caveats = [
  'UNUSED 只表示静态文本零引用；删除前请人工确认，勿直接批量 npm rm。',
  '@types/* 常被 TypeScript 按裸模块名自动解析，不写 import 也不写 tsconfig types —— 这类判 UNUSED 多为假阳性。',
  '仅在 scripts 里以命令行短名调用的工具链（rimraf/eslint/webpack/babel）已按 USED_TOOLCHAIN 处理；跨工具间接调用的仍可能漏判。',
  'workspace 协议/包管理器 catalog 中声明的版本来源属版本声明，不计为使用证据。',
  '动态拼接的 import 说明符（如 import(`./x/${n}`)）无法静态解析，相关依赖可能被误判。'
];
if (out) { fs.mkdirSync(path.dirname(out), { recursive: true }); fs.writeFileSync(out, JSON.stringify(report, null, 2)); }

const sum = report.packages.reduce((a, p) => { for (const k of Object.keys(p.summary)) a[k] = (a[k] || 0) + p.summary[k]; return a; }, {});
console.log(`root=${root} manifests=${report.manifests} deps=${report.depsTotal} textFiles=${scanStats.textFiles} bytes=${scanStats.bytes}`);
console.log(`USED=${sum.USED || 0} USED_TYPE_OR_TEST=${sum.USED_TYPE_OR_TEST || 0} USED_TOOLCHAIN=${sum.USED_TOOLCHAIN || 0} CONFIG_ONLY=${sum.CONFIG_ONLY || 0} CROSS_PACKAGE_ONLY=${sum.CROSS_PACKAGE_ONLY || 0} UNUSED=${sum.UNUSED || 0} ghostDecl=${report.moveTo.length} aliasConflicts=${aliasConflicts.length}`);
for (const p of report.packages) {
  const u = p.rows.filter(r => r.verdict === 'UNUSED');
  if (!u.length) continue;
  console.log(`[UNUSED][${p.dir}] ${p.name} src=${p.srcFiles}${p.softFallback ? ' (softFallback)' : ''}: ` + u.map(r => `${r.dep}@${r.version}(${r.scope})`).join(', '));
}
if (WANT_DETAIL) for (const p of report.packages) {
  for (const r of p.rows) if (r.verdict !== 'USED') console.log(`  ${r.verdict}\t${p.dir}\t${r.dep}@${r.version}\t${r.why}`);
}
if (out) console.log(`out=${out}`);
// 机器可读尾行：宿主/smoke 用最后一行判成败，人读的多行日志在前
console.log(JSON.stringify({ ok: true, tool: 'my_unused_deps', root, manifests: report.manifests, deps: report.depsTotal,
  unused: sum.UNUSED || 0, ghostDecl: report.moveTo.length, out: out || null, caveats: report.caveats.length }));

// ── 自检：4 条通道各造一个最小 fixture，防止「修复看起来好了」却没测到
function runSelfTest() {
  const os = require('node:os');
  const cp = require('node:child_process');
  const fx = fs.mkdtempSync(path.join(os.tmpdir(), 'mud-selftest-'));
  const w = (p, o) => { const f = path.join(fx, p); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, typeof o === 'string' ? o : JSON.stringify(o, null, 2)); };
  w('package.json', { name: 'fx', version: '1.0.0',
    dependencies: { leftpad: '1.0.0' },
    devDependencies: { rimraf: '6.1.2', '@types/jest': '29.5.0', 'eslint-plugin-storybook': '7.0.0', 'totally-unused-pkg': '1.0.0' },
    scripts: { build: 'rimraf dist', test: 'node --test' } });
  w('tsconfig.json', { compilerOptions: { types: ['jest'] } });
  w('.eslintrc.json', { plugins: ['storybook'] });
  w('src/a.ts', "import leftpad from 'leftpad'\nexport default leftpad\n");
  const outFile = path.join(os.tmpdir(), `mud-selftest-${process.pid}.json`);
  const r = cp.spawnSync(process.execPath, [__filename, JSON.stringify({ root: fx, out: outFile })], { encoding: 'utf8' });
  let rep = null;
  try { rep = JSON.parse(fs.readFileSync(outFile, 'utf8')); } catch { }
  fs.rmSync(outFile, { force: true }); fs.rmSync(fx, { recursive: true, force: true });
  if (!rep) { console.log(JSON.stringify({ selftest: 'my_unused_deps', passed: 0, total: 5, failed: [`no report: exit=${r.status} err=${(r.stderr || '').slice(0, 300)}`] }, null, 2)); process.exitCode = 1; return; }
  const rows = (rep.packages[0] || { rows: [] }).rows;
  const get = d => (rows.find(x => x.dep === d) || {}).verdict || 'MISSING';
  const checks = [['leftpad', 'USED'], ['rimraf', 'USED_TOOLCHAIN'], ['@types/jest', 'USED_TOOLCHAIN'], ['eslint-plugin-storybook', 'USED_TOOLCHAIN'], ['totally-unused-pkg', 'UNUSED']];
  const failed = checks.filter(([d, v]) => get(d) !== v).map(([d, v]) => `${d}: want ${v} got ${get(d)}`);
  console.log(JSON.stringify({ selftest: 'my_unused_deps', passed: checks.length - failed.length, total: checks.length, failed }, null, 2));
  if (failed.length) process.exitCode = 1;
}
