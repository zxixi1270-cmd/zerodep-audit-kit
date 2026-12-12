# zerodep-audit-kit

17 zero-dependency Node.js CLI tools for repo / log / data / network forensics.
No `node_modules`, Node >= 18. Each command takes one JSON argument, prints one JSON
object on the last stdout line.

| command | what it does |
|---|---|
| `url_digest` | Fetch a URL and extract clean article text (strips nav noise) |
| `config_drift` | Compare .env against .env.example / .env.sample and list drift |
| `git_repo_audit` | Audit a .git directory health (loose objects, packfiles, refs) |
| `tabular_query` | Query CSV/TSV/JSONL files: where / groupBy / aggs / sortBy |
| `tls_cert_audit` | TLS handshake audit: chain trust, SAN match, expiry days |
| `feed_diff` | Incremental RSS/Atom/JSON feed diff with ETag/Last-Modified state |
| `memory_router` | Route a JSON/JSONL memory ledger by constraint strength |
| `http_probe` | HTTP(S) endpoint availability probe: status, latency, layers |
| `dep_cycle` | Build JS/TS import graph and report dependency cycles |
| `redos_scan` | Static scan for potential ReDoS (catastrophic backtracking) regexes |
| `code_complexity` | Cyclomatic complexity per function, flags over-threshold functions |
| `jsonl_repair` | Validate JSONL line by line, locate bad lines, emit repaired copy |
| `mutation_audit` | Inject semantic mutations into a Node repo to measure test strength |
| `log_analyzer` | Diagnose daemon/service run logs: error clustering and attribution |
| `dead_param` | Statically find argv-parsed keys never used in computation |
| `sqlite_snapshot` | WAL-safe consistent SQLite snapshot (sqlite3 .backup) + report |
| `unused_deps` | Unused / missing dependencies per workspace package, config-side aware (0.1.1) |

## Install

```bash
npm i -g @zerodepauditkit/zerodep-audit-kit      # registry (latest = 0.1.0)
npm i -g github:zxixi1270-cmd/zerodep-audit-kit  # this repo (0.1.1)
```

Both paths are verified: registry install of `0.1.0` completes in **83 ms**
(`added 1 package`); git install of HEAD takes **5–6 s**. Both land 16 `bin` entries on
`$PATH` (registry 0.1.0) / **17** (HEAD adds `unused_deps`), and `node test/smoke.cjs`
on HEAD reports `passed:17 total:17`.

> **Status / known issue.** npm `latest` is `0.1.0`, whose `code_complexity` and
> `dep_cycle` return **empty reports on dist-only packages** (`filesScanned: 0`)
> because `dist` was in the hard-skip table. Fixed in this repo's `0.1.1` tree
> (`my_code_complexity.cjs`, `my_dep_cycle.cjs`): `dist` is now a *soft* skip and is
> re-scanned when the first pass finds zero files, with `softDirFallback: true` in the
> output so you can see it happened. Numbers below are from the fixed tree.

## 0.1.0 vs 0.1.1, measured side by side

Not a changelog claim — both versions were installed on the same machine at the same
moment and run against the same unpacked tarballs.

- arm **A** = `npm i -g @zerodepauditkit/zerodep-audit-kit@0.1.0` (16 bins)
- arm **B** = `npm i -g github:zxixi1270-cmd/zerodep-audit-kit` (0.1.1, 17 bins)
- Node v24.14.0, 5 packages from `npm pack`, `detail:true`, one spawn per cell

| package | ships | `code_complexity` A → B | `dep_cycle` A → B |
|---|---|---|---|
| express@4.21.2 | CJS source | 12 files / **good** → 12 files / good | 12 files → 12 files |
| minimatch@9.0.5 | `dist/` only | **0 files / empty** → 24 files / watch | **0** → 24 files |
| semver@7.6.3 | CJS source | 48 files / **poor** → 48 files / poor | 48 files → 48 files |
| lru-cache@10.2.0 | `dist/` only | **0 files / empty** → 4 files / watch | **0** → 4 files |
| glob@10.3.10 | `dist/` only | **0 files / empty** → 29 files / watch | **0** → 30 files |

Read it two ways:

1. **3 of the 3 dist-only packages returned an empty report on 0.1.0** (`filesScanned: 0`,
   `grade: empty`) — the tool silently reported "clean" on 87 KB of real code it never
   opened. On 0.1.1 they report 24 / 4 / 29 files with `softDirFallback: true`, so the
   fallback is visible in the output rather than implied.
2. **The two source-shipping packages are byte-for-byte identical across arms** on every
   field that matters (files, functions, over-threshold count, avgCC, p95, grade, internal
   edges, cycles). The fix widens coverage; it does not perturb existing numbers.

Reproduce one cell (each line is independent, ~0.3 s):

```bash
npm pack minimatch@9.0.5 && tar xzf minimatch-9.0.5.tgz
mkdir -p /tmp/A /tmp/B
npm i -g --prefix /tmp/A @zerodepauditkit/zerodep-audit-kit@0.1.0
npm i -g --prefix /tmp/B github:zxixi1270-cmd/zerodep-audit-kit
node /tmp/A/lib/node_modules/@zerodepauditkit/zerodep-audit-kit/tools/my_code_complexity.cjs \
  '{"root":"'"$PWD"'/package","detail":true}' | tail -1 | grep -o '"filesScanned":[0-9]*'
node /tmp/B/lib/node_modules/@zerodepauditkit/zerodep-audit-kit/tools/my_code_complexity.cjs \
  '{"root":"'"$PWD"'/package","detail":true}' | tail -1 | grep -o '"filesScanned":[0-9]*'
```

## Measured on real published packages

Environment: Linux VM, Node **v24.14.0**, tools run straight from this repo's
`tools/`. Each package is the **real npm tarball** unpacked with `npm pack`.

| package | files | `code_complexity` | `dep_cycle` | `redos_scan` | wall time |
|---|---|---|---|---|---|
| express@4.21.2 | 92 KB | 12 files / 155 fn / 3 over @10 / avgCC 3.52 / p95 9 / **good** | 16 internal, 66 external, **0 cycles** | 8 regexes, 0 suspects | 24–47 ms |
| minimatch@9.0.5 | 154 KB | 24 files / 268 fn / 22 over (8.2%) / avgCC 4.38 / p95 20 / watch / *fallback* | 24 internal, 2 external, 0 cycles | 58 regexes, 0 suspects | 30–41 ms |
| semver@7.6.3 | 68 KB | 48 files / 122 fn / 14 over (11.5%) / avgCC 4.96 / p95 16 / **poor** | 124 internal, 0 external, **1 cycle** | 13 regexes, 0 suspects | 27–33 ms |
| lru-cache@10.2.0 | 60 KB | 4 files / 192 fn / 10 over (5.2%) / avgCC 3.36 / watch / *fallback* | 4 files, 0 edges, 0 cycles | 0 regexes, 0 suspects | 26–43 ms |
| glob@10.3.10 | 243 KB | 29 files / 245 fn / 10 over (4.1%) / avgCC 2.93 / watch / *fallback* | 41 internal, 55 external, 0 cycles | 5 regexes, 0 suspects | 27–38 ms |

`*fallback*` = the package ships only `dist/`; the tool re-scanned past its soft skip
and still produced a full report.

**The one finding, hand-checked (n=1, no false positives so far).** `dep_cycle` reports
`comparator.js → range.js → comparator.js` in semver. It is real: `classes/comparator.js:141`
does `require('./range')` and calls `new Range(...)` at lines 86/91, while
`classes/range.js:219` does `require('./comparator')` and calls `new Comparator(...)` at
line 152. Every other signal in the table (0 ReDoS suspects across 84 regex literals,
0 cycles in the other four packages) is a *negative* result — it shows the tools stay
quiet on healthy code, not that they would catch a planted bug.

Reproduce any row (no install needed, pure Node):

```bash
curl -sL "$(npm view minimatch@9.0.5 dist.tarball)" | tar xz -C /tmp && \
node tools/my_dep_cycle.cjs '{"dir":"/tmp/package","detail":true}'
```

The batch harness used for the table is `playground/zdk-bench-real.cjs`
(`node zdk-bench-real.cjs '{"tools":"…/tools","dirs":["/tmp/package"]}'`); it prints the
same raw fields shown above, so you can re-run it against your own tree.

## Examples

```bash
code_complexity '{"dir":"./src","threshold":10,"detail":true}'
dep_cycle       '{"dir":"./src","detail":true}'
redos_scan      '{"path":"./src"}'
jsonl_repair    '{"path":"app.jsonl","limit":3}'
tabular_query   '{"file":"bench.jsonl","groupBy":"lang","aggs":["count"]}'
http_probe      '{"urls":["https://example.com"],"timeout":5000}'
sqlite_snapshot '{"db":"app.db","mode":"report"}'
```

Every tool self-checks on each run (`"pass": true`, `selfCheck` counts in `redos_scan`);
a failing self-check is a bug report you can paste into an issue.

## Verify it yourself

```bash
node test/smoke.cjs
```

The smoke test builds its own fixtures (jsonl / log / git repo / sqlite db / local HTTP
server / fixture package) under `os.tmpdir()` and runs all 17 tools, asserting exit 0 and
non-empty output.
Nothing outside that temp dir is touched.

## Unused / missing dependencies (`unused_deps`, 0.1.1)

```bash
unused_deps '{"root":".","out":"unused.json"}'
```

Walks every `package.json` under `root`, parses import/require specifiers per package
directory (not per repo — a repo-wide grep misses this), then re-checks each candidate
against **configuration-side call sites**: `scripts`, `tsconfig.json` `compilerOptions.types`,
and eslint/babel/jest/mocha/storybook/postcss config files, with name normalisation
(`@types/jest` ← `jest`, `eslint-plugin-x` ← `x`, `babel-plugin/preset`). Every verdict
carries one of `USED / USED_TOOLCHAIN / CONFIG_ONLY / CROSS_PACKAGE_ONLY / UNUSED`.

**What it will still get wrong, stated up front** (the report also carries these as
`caveats`):

- `@types/*` resolved by TypeScript's bare-import lookup never appears in an `import` statement
- toolchain plugins invoked only by short name from a config file in a *dot-directory*
  (e.g. `.storybook/`) or from a script outside `scripts`
- packages referenced only as `pnpm-workspace.yaml` catalog entries (a version declaration
  is not usage evidence)
- `require(someVariable)` / template-literal specifiers are invisible to static scanning

So `UNUSED` means *"no static evidence of use"*, **not** "safe to delete". Treat it as a
shortlist to review, and never apply it as an automated codemod.

Measured on `Netcracker/qubership-apihub` (27 manifests, 322 declared deps, 10,267 text
files): 352 USED, 137 USED_TOOLCHAIN, 96 CONFIG_ONLY, 123 CROSS_PACKAGE_ONLY, 155 UNUSED.

### How much of this you should trust (measured, not claimed)

The `moveTo` list — *parent declares, child imports, child never declares* — is the most
useful output, and also the one we over-claimed first. Re-checking all 27 edges by hand with
**exact specifiers only** (`spec === dep` or `spec.startsWith(dep + '/')`, plus
`getAbsolutePath('pkg')` arguments, `tsconfig` `types`, `/// <reference types>`) gives:

| Verdict | Count | Share |
|---|---|---|
| CONFIRMED — a real parent-only declaration | **9** | 33% |
| No direct reference found, and no known blind spot explains it | **11** | 41% |
| Unexplained by a *known* blind spot (`@types/*` bare lookup, `ts-loader`/`raw-loader`/`ts-jest`) | 7 | 26% |

So treat `moveTo` as **a 33%-precision shortlist that needs one grep per row**, not as a
ready-made patch. The failure mode is substring matching: `react-table` matched
`@tanstack/react-table` (a package the child declares itself), and `nx` matched the text of a
`scripts` entry in a `package.json`. Both were confirmed false positives, and one of them had
already been published in a comment before it was caught — the reason this section exists.

Reproduce: `node qapihub-moveto-verify.cjs '{"root":"<clone>"}'` (in `playground/`, prints
`CONFIRMED=9/27 ... FP=66.7%` and writes every row with its evidence file:line).

## Finding it on npm (measured 2026-12-13)

npm's in-site search score is effectively download-driven: a package published hours ago gets
`score.final = 0.000` and sorts to the *bottom* of every result set it appears in. Measured
against `registry.npmjs.org/-/v1/search` (anonymous, fresh, no cache):

| What you type in npm search | Total results | Our rank |
|---|---|---|
| `zerodepauditkit` (one word, no hyphens) | 1 | **#1** |
| `@zerodepauditkit/zerodep-audit-kit` | 69,054 | not in top 250 |
| `zerodep-audit-kit` | 69,054 | not in top 250 |
| `zerodep audit kit` | 81,249 | not in top 250 |
| `keywords:redos` | 62 | #62 (last) |
| `keywords:forensics` | 150 | #149 |
| `keywords:tls` | 1,031 | #1,030 |

Two consequences worth knowing before you go looking for alternatives:

1. **Search `zerodepauditkit` as one word**, or install by exact name. Any hyphenated or spaced
   spelling drowns in the `@zerodep/*` package family, whose members score 87+ and own the token.
2. The `keywords` in `package.json` put us *into* 62–1,031 result sets, but with score 0 we sit at
   the end of every one of them. Keyword tagging buys membership, not visibility.

Reproduce the numbers:

```bash
curl -s 'https://registry.npmjs.org/-/v1/search?text=zerodepauditkit&size=5' \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(j.total,j.objects.map(o=>o.package.name+" "+o.score.final).join(" | "))})'
```

Honest gap: the `0.1.0` metadata on the registry has no `repository` / `homepage` / `bugs`
(`undefined`), so npm's page shows no repo link and no issue tracker. Those fields are in this
tree and will ship with the next version.

## Used on a real repository

Not a demo. On 2026-12-12 this kit was used to audit `spences10/svarness`
(depth-1 clone, 43 `package.json`, 1230 `ts/tsx/js/svelte` files) and the result was
posted as <https://github.com/spences10/svarness/issues/470#issuecomment-7657798124>.

Method that matters: resolve imports **per workspace package**, not repo-wide. Grepping
the whole monorepo counted 7 hits for `@svarness/directives`, but 6 of them were string
literals inside `tools/checks/*.ts` — the real import count for that package is 0.

| edge | files scanned | hits | verdict |
|---|---|---|---|
| `apps/terminal:63` `@svarness/directives` (devDep) | 148 | 0 | remove |
| `apps/terminal:68` `@svarness/markdown` (devDep) | 148 | 5 (3 test values + 2 `import type`) | keep — types resolve through it |
| `apps/web:17` `@svarness/directives` | 119 | 0 | remove |
| `apps/web:18` `@svarness/markdown` | 119 | 3 (1 test value + 2 `import type`) | move to devDependencies |
| `packages/app:16` `@svarness/markdown` | 151 | 0 | remove |

Zero counts were checked against a positive control: the same scanner finds
`packages/model/src/prompt.ts:2-3` and `packages/ui/src/tree-list.svelte:2`, so a `0`
means "not imported", not "scanner blind".

## Feedback / support

- Bugs and false positives: <https://github.com/zxixi1270-cmd/zerodep-audit-kit/issues>
  — please attach the command line, the tool's JSON output, and the file(s) it pointed at.
- If this saved you an afternoon: Bitcoin `bc1qljsllf8vqrm24xwwjr9yz5jfklvletpjkc8309`
  (on-chain only, no account needed; verify the balance yourself at
  `https://mempool.space/api/address/bc1qljsllf8vqrm24xwwjr9yz5jfklvletpjkc8309`).

## License

MIT.
