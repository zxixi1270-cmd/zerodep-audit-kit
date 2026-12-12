# zerodep-audit-kit

16 zero-dependency Node.js CLI tools for repo / log / data / network forensics.
No `node_modules`, Node >= 18. Each command takes one JSON argument.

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

## Install

No registry account needed — install straight from GitHub:

```bash
npm i -g github:zxixi1270-cmd/zerodep-audit-kit
```

Or from a tarball built in this repo (`npm pack`):

```bash
npm pack && npm i -g ./zerodep-audit-kit-0.1.1.tgz
```

Verified on Node 24: a clean global install from GitHub produces 16 executables.
`node test/smoke.cjs` builds its own fixtures (jsonl/log/git/sqlite/local HTTP) and
reports 16/16 passing. Called with an empty `{}`, 12 tools exit 0 and 4 fail closed with
a structured "no input" diagnostic (exit 1 or 3) - that is intended behaviour, not a crash.

## Examples

```bash
code_complexity '{"dir":"./src","threshold":10}'
redos_scan      '{"path":"./src"}'
jsonl_repair    '{"path":"app.jsonl","limit":3}'
tabular_query   '{"file":"bench.jsonl","groupBy":"lang","aggs":["count"]}'
http_probe      '{"urls":["https://example.com"],"timeout":5000}'
sqlite_snapshot '{"db":"app.db","mode":"report"}'
```

## Verify it yourself

```bash
node test/smoke.cjs
```

The smoke test builds its own fixtures (jsonl / log / git repo / sqlite db / local HTTP
server) under `os.tmpdir()` and runs all 16 tools, asserting exit 0 and non-empty output.
Nothing outside that temp dir is touched.

## License

MIT.
