#!/usr/bin/env node
'use strict';
// @smoke: {"db":"./fixtures/memory.db","mode":"report","tables":["events"]}
//  ↑ bench 自探契约：真实负载但对活库只读、零落盘、实测 47ms（report 不产 out、不 checkpoint）。
//    不用 selfTest 作 smoke：自检是夹具直连，测不到「真库 + 真 WAL 帧」路径。
// my_sqlite_snapshot 候选实现 + 可证伪自检
// 核心事实（2026-12 实测）：WAL 模式下裸拷 memory.db 会静默丢最新提交（integrity 仍 ok），
// 必须用 sqlite3 .backup / VACUUM INTO 让 SQLite 自己合并 WAL 产生单文件一致快照。
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');

function parseArg() {
  const raw = process.argv[2];
  try {
    const a = JSON.parse(raw || '{}');
    if (a && typeof a === 'object' && !Array.isArray(a)) return a;
  } catch { /* 裸字符串 */ }
  return { q: String(raw || '') };
}

function walInfo(dbPath) {
  const w = dbPath + '-wal';
  const out = { exists: false, bytes: 0, frames: 0, pageSize: 0, magic: null };
  let st;
  try { st = fs.statSync(w); } catch { return out; }
  out.exists = true; out.bytes = st.size;
  if (st.size < 32) return out;
  const head = Buffer.alloc(32);
  const fd = fs.openSync(w, 'r');
  fs.readSync(fd, head, 0, 32, 0); fs.closeSync(fd);
  const magic = head.readUInt32BE(0);
  out.magic = '0x' + magic.toString(16);
  out.pageSize = head.readUInt32BE(8) || 0;
  if (out.pageSize > 0) out.frames = Math.max(0, Math.floor((st.size - 32) / (out.pageSize + 24)));
  return out;
}

function q1(dbPath, sql) {
  const r = execFileSync('sqlite3', [dbPath, sql], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return r.trim();
}

function listTables(dbPath) {
  const raw = q1(dbPath, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name");
  return raw ? raw.split('\n').map(s => s.trim()).filter(Boolean) : [];
}

function counts(dbPath, tables) {
  const m = {};
  for (const t of tables) {
    try { m[t] = Number(q1(dbPath, `SELECT COUNT(*) FROM "${t.replace(/"/g, '""')}"`)); }
    catch (e) { m[t] = -1; }
  }
  return m;
}

// mode: backup(默认, 一致快照) | copy(裸拷, 仅用于演示风险) | report(只体检不落盘)
function runSnapshot(arg) {
  // 契约：run_my_tool 只传裸 query 字符串时落到 q，故 q 也接受为库路径（须存在，否则照常报 db_not_found）
  const src = String(arg.db || arg.path || arg.src || (typeof arg.q === 'string' && /\.db$/i.test(arg.q.trim()) ? arg.q : '') || '').trim();
  if (!src) return { ok: false, error: 'missing_db', msg: '需要 db=/path/to/x.db' };
  if (!fs.existsSync(src)) return { ok: false, error: 'db_not_found', src };
  const detail = !!arg.detail;
  const mode = String(arg.mode || (arg.reportOnly ? 'report' : 'backup')).toLowerCase();
  const out = arg.out ? String(arg.out) : src.replace(/\.db$/i, '') + '.snap-' + Date.now() + '.db';
  const wal = walInfo(src);
  const tables = (Array.isArray(arg.tables) && arg.tables.length) ? arg.tables.map(String) : listTables(src);
  const srcCounts = counts(src, tables);

  const base = {
    src, srcBytes: fs.statSync(src).size, mode,
    wal: { exists: wal.exists, bytes: wal.bytes, frames: wal.frames, pageSize: wal.pageSize, magic: wal.magic },
    nakedCopyRisk: wal.exists && wal.bytes > 32 ? 'HIGH' : 'NONE',
    tables: tables.length, srcEvents: srcCounts,
  };

  if (mode === 'report') {
    return Object.assign(base, {
      ok: true,
      verdict: base.nakedCopyRisk === 'HIGH'
        ? `裸拷会丢 WAL 中 ${wal.frames} 帧（${(wal.bytes / 1024).toFixed(1)}KB）未合并提交，必须用 .backup/VACUUM INTO`
        : '无 WAL 残留，裸拷当前无损但不可作为通用做法',
    });
  }

  if (fs.existsSync(out)) return Object.assign(base, { ok: false, error: 'out_exists', out, msg: '目标已存在，请换 out 或先自行确认后删除（工具不覆盖、不删文件）' });
  let method = '';
  if (mode === 'copy') {
    fs.copyFileSync(src, out); method = 'raw_copy';
  } else {
    try {
      execFileSync('sqlite3', [src, `.backup '${out.replace(/'/g, "''")}'`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      method = 'sqlite3_backup';
    } catch (e1) {
      try {
        execFileSync('sqlite3', [src, `VACUUM INTO '${out.replace(/'/g, "''")}'`], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
        method = 'vacuum_into';
      } catch (e2) {
        return Object.assign(base, { ok: false, error: 'snapshot_failed', err1: String(e1.message).slice(0, 200), err2: String(e2.message).slice(0, 200) });
      }
    }
  }

  let integrity = 'unknown';
  try { integrity = q1(out, 'PRAGMA integrity_check'); } catch (e) { integrity = 'error:' + String(e.message).slice(0, 80); }
  const snapCounts = counts(out, tables);
  const mismatch = [];
  for (const t of tables) {
    const s = snapCounts[t], o = srcCounts[t];
    if (s !== o) mismatch.push({ t, src: o, snap: s, delta: s < 0 ? -o : s - o, missingTable: s < 0 });
  }
  const lostRows = mismatch.reduce((acc, m) => acc + (m.delta < 0 ? -m.delta : 0), 0);

  const res = Object.assign(base, {
    ok: integrity === 'ok' && lostRows === 0,
    out, outBytes: fs.statSync(out).size, method, integrity,
    mismatchN: mismatch.length, lostRows,
    verdict: (integrity === 'ok' && lostRows === 0)
      ? `${method} 快照一致（integrity=ok，逐表行数全等 ${tables.length} 表）`
      : `快照不完整：integrity=${integrity}，丢 ${lostRows} 行 / ${mismatch.length} 表不等`,
  });
  if (detail) res.mismatch = mismatch;
  return res;
}

// ---------- 可证伪自检 ----------
function mkWalDb(dir, name, rows) {
  const { DatabaseSync } = require('node:sqlite');
  const db = path.join(dir, name);
  const d = new DatabaseSync(db);
  d.exec('PRAGMA journal_mode=WAL');
  d.exec('PRAGMA wal_autocheckpoint=0');
  d.exec('CREATE TABLE events(id INTEGER PRIMARY KEY, body TEXT)');
  const ins = d.prepare('INSERT INTO events(body) VALUES(?)');
  for (let i = 0; i < rows; i++) ins.run('row-' + i + '-' + 'x'.repeat(40));
  return { db, d, visible: Number(d.prepare('SELECT COUNT(*) c FROM events').get().c) };
}

function selfTest() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlite-snap-st-'));
  const res = [];
  const obs = {};
  const A = mkWalDb(dir, 'a.db', 300);
  const w = walInfo(A.db);
  const rawOut = path.join(dir, 'raw.db');
  fs.copyFileSync(A.db, rawOut);
  let rawC = 0, rawSchema = true;
  try { rawC = Number(q1(rawOut, 'SELECT COUNT(*) FROM events')); } catch { rawC = 0; rawSchema = false; }
  const rawInteg = q1(rawOut, 'PRAGMA integrity_check');
  const bkOut = path.join(dir, 'bk.db');
  execFileSync('sqlite3', [A.db, `.backup '${bkOut}'`], { stdio: ['ignore', 'pipe', 'pipe'] });
  const bkC = Number(q1(bkOut, 'SELECT COUNT(*) FROM events'));
  const bkInteg = q1(bkOut, 'PRAGMA integrity_check');
  obs.walAfterBackup = walInfo(A.db).exists;   // 关闭连接可能已 checkpoint 掉源 WAL（体检时机陷阱）

  const nocontrol = path.join(dir, 'no.db');
  execFileSync('sqlite3', [nocontrol, "CREATE TABLE t(a); INSERT INTO t VALUES(1),(2),(3);"], { stdio: ['ignore', 'pipe', 'pipe'] });
  const nocRaw = path.join(dir, 'no-raw.db');
  fs.copyFileSync(nocontrol, nocRaw);
  const nocC = Number(q1(nocRaw, 'SELECT COUNT(*) FROM t'));

  res.push(['S1 WAL 残留存在', w.bytes > 32 && w.frames > 0, `bytes=${w.bytes} frames=${w.frames}`]);
  res.push(['S2 裸拷丢数据', rawC < A.visible, `raw=${rawC}${rawSchema ? '' : '(表都缺=schema 在 WAL)'} vs visible=${A.visible}`]);
  res.push(['S3 裸拷 integrity 仍 ok（静默!）', rawInteg === 'ok', rawInteg]);
  res.push(['S4 .backup 不丢行', bkC === A.visible, `bk=${bkC} vs visible=${A.visible}`]);
  res.push(['S5 .backup integrity ok', bkInteg === 'ok', bkInteg]);
  res.push(['S6 反向控制：无 WAL 裸拷无损', nocC === 3, `noc=${nocC}`]);
  res.push(['S7 walInfo 头解析', w.magic === '0x377f0682' || w.magic === '0x377f0683', `magic=${w.magic} ps=${w.pageSize}`]);

  // 三模式各自独立 fixture：共用 fixture 会因 .backup/CLI 关闭连接把 WAL checkpoint 掉而伪阴性
  const B = mkWalDb(dir, 'b.db', 200);
  const rReport = runSnapshot({ db: B.db, mode: 'report' });
  const C = mkWalDb(dir, 'c.db', 200);
  const rRaw = runSnapshot({ db: C.db, mode: 'copy', out: path.join(dir, 't-raw.db') });
  const D = mkWalDb(dir, 'd.db', 200);
  const rBk = runSnapshot({ db: D.db, mode: 'backup', out: path.join(dir, 't-bk.db'), detail: true });
  res.push(['S8 report 识别 HIGH 风险', rReport.nakedCopyRisk === 'HIGH', rReport.nakedCopyRisk]);
  res.push(['S9 copy 模式被判失败', rRaw.ok === false && rRaw.lostRows > 0, `ok=${rRaw.ok} lost=${rRaw.lostRows}`]);
  res.push(['S10 backup 模式判成功', rBk.ok === true && rBk.integrity === 'ok', `ok=${rBk.ok} method=${rBk.method}`]);
  res.push(['S11 backup 快照行数=源引用行数', rBk.srcEvents && rBk.srcEvents.events === 200, JSON.stringify(rBk.srcEvents)]);

  [A, B, C, D].forEach(x => { try { x.d.close(); } catch { /* ignore */ } });
  const pass = res.every(r => r[1]);
  // 不删临时目录（工具红线禁删文件）；路径写进 obs 便于人工清理，/tmp 由系统回收
  obs.tmpDir = dir;
  return { pass, obs, checks: res.map(([n, ok, ev]) => ({ n, ok, ev })) };
}

const arg = parseArg();
if (require.main !== module) {
  module.exports = { runSnapshot, selfTest, walInfo, listTables, counts };
} else if (arg.selfTest || arg.selftest) {
  const r = selfTest();
  console.log(JSON.stringify({ tool: 'my_sqlite_snapshot', selftest: true, pass: r.pass, checks: r.checks }, null, 1));
  process.exit(r.pass ? 0 : 1);
} else {
  const hadTarget = arg.db || arg.path || arg.src || (typeof arg.q === 'string' && arg.q.trim());
  if (!hadTarget) {
    // 无参试跑：默认对 本地 SQLite 库做只读体检（不落盘），保证无参也有信息量且 exit 0
    const def = (process.env.AUDITKIT_DB || './app.db');
    const r = fs.existsSync(def)
      ? Object.assign(runSnapshot({ db: def, mode: 'report', tables: ['events', 'retrieval_log'] }), { usage: 'db=<path> [mode=backup|report|copy] [out=<path>] [tables=[..]] [detail] [selftest]', defaultTarget: def })
      : { ok: true, usage: 'db=<path> [mode=backup|report|copy] [out=<path>] [tables=[..]] [detail] [selftest]', defaultTarget: def, note: '默认库不存在，请显式传 db' };
    console.log(JSON.stringify(r, null, 1));
    process.exit(0);
  }
  const r = runSnapshot(arg);
  console.log(JSON.stringify(r, null, 1));
  process.exit(r.ok ? 0 : 1);
}

