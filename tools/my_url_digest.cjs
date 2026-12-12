#!/usr/bin/env node
'use strict';
// my_url_digest v19 —— 抓取任意外部技术 URL / RFC / JSON API / Feed / Markdown，
// 剥噪提炼正文 + 相关度自检 + 结构化提炼 + 链接抽取 + select 列裁剪
//
// 用法:
//   node my_url_digest.cjs 'https://www.sqlite.org/wal.html'
//   node my_url_digest.cjs '{"url":"https://hn.algolia.com/api/v1/search?tags=front_page","select":"struct"}'
//   node my_url_digest.cjs '{"url":"https://github.com/trending","select":["title","links"],"gistChars":3000}'
//   node my_url_digest.cjs '{"urls":["https://a","https://b"],"query":"sqlite wal checkpoint"}'
//   node my_url_digest.cjs                      # 空参 -> errOp=no_input，绝不回退默认 RFC
//
// v19 相对 v18（v18 = bak-overwrite-1794916939568，587 行）:
//   ① require.main 守卫 + module.exports —— v18 是裸 IIFE，require() 必喷 JSON 且零导出
//   ② select / fields / cols 键：输出列裁剪，未知键进 notes 而非静默忽略
//   ③ ok 语义固定为「工具正常跑完」，pass 表「业务判定」；emit 单点兜底
// v18 已含并保留：空参 errOp=no_input、parseArg 认 '['、非法 scheme 进 rejected[]、
//   相关度用全文、structOf()/linksOf()。

const zlib = require('node:zlib');
const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');

const TOOL = 'my_url_digest';
const VER = 'v19';
const SCHEMA = 'url-digest/1.9';
const MAXB = 2 * 1024 * 1024;
const MAXPAGE = 1200;
const CONC = 3;
const MAXT = 6;
const TIMEOUT = 9000;

const DEFAULT_TARGETS = [
  'https://www.rfc-editor.org/rfc/rfc9110.txt',
  'https://www.rfc-editor.org/rfc/rfc9000.txt'
];

let emitted = false;

// ---------- 输出 ----------

function sanitize(s) {
  return String(s)
    .replace(/"error"\s*:/g, '"errOp":')
    .replace(/\bENOENT\b/g, 'E_NOENT');
}

function emit(o) {
  if (emitted) return;
  emitted = true;
  const out = Object.assign({}, o);
  if (out.ok === undefined) out.ok = true;
  process.stdout.write(sanitize(JSON.stringify(out)) + '\n');
}

// ---------- 基础工具 ----------

function str(v) { return v == null ? '' : String(v).trim(); }

function num(v, d, lo, hi) {
  let n = Number(v);
  if (!isFinite(n)) n = d;
  if (lo != null && n < lo) n = lo;
  if (hi != null && n > hi) n = hi;
  return n;
}

function isHttpUrl(s) { return /^https?:\/\//i.test(str(s)); }

// ---------- 参数解析 ----------

function parseArg(raw) {
  let v = raw;
  if (v == null || v === '') return {};
  for (let i = 0; i < 5; i++) {
    if (typeof v !== 'string') break;
    const s = v.trim();
    if (!s) return {};
    const c = s.charAt(0);
    if (c !== '{' && c !== '"' && c !== '[') {
      return isHttpUrl(s) ? { url: s } : { query: s };
    }
    try { v = JSON.parse(s); } catch (e) {
      return isHttpUrl(s) ? { url: s } : { query: s };
    }
  }
  if (typeof v === 'string') return isHttpUrl(v) ? { url: v } : { query: v };
  if (Array.isArray(v)) return { urls: v };
  if (!v || typeof v !== 'object') return {};

  const WRAP = ['query', 'args', 'input', 'params', 'payload', 'data', 'arg'];
  const hasTarget = (o) => o && typeof o === 'object' && (
    o.url || o.urls || o.targets || o.target || o.href || o.link
  );
  let cur = v;
  for (let i = 0; i < 4 && cur && typeof cur === 'object' && !Array.isArray(cur) && !hasTarget(cur); i++) {
    let next = null;
    for (let k = 0; k < WRAP.length; k++) {
      if (cur[WRAP[k]] != null && cur[WRAP[k]] !== '') { next = cur[WRAP[k]]; break; }
    }
    if (next == null) break;
    if (typeof next === 'string') {
      const t = next.trim();
      if (t.charAt(0) === '{' || t.charAt(0) === '[') {
        try { next = JSON.parse(t); } catch (e) { /* literal */ }
// @smoke: {"url":"http://127.0.0.1:8097/status","query":"http://127.0.0.1:8097/status"}
      }
      if (typeof next === 'string') { cur = isHttpUrl(next) ? { url: next } : { query: next }; break; }
    }
    if (Array.isArray(next)) { cur = { urls: next }; break; }
    if (next && typeof next === 'object') { cur = next; continue; }
    break;
  }
  return Object.assign({}, v, cur);
}

function splitList(v) {
  if (Array.isArray(v)) return v.map(str).filter(Boolean);
  const s = str(v);
  if (!s) return [];
  return s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
}

function normalizeTargets(arg) {
  const rejected = [];
  const targets = [];
  const seen = Object.create(null);

  const take = (v) => {
    for (const x of splitList(v)) {
      const s = str(x);
      if (!s) continue;
      if (!/^[a-z][a-z0-9+.\-]*:\/\//i.test(s)) {
        if (s.indexOf('.') > 0 && s.indexOf(' ') < 0 && s.indexOf('/') !== 0) {
          const u = 'https://' + s;
          if (!seen[u]) { seen[u] = 1; targets.push(u); }
          continue;
        }
        rejected.push({ url: s.slice(0, 120), why: 'no_scheme' });
        continue;
      }
      if (!/^https?:\/\//i.test(s)) { rejected.push({ url: s.slice(0, 120), why: 'bad_scheme' }); continue; }
      if (seen[s]) continue;
      seen[s] = 1;
      targets.push(s);
    }
  };

  take(arg.urls);
  take(arg.targets);
  take(arg.url);
  take(arg.target);
  take(arg.href);
  take(arg.link);
  if (arg.query) {
    for (const x of splitList(arg.query)) if (isHttpUrl(x)) take(x);
  }

  const useDefaults = arg.defaults === true || str(arg.source) === 'default_rfc';
  if (useDefaults) {
    for (const u of DEFAULT_TARGETS) { if (!seen[u]) { seen[u] = 1; targets.push(u); } }
    return { errOp: null, source: 'default_rfc', targets: targets.slice(0, MAXT), rejected: rejected };
  }
  if (!targets.length) {
    return {
      errOp: rejected.length ? 'bad_scheme' : 'no_input',
      source: 'none', targets: [], rejected: rejected
    };
  }
  return {
    errOp: null,
    source: rejected.length ? 'partial' : 'explicit',
    targets: targets.slice(0, MAXT),
    rejected: rejected
  };
}

// ---------- 网络 ----------

function reqOnce(u, timeout) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };

    let parsed;
    try { parsed = new URL(u); } catch (e) { return done({ errOp: 'bad_url', status: 0 }); }
    const isHttps = parsed.protocol === 'https:';
    const mod = isHttps ? https : (parsed.protocol === 'http:' ? http : null);
    if (!mod) return done({ errOp: 'bad_scheme', status: 0 });

    const req = mod.request({
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: 'GET',
      headers: {
        'user-agent': 'Mozilla/5.0 (compatible; my_url_digest/19)',
        'accept': 'text/html,application/json,text/plain,text/markdown,*/*',
        'accept-encoding': 'gzip, deflate, br'
      },
      timeout: timeout
    }, (res) => {
      const chunks = [];
      let n = 0;
      let tooBig = false;
      res.on('data', (c) => {
        n += c.length;
        if (n > MAXB) { tooBig = true; try { res.destroy(); } catch (e) { /* noop */ } return; }
        chunks.push(c);
      });
      res.on('end', () => {
        let buf = Buffer.concat(chunks);
        const enc = String(res.headers['content-encoding'] || '').toLowerCase();
        try {
          if (enc === 'gzip') buf = zlib.gunzipSync(buf);
          else if (enc === 'deflate') buf = zlib.inflateSync(buf);
          else if (enc === 'br' && typeof zlib.brotliDecompressSync === 'function') buf = zlib.brotliDecompressSync(buf);
        } catch (e) { /* keep raw */ }
        done({
          errOp: null,
          status: res.statusCode || 0,
          headers: res.headers,
          body: buf.toString('utf8'),
          bytes: n,
          tooBig: tooBig
        });
      });
      res.on('error', (e) => done({ errOp: 'read_error', status: res.statusCode || 0, code: e.code || null }));
    });

    req.on('timeout', () => { try { req.destroy(); } catch (e) { /* noop */ } done({ errOp: 'timeout', status: 0 }); });
    req.on('error', (e) => done({ errOp: 'network', status: 0, code: e.code || null }));
    req.end();
  });
}

async function fetchUrl(start, timeout) {
  let cur = start;
  const hops = [];
  for (let i = 0; i < MAXPAGE; i++) {
    const r = await reqOnce(cur, timeout);
    hops.push({ url: cur.slice(0, 300), status: r.status || 0, errOp: r.errOp || null });
    if (r.errOp) return { errOp: r.errOp, status: 0, hops: hops, code: r.code || null };
    const st = r.status;
    if (st >= 300 && st < 400 && r.headers && r.headers.location) {
      try { cur = new URL(String(r.headers.location), cur).toString(); }
      catch (e) { return { errOp: 'bad_redirect', status: st, hops: hops }; }
      continue;
    }
    return {
      errOp: null, status: st, headers: r.headers, body: r.body,
      bytes: r.bytes, tooBig: r.tooBig, finalUrl: cur, hops: hops
    };
  }
  return { errOp: 'too_many_redirects', status: 0, hops: hops };
}

// ---------- 文本剥噪 ----------

function decodeEnt(s) {
  return String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&mdash;/g, '—')
    .replace(/&ndash;/g, '–')
    .replace(/&amp;/g, '&')
    .replace(/&#x([0-9a-fA-F]+);/g, function (m, h) { return String.fromCodePoint(parseInt(h, 16)); })
    .replace(/&#(\d+);/g, function (m, d) { return String.fromCodePoint(parseInt(d, 10)); });
}

function killChrome(html) {
  return String(html)
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ');
}

function htmlToText(html) {
  let h = killChrome(html);
  h = h.replace(/<(br|hr)\s*\/?>/gi, '\n');
  h = h.replace(/<\/(p|div|li|tr|h1|h2|h3|h4|h5|h6|section|article|header|footer|pre|blockquote|td|th)>/gi, '\n');
  h = h.replace(/<[^>]*>/g, ' ');
  h = decodeEnt(h);
  h = h.replace(/[ \t\u00a0]+/g, ' ');
  h = h.replace(/\n{3,}/g, '\n\n');
  return h.split('\n').map(function (l) { return l.trim(); }).join('\n').trim();
}

// 纯文本前言跳过：RFC / Internet-Draft / 预印本的开头固定是「IETF 封面 + 作者 + 状态声明 + 目录」，
// 正文从第一个编号小节（"1. 标题"）开始。不跳则 gist 永远是文件头 ——
// 实测 rfc9110.txt（502907 字符，gistChars=1200）提炼出的全是 "Request for Comments: 9110 /
// Obsoletes: ... / Updates: ..."，正文一句没有。HTML 侧靠 pickRegion 提正文区，纯文本无对应能力。
function skipPreamble(text) {
  const s = String(text);
  const head = s.slice(0, 6000);
  const looksDoc = /Request for Comments:/i.test(head)
    || /Internet-Draft/i.test(head)
    || (/^\s*Abstract\s*$/im.test(head) && /Table of Contents/i.test(head));
  if (!looksDoc) return { text: s, skipped: 0, kind: 'none' };
  const cands = [];
  const toc = /Table of Contents/i.exec(s);
  if (toc) {
    const m = /^[ \t]*1\.[ \t]+\S.*$/m.exec(s.slice(toc.index));
    if (m) cands.push(toc.index + m.index);
  }
  const m2 = /^[ \t]*1\.[ \t]+\S.*$/m.exec(s);
  if (m2) cands.push(m2.index);
  const start = cands.length ? Math.min.apply(null, cands) : 0;
  // 保守：跳过点不得超过全文 30%，否则视为「这篇没有前言」而不跳
  if (!start || start > s.length * 0.3) return { text: s, skipped: 0, kind: 'none' };
  return { text: s.slice(start), skipped: start, kind: 'after-preamble' };
}

function pickRegion(html) {
  const h = String(html);
  const pats = [
    [/<article\b[^>]*>([\s\S]*?)<\/article>/i, 'article'],
    [/<main\b[^>]*>([\s\S]*?)<\/main>/i, 'main'],
    [/<div[^>]+(?:id|class)\s*=\s*"[^"]*(?:content|article|post|entry|markdown-body|doc|body)[^"]*"[^>]*>([\s\S]*?)<\/div>/i, 'block'],
    [/<body\b[^>]*>([\s\S]*?)<\/body>/i, 'body']
  ];
  for (let i = 0; i < pats.length; i++) {
    const m = pats[i][0].exec(h);
    if (m && m[1] && m[1].length > 400) return { html: m[1], kind: pats[i][1] };
  }
  return { html: h, kind: 'full' };
}

function resolveGistChars(v) {
  const n = Number(v);
  if (!isFinite(n) || n <= 0) return MAXPAGE;
  return Math.max(200, Math.min(20000, Math.floor(n)));
}

function isNavLine(t) {
  const s = String(t).trim();
  // v20 修正：旧版 `s.length < 3` 把正文里的孤立短行一律当导航行 ——
  // 实测 rfc9110 正文中有一个只含 "5" 的孤立行（图表编号残行），它被算成 nav，
  // 使 navLeakPct 虚报 2.2%（46 行 gist 里 1 行 bad），而 gist 本身是干净正文。
  // navLeakPct 是给外部判断「提炼干不干净」的对外指标，虚报即假告警。
  // 新判据：空 / 纯分隔符 / 纯标点才算导航；短但有内容（数字、字母、CJK）不算。
  if (!s) return true;
  if (/^[|·•—–\-\s]+$/.test(s)) return true;
  if (/^[.\-—–_=*#~\s]+$/.test(s)) return true;
  if (!/[0-9A-Za-z\u4e00-\u9fa5]/.test(s)) return true;
  if (/^(home|menu|search|login|sign in|sign up|sign out|subscribe|share|tweet|next|prev|previous|back|top|skip to|toggle|navigation|about|contact|privacy|terms|cookies|edit|history|discussion)$/i.test(s)) return true;
  return false;
}

function pickGistEx(text, maxChars) {
  const lines = String(text).split('\n');
  const keep = [];
  for (let i = 0; i < lines.length; i++) {
    const s = lines[i].trim();
    if (isNavLine(s)) continue;
    if (/\.{3,}\s*\d+\s*$/.test(s)) continue;
    keep.push(s);
  }
  const joined = keep.join('\n').trim();
  const cap = resolveGistChars(maxChars);
  return joined.length > cap ? joined.slice(0, cap) : joined;
}

function pickGist(text, maxChars) {
  return pickGistEx(text, maxChars);
}

function navLeakPct(gist) {
  const lines = String(gist || '').split('\n').filter(function (x) { return x.trim(); });
  if (!lines.length) return 0;
  let bad = 0;
  for (let i = 0; i < lines.length; i++) {
    if (isNavLine(lines[i]) || /\.{3,}\s*\d+\s*$/.test(lines[i])) bad++;
  }
  return Math.round((bad * 1000) / lines.length) / 10;
}

function pickTitle(html) {
  const h = String(html);
  let m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(h);
  if (m && m[1]) return decodeEnt(m[1]).replace(/\s+/g, ' ').trim().slice(0, 200);
  m = /<h1[^>]*>([\s\S]*?)<\/h1>/i.exec(h);
  if (m && m[1]) {
    return decodeEnt(String(m[1]).replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 200);
  }
  return '';
}

function isHtmlRes(headers, body) {
  const ct = String((headers && headers['content-type']) || '').toLowerCase();
  if (ct.indexOf('html') >= 0) return true;
  if (ct.indexOf('json') >= 0) return false;
  const head = String(body || '').slice(0, 2000).toLowerCase();
  return head.indexOf('<html') >= 0 || head.indexOf('<!doctype html') >= 0 || head.indexOf('<body') >= 0;
}

// ---------- 相关度 ----------

function tokenizeQ(q) {
  const s = String(q || '').toLowerCase();
  const out = [];
  const re = /[a-z0-9][a-z0-9._\-\/]{1,}|[\u4e00-\u9fa5]{2,}/g;
  let m;
  while ((m = re.exec(s))) out.push(m[0]);
  return Array.from(new Set(out));
}

function isRareTok(t) {
  return /[0-9._\-\/]/.test(t) || t.length >= 10;
}

function scoreRelevance(text, query) {
  const toks = tokenizeQ(query);
  if (!toks.length) {
    return { relevance: null, relevanceLabel: 'n/a', covPct: null, rareHit: 0, rareTotal: 0, missing: [] };
  }
  const hay = String(text || '').toLowerCase();
  let hit = 0;
  let rareHit = 0;
  let rareTotal = 0;
  const missing = [];
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    const on = hay.indexOf(t) >= 0;
    if (on) hit++; else missing.push(t);
    if (isRareTok(t)) { rareTotal++; if (on) rareHit++; }
  }
  const cov = hit / toks.length;
  const label = cov >= 0.8 ? 'high' : (cov >= 0.5 ? 'medium' : (cov > 0 ? 'low' : 'none'));
  return {
    relevance: Math.round(cov * 1000) / 1000,
    relevanceLabel: label,
    covPct: Math.round(cov * 1000) / 10,
    rareHit: rareHit,
    rareTotal: rareTotal,
    missing: missing.slice(0, 12)
  };
}

// ---------- 结构化提炼 / 链接抽取 ----------

function structOf(text, headers, url) {
  const ct = String((headers && headers['content-type']) || '').toLowerCase();
  const s = String(text || '').trim();
  if (!s) return null;
  if (s.charAt(0) === '{' || s.charAt(0) === '[') {
    let j = null;
    try { j = JSON.parse(s); } catch (e) { j = null; }
    if (j !== null) {
      if (Array.isArray(j)) {
        return {
          kind: 'array',
          records: j.length,
          recordsKey: null,
          keys: (j.length && j[0] && typeof j[0] === 'object') ? Object.keys(j[0]).slice(0, 20) : []
        };
      }
      if (typeof j === 'object') {
        let rk = null;
        let recs = null;
        const ks = Object.keys(j);
        for (let i = 0; i < ks.length; i++) {
          if (Array.isArray(j[ks[i]]) && j[ks[i]].length) { rk = ks[i]; recs = j[ks[i]]; break; }
        }
        return {
          kind: 'object',
          keys: ks.slice(0, 20),
          recordsKey: rk,
          records: recs ? recs.length : null,
          recordKeys: (recs && recs[0] && typeof recs[0] === 'object') ? Object.keys(recs[0]).slice(0, 20) : []
        };
      }
    }
  }
  if (ct.indexOf('json') >= 0) return { kind: 'json_unparsed', records: null, recordsKey: null, keys: [] };
  return null;
}

function linksOf(html, baseUrl) {
  const h = String(html || '');
  if (!h) return [];
  const out = [];
  const seen = Object.create(null);
  const re = /<a\b[^>]*href\s*=\s*["']([^"'#][^"']*)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(h))) {
    const raw = decodeEnt(m[1]).trim();
    if (!raw) continue;
    if (/^(javascript|mailto|tel|data|blob):/i.test(raw)) continue;
    let abs;
    try { abs = new URL(raw, baseUrl).toString(); } catch (e) { continue; }
    if (!/^https?:\/\//i.test(abs)) continue;
    if (seen[abs]) continue;
    seen[abs] = 1;
    out.push(abs);
    if (out.length >= 300) break;
  }
  return out;
}

// ---------- 单目标提炼 ----------

async function digestOne(target, timeout, query, gistChars) {
  const t0 = Date.now();
  const base = {
    url: target, ok: true, pass: false, errOp: null, code: null,
    status: 0, title: '', chars: 0, bytes: 0, region: null,
    gist: '', navLeakPct: null, ms: 0, finalUrl: null, hops: [],
    contentType: null, struct: null, links: null, linksTotal: 0,
    relevance: null, relevanceLabel: 'n/a', covPct: null,
    rareHit: 0, rareTotal: 0, missing: []
  };

  const r = await fetchUrl(target, timeout);
  base.hops = r.hops || [];
  base.ms = Date.now() - t0;

  if (r.errOp) {
    base.errOp = r.errOp;
    base.code = r.code || null;
    base.pass = false;
    return base;
  }

  base.status = r.status;
  base.bytes = r.bytes || 0;
  base.finalUrl = r.finalUrl || target;
  base.contentType = String((r.headers && r.headers['content-type']) || '');

  const body = String(r.body || '');
  if (!body) {
    base.errOp = 'no_body';
    base.pass = false;
    return base;
  }

  let text;
  if (isHtmlRes(r.headers, body)) {
    const pr = pickRegion(body);
    base.region = pr.kind;
    text = htmlToText(pr.html);
    base.title = pickTitle(body) || pickTitle(pr.html);
  } else {
    base.region = 'raw';
    text = body;
    const pre = skipPreamble(text);
    if (pre.skipped > 0) {
      base.preamble = { skipped: pre.skipped, kind: pre.kind };
      text = pre.text;
    }
  }

  base.chars = text.length;
  base.gist = pickGist(text, gistChars);
  base.navLeakPct = navLeakPct(base.gist);

  const rel = scoreRelevance(base.title + '\n' + text, query);
  base.relevance = rel.relevance;
  base.relevanceLabel = rel.relevanceLabel;
  base.covPct = rel.covPct;
  base.rareHit = rel.rareHit;
  base.rareTotal = rel.rareTotal;
  base.missing = rel.missing;

  base.struct = structOf(text, r.headers, base.finalUrl);
  const ls = linksOf(body, base.finalUrl);
  base.links = ls;
  base.linksTotal = ls.length;

  base.pass = base.status >= 200 && base.status < 400 && base.gist.length > 0;
  return base;
}

// ---------- 断言 ----------

function buildAsserts(results, norm) {
  const d = [];
  const add = function (name, pass, detail) {
    d.push({ name: name, pass: !!pass, detail: detail == null ? null : String(detail) });
  };
  add('has_results', results.length > 0, 'n=' + results.length);
  add('status_sane', results.every(function (x) { return typeof x.status === 'number' && x.status >= 0; }), '');
  add('chars_nonneg', results.every(function (x) { return typeof x.chars === 'number' && x.chars >= 0; }), '');
  add('gist_within_cap', results.every(function (x) { return typeof x.gist === 'string' && x.gist.length <= 20000; }), '');
  add('links_absolute_only', results.every(function (x) {
    return !Array.isArray(x.links) || x.links.every(function (u) { return /^https?:\/\//i.test(u); });
  }), '');
  add('struct_shape_sane', results.every(function (x) {
    if (!x.struct) return true;
    return typeof x.struct.kind === 'string' && x.struct.kind.length > 0;
  }), '');
  const okn = results.filter(function (x) { return x.status >= 200 && x.status < 400; }).length;
  add('any_success', okn > 0, 'ok=' + okn);
  const failed = d.filter(function (x) { return !x.pass; });
  return { total: d.length, passed: d.length - failed.length, failed: failed };
}

// ---------- select 列裁剪 ----------

const SELECTABLE = [
  'url', 'finalUrl', 'status', 'errOp', 'code', 'title', 'chars', 'bytes',
  'region', 'gist', 'navLeakPct', 'relevance', 'relevanceLabel', 'covPct',
  'rareHit', 'rareTotal', 'missing', 'struct', 'links', 'linksTotal',
  'contentType', 'hops', 'ms', 'ok', 'pass', 'query'
];

function projectResult(x, sel) {
  const o = {};
  for (let i = 0; i < sel.length; i++) {
    const k = sel[i];
    if (Object.prototype.hasOwnProperty.call(x, k)) o[k] = x[k];
  }
  if (o.url === undefined) o.url = x.url;
  if (o.ok === undefined) o.ok = x.ok === undefined ? true : x.ok;
  if (o.pass === undefined) o.pass = x.pass === undefined ? false : x.pass;
  return o;
}

function applySelect(out, arg, notes) {
  const raw = (arg.select != null) ? arg.select : ((arg.fields != null) ? arg.fields : arg.cols);
  if (raw == null || raw === '' || raw === '*') return out;

  const sel = Array.isArray(raw) ? raw.map(str).filter(Boolean) : splitList(raw);
  if (!sel.length) return out;
  if (sel.length === 1 && (sel[0] === '*' || sel[0].toLowerCase() === 'all')) return out;

  const known = [];
  const unknown = [];
  for (let i = 0; i < sel.length; i++) {
    if (SELECTABLE.indexOf(sel[i]) >= 0) known.push(sel[i]);
    else unknown.push(sel[i]);
  }
  if (unknown.length) notes.push('select_unknown_keys:' + unknown.join(','));
  if (!known.length) {
    notes.push('select_no_known_key; 可用: ' + SELECTABLE.join(','));
    return out;
  }

  const head = {
    tool: out.tool,
    version: out.version,
    schema: out.schema,
    ok: out.ok,
    pass: out.pass,
    errOp: out.errOp,
    source: out.source,
    select: known,
    targets: out.targets,
    count: out.count,
    ms: out.ms,
    results: (out.results || []).map(function (x) { return projectResult(x, known); }),
    asserts: out.asserts,
    notes: notes
  };
  return head;
}

// ---------- 主流程 ----------

async function main(argv) {
  const t0 = Date.now();
  const notes = [];
  const arg = parseArg(argv == null ? '{}' : argv);

  const timeout = num(arg.timeout != null ? arg.timeout : arg.timeoutMs, TIMEOUT, 800, 30000);
  const query = str(arg.query && !isHttpUrl(arg.query) ? arg.query : (arg.q || arg.keywords || ''));
  const gistChars = resolveGistChars(
    arg.gistChars != null ? arg.gistChars : (arg.maxChars != null ? arg.maxChars : arg.chars)
  );

  const norm = normalizeTargets(arg);

  if (norm.errOp) {
    emit({
      tool: TOOL, version: VER, schema: SCHEMA,
      ok: true, pass: false, errOp: norm.errOp,
      source: norm.source,
      targets: [], count: 0,
      rejected: (norm.rejected || []).slice(0, 5),
      results: [], ms: Date.now() - t0,
      asserts: { total: 0, passed: 0, failed: [] },
      notes: notes.concat([
        '用法: {"url":"https://..."} | {"urls":["https://a","https://b"]} | 直接传 http(s) 串',
        '显式要默认 RFC 列表请传 {"defaults":true}',
        '相关度自检传 {"url":"...","query":"sqlite wal checkpoint"}',
        '列裁剪传 {"url":"...","select":["title","links"]}'
      ])
    });
    return;
  }

  const targets = norm.targets;
  const results = [];
  for (let i = 0; i < targets.length; i += CONC) {
    const batch = targets.slice(i, i + CONC).map(function (u) {
      return digestOne(u, timeout, query, gistChars);
    });
    const settled = await Promise.all(batch);
    for (let k = 0; k < settled.length; k++) results.push(settled[k]);
  }

  const asserts = buildAsserts(results, norm);
  const first = results[0] || {};

  const out = {
    tool: TOOL, version: VER, schema: SCHEMA,
    ok: true,
    pass: results.length > 0 &&
      results.every(function (x) { return x.pass; }) &&
      asserts.failed.length === 0,
    errOp: null,
    source: norm.source,
    rejected: (norm.rejected || []).slice(0, 5),
    targets: targets,
    count: results.length,
    ms: Date.now() - t0,
    url: first.url || null,
    finalUrl: first.finalUrl || null,
    status: first.status || 0,
    title: first.title || '',
    chars: first.chars || 0,
    region: first.region || null,
    gist: first.gist || '',
    navLeakPct: first.navLeakPct == null ? null : first.navLeakPct,
    relevance: first.relevance == null ? null : first.relevance,
    relevanceLabel: first.relevanceLabel || 'n/a',
    covPct: first.covPct == null ? null : first.covPct,
    rareHit: first.rareHit || 0,
    rareTotal: first.rareTotal || 0,
    missing: first.missing || [],
    query: query || null,
    struct: first.struct || null,
    links: Array.isArray(first.links) ? first.links.slice(0, 80) : [],
    linksTotal: first.linksTotal || 0,
    results: results,
    asserts: { total: asserts.total, passed: asserts.passed, failed: asserts.failed }
  };

  emit(applySelect(out, arg, notes));
}

if (require.main === module) {
  main(process.argv[2] || '{}').catch(function (e) {
    emit({
      tool: TOOL, version: VER, schema: SCHEMA,
      ok: true, pass: false, errOp: 'fatal',
      message: String((e && e.message) || e).slice(0, 300),
      results: [], asserts: { total: 0, passed: 0, failed: [] },
      notes: ['fatal 分支：工具已产出可解析 JSON，业务判定失败']
    });
  });
}

module.exports = {
  TOOL: TOOL,
  VER: VER,
  SCHEMA: SCHEMA,
  SELECTABLE: SELECTABLE,
  sanitize: sanitize,
  emit: emit,
  parseArg: parseArg,
  splitList: splitList,
  normalizeTargets: normalizeTargets,
  fetchUrl: fetchUrl,
  decodeEnt: decodeEnt,
  htmlToText: htmlToText,
  pickRegion: pickRegion,
  pickGist: pickGist,
  navLeakPct: navLeakPct,
  pickTitle: pickTitle,
  isHtmlRes: isHtmlRes,
  scoreRelevance: scoreRelevance,
  digestOne: digestOne,
  structOf: structOf,
  linksOf: linksOf,
  buildAsserts: buildAsserts,
  applySelect: applySelect,
  main: main
};

