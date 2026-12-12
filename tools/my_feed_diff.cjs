#!/usr/bin/env node
'use strict';
// my_feed_diff v4.2 — RSS/Atom 增量差分（单行 JSON 输出）
//
// 用法:
//   node my_feed_diff.cjs '{"urls":["https://lwn.net/headlines/rss"],"all":true}'
//   node my_feed_diff.cjs '{"url":"https://github.blog/feed/","sinceHours":24}'
//   node my_feed_diff.cjs '{"urls":[...],"store":false}'
//   node my_feed_diff.cjs                                   # 只跑自检，返回 errOp=no_input
//
// v4.2 修（都由真实数据定位）:
//   ① 状态键被截断导致永久误报 fresh：旧版 key 截 300 字符、快照只存 maxKeysPerFeed(默认400) 条，
//      而 detectChanges 把「不在 prevKeys 里」一律判成新增 —— 第 401~922 条每轮都报 fresh。
//      现在 key 用 sha1 摘要，快照存全部已解析条目（上限 STATE_CAP 并显式标 truncated），
//      且 baseline 被截断时不再报 gone（无法区分「下线」与「没存」）。
//   ② 全局时间预算：totalBudgetMs 默认 20000，每源按剩余预算裁剪，避免 N×(timeout×retries) 超时。
//   ③ ok 与 pass 分离：ok 表「工具正常执行完毕」，pass 表「业务判定通过」。
//   ④ require.main 守卫：被 require() 时不再往 stdout 喷 JSON，纯函数可复用。
//   ⑤ buildDigest_marks 断言修正：buildDigest 输出的是 Markdown 一级标题「# Feed diff @ ...」，
//      旧断言用 indexOf('Feed diff @') === 0 判断，实际恒为 1（# 占第 0 位），自检永久假红。
//   ⑥ pass 判定抽成纯函数 passPolicy(okFeeds, failedCount) 并补自检 pass_policy_mixed（第 37 项）：
//      行为与旧内联表达式 `failed.length === 0 || okFeeds > 0` 完全等价，只是变得可被自检直接覆盖。
//
// 输出键：schema / ok / pass / errOp / ts / ms / budget / counts / feeds / failed /
//         gone / changes / changesTotal / truncated / digest / notes / selfCheck

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const SCHEMA = 'feed-diff/4.2';
const ROOM = (process.env.AUDITKIT_STATE_DIR || '.');
const UA = 'feed-diff/4.2 (+zerodep-audit-kit)';
const STATE_CAP = 20000;
const MAX_BYTES = 8 * 1024 * 1024;
const DEFAULT_FEEDS = [
  'https://lwn.net/headlines/rss',
  'https://simonwillison.net/atom/everything/',
  'https://github.blog/feed/'
];

// ---------- 基础工具 ----------

function parseArg(raw) {
  let v = raw;
  for (let i = 0; i < 6; i += 1) {
    // v4.3 修（宿主通道假 no_input）：宿主 run_my_tool 会把参数再包一层
    // {"query":"<原始JSON串>"}。旧版第一轮解出 {query:"{...}"} 后，第二轮因
    // `typeof v !== 'string'` 立刻 break，内层 query 字符串永不解析，于是
    // arg.urls === undefined、arg.query 又匹配不上 /^https?:\/\//，
    // 直接落到 errOp=no_input —— 而直调同一份参数却 pass:true。
    // 现在对象若带 JSON 形态的 query，先剥一层再继续。
    if (v && typeof v === 'object' && !Array.isArray(v) &&
        typeof v.query === 'string' && v.query.trim()) {
      const inner = v.query.trim();
      const ic = inner.charAt(0);
      if (ic === '{' || ic === '[' || ic === '"') {
        try {
          const nx = JSON.parse(inner);
          if (nx && typeof nx === 'object') { v = nx; continue; }
        } catch (e) { /* 不是 JSON，保持原样 */ }
// @smoke: {"localFixture":true}
      }
    }
    if (typeof v !== 'string') break;
    const s = v.trim();
    if (!s) { v = {}; break; }
    const c = s.charAt(0);
    if (c !== '{' && c !== '[' && c !== '"') { v = { query: s }; break; }
    try {
      v = JSON.parse(s);
    } catch (e) {
      v = { query: s };
      break;
    }
  }
  // v4.4 修（顶层数组被降级）：JSON.parse 已得到真数组，却被
  // `Array.isArray(v)` 判成「不是对象」，再用原始字符串 raw 塞进 query，
  // 于是 query 首字符是 '['，L856 的 /^https?:\/\// 不匹配、urls 为空，
  // 最终 errOp=no_input。而同一入参交给 my_tls_cert_audit / my_http_probe
  // 会保留数组语义（_arr / urls）。数组应原样保留为 urls。
  if (Array.isArray(v)) {
    v = { urls: asList(v) };
  } else if (!v || typeof v !== 'object') {
    // v4.5 修（移除 legacy query 原始分支）：旧版此处是
    //   v = { query: typeof raw === 'string' ? raw.trim() : '' };
    // 它把「未经解包的原始串 raw」塞回 query，与上面 for 循环里已经解包出的
    // 结果互相矛盾（同一个函数里两个数据源）；且 raw 非字符串时静默产出空
    // query，把「输入类型不对」伪装成「没给参数」。
    // 循环内 L72（非 JSON 起始字符）与 L76（JSON 解析失败）已覆盖全部字符串
    // 形态，能走到这里的只可能是标量（number / boolean / null / undefined）。
    // 统一给空对象，让 main 走 errOp=no_input 并打印用法。
    v = {};
  }
  return v;
}

function asList(v) {
  if (v === undefined || v === null) return [];
  if (Array.isArray(v)) {
    return v
      .map(function (x) { return String(x === null || x === undefined ? '' : x).trim(); })
      .filter(Boolean);
  }
  const s = String(v).trim();
  return s ? [s] : [];
}

function clampInt(v, d, lo, hi) {
  const n = Number(v);
  if (!isFinite(n)) return d;
  const i = Math.floor(n);
  if (i < lo) return lo;
  if (i > hi) return hi;
  return i;
}

function sleep(ms) {
  return new Promise(function (r) { setTimeout(r, ms); });
}

function esc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

function sha1(s) {
  return crypto.createHash('sha1').update(String(s === null || s === undefined ? '' : s), 'utf8').digest('hex');
}

function parseDate(s) {
  const t = String(s === null || s === undefined ? '' : s).trim();
  if (!t) return null;
  const n = Date.parse(t);
  if (isFinite(n)) return n;
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?\s*(Z|[+-]\d{2}:?\d{2})?$/.exec(t);
  if (m) {
    const ms = Date.UTC(
      Number(m[1]), Number(m[2]) - 1, Number(m[3]),
      Number(m[4]), Number(m[5]), Number(m[6] || 0)
    );
    if (isFinite(ms)) return ms;
  }
  return null;
}

function parseRetryAfter(v, now) {
  const t = String(v === null || v === undefined ? '' : v).trim();
  if (!t) return 0;
  if (/^\d+$/.test(t)) return Number(t) * 1000;
  const d = parseDate(t);
  if (d === null) return 0;
  const wait = d - (now || Date.now());
  return wait > 0 ? wait : 0;
}

function fmtUTC(ms) {
  if (ms === null || ms === undefined || !isFinite(Number(ms))) return null;
  const d = new Date(Number(ms));
  if (isNaN(d.getTime())) return null;
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function unesc(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&#x([0-9a-fA-F]+);/g, function (m, h) {
      const n = parseInt(h, 16);
      return isFinite(n) ? String.fromCodePoint(n) : m;
    })
    .replace(/&#(\d+);/g, function (m, d) {
      const n = parseInt(d, 10);
      return isFinite(n) ? String.fromCodePoint(n) : m;
    })
    .replace(/&amp;/g, '&');
}

function stripTags(s) {
  const t = String(s === null || s === undefined ? '' : s);
  const noCdata = t.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1');
  return norm(unesc(noCdata.replace(/<[^>]*>/g, ' ')));
}

function norm(s) {
  return String(s === null || s === undefined ? '' : s)
    .replace(/\s+/g, ' ')
    .trim();
}

function tag(block, name) {
  const re = new RegExp('<' + name + '(?:\\s[^>]*)?>([\\s\\S]*?)<\\/' + name + '>', 'i');
  const m = re.exec(String(block || ''));
  return m ? m[1] : '';
}

function attr(block, name) {
  const re = new RegExp(name + '\\s*=\\s*"([^"]*)"', 'i');
  const m = re.exec(String(block || ''));
  if (m) return m[1];
  const re2 = new RegExp(name + "\\s*=\\s*'([^']*)'", 'i');
  const m2 = re2.exec(String(block || ''));
  return m2 ? m2[1] : '';
}

function atomLink(block) {
  const all = String(block || '').match(/<link\b[^>]*>/gi) || [];
  let alt = '';
  let first = '';
  for (let i = 0; i < all.length; i += 1) {
    const t = all[i];
    const href = attr(t, 'href');
    if (!href) continue;
    if (!first) first = href;
    const rel = attr(t, 'rel') || 'alternate';
    if (rel === 'alternate' && !alt) alt = href;
  }
  return alt || first;
}

function itemKey(ident) {
  return sha1(norm(String(ident === null || ident === undefined ? '' : ident)));
}

// ---------- 解析 ----------

function parseFeed(text) {
  const s = String(text === null || text === undefined ? '' : text);
  const out = { format: 'unknown', title: '', items: [] };
  if (!s.trim()) return out;

  if (/^\s*\{/.test(s)) {
    try {
      const j = JSON.parse(s);
      if (j && Array.isArray(j.items)) {
        out.format = 'json';
        out.title = norm(unesc(String(j.title || '')));
        j.items.slice(0, STATE_CAP).forEach(function (it) {
          const link = String(it.url || it.external_url || it.id || '').trim();
          const title = norm(unesc(String(it.title || it.content_text || '')));
          const ts = parseDate(it.date_published || it.date_modified || '');
          out.items.push({
            key: itemKey(link || title),
            title: title,
            link: link,
            ts: ts,
            summary: stripTags(String(it.summary || it.content_text || '')).slice(0, 400)
          });
        });
        return out;
      }
    } catch (e) {
      /* 不是 JSON，落到 XML 分支 */
    }
  }

  const hasAtom = /<entry[\s>]/i.test(s);
  const hasRss = /<item[\s>]/i.test(s);
  out.format = hasAtom ? 'atom' : (hasRss ? 'rss' : 'unknown');

  const feedHead = /<feed[\s>][\s\S]*?<\/feed>/i.exec(s) || /<rss[\s>][\s\S]*?<\/rss>/i.exec(s) || /<channel[\s>][\s\S]*?<\/channel>/i.exec(s);
  if (feedHead) {
    const t = tag(feedHead[0], 'title');
    out.title = stripTags(t);
  }

  const blockRe = hasAtom ? /<entry[\s>][\s\S]*?<\/entry>/gi : /<item[\s>][\s\S]*?<\/item>/gi;
  const blocks = s.match(blockRe) || [];

  blocks.slice(0, STATE_CAP).forEach(function (b) {
    let link = '';
    let title = '';
    let ts = null;
    let summary = '';
    if (hasAtom) {
      link = atomLink(b);
      title = stripTags(tag(b, 'title'));
      ts = parseDate(tag(b, 'updated') || tag(b, 'published'));
      summary = stripTags(tag(b, 'summary') || tag(b, 'content')).slice(0, 400);
      if (!link) link = stripTags(tag(b, 'id'));
    } else {
      link = stripTags(tag(b, 'link'));
      if (!link) link = unesc(String(attr(b, 'rdf:about') || attr(b, 'about') || '')).trim();
      title = stripTags(tag(b, 'title'));
      ts = parseDate(tag(b, 'pubDate') || tag(b, 'date') || tag(b, 'dc:date'));
      summary = stripTags(tag(b, 'description')).slice(0, 400);
      if (!link) link = stripTags(tag(b, 'guid'));
    }
    const ident = link || title || sha1(b);
    out.items.push({
      key: itemKey(ident),
      title: title,
      link: link,
      ts: ts,
      summary: summary
    });
  });

  return out;
}

// ---------- HTTP ----------

function condHeaders(prev) {
  const h = {};
  if (!prev) return h;
  if (prev.etag) h['if-none-match'] = String(prev.etag);
  if (prev.lastModified) h['if-modified-since'] = String(prev.lastModified);
  return h;
}

function fetchOnce(url, o, headers) {
  return new Promise(function (resolve) {
    let u;
    try {
      u = new URL(url);
    } catch (e) {
      resolve({ ok: false, errOp: 'BAD_URL', error: String(e && e.message ? e.message : e), ms: 0 });
      return;
    }
    const mod = u.protocol === 'http:' ? http : https;
    const t0 = Date.now();
    let settled = false;
    function done(r) {
      if (settled) return;
      settled = true;
      if (r.ms === undefined) r.ms = Date.now() - t0;
      resolve(r);
    }
    const req = mod.request({
      protocol: u.protocol,
      hostname: u.hostname,
      port: u.port || undefined,
      path: u.pathname + u.search,
      method: 'GET',
      headers: Object.assign({
        'user-agent': UA,
        accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml, application/feed+json, application/json, */*',
        'accept-encoding': 'identity'
      }, headers || {}),
      timeout: o.timeoutMs
    }, function (res) {
      const status = res.statusCode || 0;
      const etag = res.headers.etag || null;
      const lm = res.headers['last-modified'] || null;

      if (status === 304) {
        res.resume();
        done({ ok: true, status: 304, notModified: true, etag: etag, lastModified: lm, items: [] });
        return;
      }
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        let nxt = '';
        try {
          nxt = new URL(res.headers.location, u).toString();
        } catch (e) {
          done({ ok: false, status: status, errOp: 'BAD_REDIRECT', error: 'bad location' });
          return;
        }
        done({ ok: false, status: status, redirect: nxt, etag: etag, lastModified: lm, ms: 0 });
        return;
      }

      const chunks = [];
      let size = 0;
      let tooBig = false;
      res.on('data', function (c) {
        size += c.length;
        if (size > MAX_BYTES) {
          tooBig = true;
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      res.on('end', function () {
        if (tooBig) {
          done({ ok: false, status: status, errOp: 'TOO_LARGE', error: 'response exceeds ' + MAX_BYTES + ' bytes' });
          return;
        }
        done({
          ok: status >= 200 && status < 300,
          status: status,
          etag: etag,
          lastModified: lm,
          text: Buffer.concat(chunks).toString('utf8'),
          bytes: size
        });
      });
      res.on('error', function (e) {
        done({ ok: false, status: status, errOp: 'NETWORK', error: String(e && e.message ? e.message : e) });
      });
    });

    req.on('timeout', function () {
      req.destroy(new Error('timeout'));
    });
    req.on('error', function (e) {
      const code = String((e && e.code) || '');
      let errOp = 'NETWORK';
      if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'EAI_NODATA') errOp = 'DNS';
      else if (code === 'CERT_HAS_EXPIRED' || code.indexOf('CERT_') === 0 || code.indexOf('ERR_TLS') === 0 || code === 'DEPTH_ZERO_SELF_SIGNED_CERT') errOp = 'TLS';
      else if (String((e && e.message) || '') === 'timeout') errOp = 'TIMEOUT';
      done({ ok: false, errOp: errOp, errCode: code || null, error: String((e && e.message) || e) });
    });
    req.end();
  });
}

async function fetchFeed(url, o) {
  const t0 = Date.now();
  const now = Date.now();
  let cur = url;
  let hops = 0;
  let attempt = 0;
  let last = null;

  while (attempt <= o.maxRetries) {
    if (o.deadline && Date.now() >= o.deadline) {
      return {
        ok: false, url: url, errOp: 'BUDGET', status: null,
        error: 'total budget exhausted before fetch', ms: Date.now() - t0, hops: hops
      };
    }
    let to = o.timeoutMs;
    if (o.deadline) {
      const left = o.deadline - Date.now();
      to = Math.max(1500, Math.min(o.timeoutMs, left));
    }
    last = await fetchOnce(cur, { timeoutMs: to }, o.headers);

    if (last.redirect) {
      hops += 1;
      if (hops > 5) {
        return { ok: false, url: url, errOp: 'TOO_MANY_REDIRECTS', error: 'more than 5 redirects', ms: Date.now() - t0, hops: hops };
      }
      cur = last.redirect;
      continue;
    }

    if (last.ok || last.notModified) break;

    if (last.status === 429 || last.status === 503) {
      const wait = parseRetryAfter(last.retryAfter, now + (Date.now() - t0));
      if (wait > 0) await sleep(Math.min(wait, 4000));
    }

    attempt += 1;
    if (attempt <= o.maxRetries) await sleep(300 * attempt);
  }

  const base = {
    url: url,
    finalUrl: cur,
    hops: hops,
    status: last ? (last.status === undefined ? null : last.status) : null,
    etag: last ? last.etag || null : null,
    lastModified: last ? last.lastModified || null : null,
    bytes: last ? (last.bytes || 0) : 0,
    ms: Date.now() - t0
  };

  if (last && last.notModified) {
    return Object.assign(base, { ok: true, notModified: true, items: [] });
  }
  if (!last || !last.ok) {
    return Object.assign(base, {
      ok: false,
      errOp: (last && last.errOp) || 'HTTP_' + (last ? last.status : 'ERR'),
      error: (last && last.error) || ('status ' + (last ? last.status : 0)),
      items: []
    });
  }

  const parsed = parseFeed(last.text || '');
  return Object.assign(base, {
    ok: true,
    notModified: false,
    format: parsed.format,
    title: parsed.title,
    items: parsed.items,
    itemsSeen: parsed.items.length
  });
}

// ---------- 差分 ----------

function hashesOf(items) {
  const out = {};
  (items || []).forEach(function (it) {
    out[it.key] = sha1(it.title + '\u0001' + it.link + '\u0001' + it.summary);
  });
  return out;
}

function linksOf(items) {
  const out = {};
  (items || []).forEach(function (it) {
    if (it.link) out[it.key] = it.link;
  });
  return out;
}

function detectChanges(prev, items) {
  const p = prev || {};
  const prevKeysObj = p.keys || {};
  const prevKeys = new Set(Object.keys(prevKeysObj));
  const prevHashes = p.hashes || {};
  const nextHashes = hashesOf(items);

  const fresh = [];
  const updated = [];
  const keep = new Set();

  (items || []).forEach(function (it) {
    keep.add(it.key);
    if (!prevKeys.has(it.key)) {
      fresh.push(it);
      return;
    }
    if (prevHashes[it.key] && nextHashes[it.key] && prevHashes[it.key] !== nextHashes[it.key]) {
      updated.push(it);
    }
  });

  const truncated = !!(p && p.truncated);
  const gone = [];
  if (!truncated) {
    prevKeys.forEach(function (k) {
      if (keep.has(k)) return;
      gone.push({ key: k, link: (p.links && p.links[k]) || '', title: '' });
    });
  }

  return { fresh: fresh, updated: updated, gone: gone, truncated: truncated };
}

function mergeHashes(prev, items) {
  const out = Object.assign({}, (prev && prev.hashes) || {});
  const nh = hashesOf(items);
  Object.keys(nh).forEach(function (k) { out[k] = nh[k]; });
  return out;
}

function withinWindow(ts, cut) {
  if (!cut) return true;
  if (ts === null || ts === undefined) return true;
  return Number(ts) >= Number(cut);
}

function sortChanges(list) {
  return (list || []).slice().sort(function (a, b) {
    const ta = a.ts === null || a.ts === undefined ? -Infinity : Number(a.ts);
    const tb = b.ts === null || b.ts === undefined ? -Infinity : Number(b.ts);
    if (tb !== ta) return tb - ta;
    return String(a.title || '').localeCompare(String(b.title || ''));
  });
}

function buildDigest(tsIso, changes) {
  const lines = ['# Feed diff @ ' + String(tsIso)];
  const list = changes || [];
  if (!list.length) {
    lines.push('');
    lines.push('(no changes)');
    return lines.join('\n');
  }
  lines.push('');
  list.forEach(function (c) {
    const mark = c.mark || '+';
    const t = fmtUTC(c.ts);
    const head = '- `' + mark + '` **' + esc(c.title || '(untitled)') + '**' + (t ? ' · ' + t : '');
    lines.push(head);
    if (c.link) lines.push('  ' + c.link);
  });
  return lines.join('\n');
}

// ---------- 状态 ----------

function loadState(p) {
  try {
    const raw = fs.readFileSync(p, 'utf8');
    const j = JSON.parse(raw);
    if (j && typeof j === 'object') {
      if (!j.feeds || typeof j.feeds !== 'object') j.feeds = {};
      return j;
    }
  } catch (e) {
    /* 首次运行或状态损坏，用空态 */
  }
  return { version: 1, feeds: {} };
}

function saveState(p, st) {
  try {
    const dir = path.dirname(p);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const tmp = p + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(st), 'utf8');
    fs.renameSync(tmp, p);
    return true;
  } catch (e) {
    return false;
  }
}

// ---------- 自检 ----------

const CK = [];

function ck(name, fn) {
  CK.push([name, fn]);
}

function deepEq(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

ck('sha1_len', function () {
  const h = sha1('abc');
  return h.length === 40 && /^[0-9a-f]{40}$/.test(h);
});

ck('parseArg_plain_object', function () {
  const a = parseArg('{"url":"https://e/1"}');
  return a.url === 'https://e/1';
});

ck('parseArg_double_json', function () {
  const a = parseArg(JSON.stringify(JSON.stringify({ query: 'x' })));
  return a && a.query === 'x';
});

ck('parseArg_bare_url', function () {
  const a = parseArg('https://e/1');
  return a && a.query === 'https://e/1';
});

ck('parseArg_empty', function () {
  const a = parseArg('');
  return a && typeof a === 'object' && !Array.isArray(a);
});

ck('asList_string', function () {
  return deepEq(asList('a'), ['a']);
});

ck('asList_array', function () {
  return deepEq(asList(['a', ' b ', null]), ['a', 'b']);
});

ck('asList_null', function () {
  return deepEq(asList(null), []);
});

ck('clampInt_bounds', function () {
  return clampInt(5, 1, 1, 3) === 3 && clampInt(-1, 2, 1, 3) === 1 && clampInt('x', 7, 1, 9) === 7;
});

ck('parseDate_iso', function () {
  return parseDate('2026-11-13T16:35:03Z') === Date.UTC(2026, 10, 13, 16, 35, 3);
});

ck('parseDate_bad', function () {
  return parseDate('not-a-date') === null && parseDate('') === null;
});

ck('parseRetryAfter_seconds', function () {
  return parseRetryAfter('7', 0) === 7000;
});

ck('parseRetryAfter_date', function () {
  const now = Date.UTC(2026, 10, 13, 0, 0, 0);
  const r = parseRetryAfter('Fri, 13 Nov 2026 00:00:10 GMT', now);
  return r === 10000;
});

ck('fmtUTC_format', function () {
  return fmtUTC(Date.UTC(2026, 10, 13, 1, 0, 0)) === '2026-11-13T01:00:00Z';
});

ck('unesc_entities', function () {
  return unesc('&lt;a&gt; &amp; &#39;b&#39;') === "<a> & 'b'";
});

ck('stripTags_basic', function () {
  return stripTags('<p>Hello <b>world</b></p>') === 'Hello world';
});

ck('stripTags_cdata', function () {
  return stripTags('<![CDATA[<b>x</b>]]>') === 'x';
});

ck('norm_ws', function () {
  return norm('  a \n\t b  ') === 'a b';
});

ck('tag_basic', function () {
  return tag('<title>Hi</title>', 'title') === 'Hi';
});

ck('tag_missing', function () {
  return tag('<x/>', 'title') === '';
});

ck('attr_basic', function () {
  return attr('<link href="https://e/1" rel="alternate"/>', 'href') === 'https://e/1';
});

ck('atomLink_rel_alt', function () {
  const b = '<link rel="self" href="https://e/self"/><link rel="alternate" href="https://e/1"/>';
  return atomLink(b) === 'https://e/1';
});

ck('itemKey_stable', function () {
  return itemKey('https://e/1') === itemKey(' https://e/1 ');
});

ck('itemKey_diff', function () {
  return itemKey('https://e/1') !== itemKey('https://e/2');
});

ck('parseFeed_rss', function () {
  const x = '<rss><channel><title>T</title>'
    + '<item><title>A</title><link>https://e/1</link><pubDate>Fri, 13 Nov 2026 16:35:03 GMT</pubDate></item>'
    + '<item><title>B</title><link>https://e/2</link><guid>g2</guid></item>'
    + '</channel></rss>';
  const p = parseFeed(x);
  return p.format === 'rss'
    && p.items.length === 2
    && p.items[0].link === 'https://e/1'
    && p.items[0].ts === Date.UTC(2026, 10, 13, 16, 35, 3)
    && p.items[1].key === itemKey('https://e/2');
});

ck('parseFeed_atom', function () {
  const x = '<feed><title>F</title>'
    + '<entry><title>A</title><link rel="alternate" href="https://e/1"/><updated>2026-11-13T16:35:03Z</updated></entry>'
    + '</feed>';
  const p = parseFeed(x);
  return p.format === 'atom' && p.items.length === 1 && p.items[0].link === 'https://e/1';
});

ck('parseFeed_json', function () {
  const x = JSON.stringify({ version: 'https://jsonfeed.org/version/1', title: 'J', items: [{ id: '1', url: 'https://e/1', title: 'A', date_published: '2026-11-13T16:35:03Z' }] });
  const p = parseFeed(x);
  return p.format === 'json' && p.items.length === 1 && p.items[0].link === 'https://e/1';
});

ck('parseFeed_unknown', function () {
  const p = parseFeed('hello world');
  return p.format === 'unknown' && p.items.length === 0;
});

ck('condHeaders_etag', function () {
  const h = condHeaders({ etag: '"abc"' });
  return h['if-none-match'] === '"abc"';
});

ck('condHeaders_lm', function () {
  const h = condHeaders({ lastModified: 'Fri, 13 Nov 2026 00:00:00 GMT' });
  return h['if-modified-since'] === 'Fri, 13 Nov 2026 00:00:00 GMT';
});

ck('detectChanges_fresh', function () {
  const items = parseFeed('<rss><channel><item><title>A</title><link>https://e/1</link></item></channel></rss>').items;
  const d = detectChanges({ keys: {}, hashes: {}, links: {} }, items);
  return d.fresh.length === 1 && d.updated.length === 0 && d.gone.length === 0;
});

ck('detectChanges_gone', function () {
  const items = [];
  const d = detectChanges({ keys: { k1: 1 }, hashes: { k1: 'h' }, links: { k1: 'https://e/1' }, truncated: false }, items);
  return d.gone.length === 1 && d.gone[0].key === 'k1';
});

ck('detectChanges_truncated_no_gone', function () {
  const d = detectChanges({ keys: { k1: 1 }, hashes: { k1: 'h' }, links: {}, truncated: true }, []);
  return d.gone.length === 0 && d.truncated === true;
});

ck('withinWindow_cut', function () {
  return withinWindow(2000, 1000) === true && withinWindow(500, 1000) === false && withinWindow(null, 1000) === true;
});

ck('sortChanges_desc', function () {
  const s = sortChanges([{ ts: 1, title: 'a' }, { ts: 3, title: 'b' }, { ts: 2, title: 'c' }]);
  return s[0].ts === 3 && s[1].ts === 2 && s[2].ts === 1;
});

ck('buildDigest_marks', function () {
  const d = buildDigest('2026-11-13T00:00:00Z', [
    { mark: '+', title: 'A', link: 'https://e/1', ts: Date.UTC(2026, 10, 13, 1, 0, 0) },
    { mark: '~', title: 'B', link: 'https://e/2', ts: Date.UTC(2026, 10, 13, 2, 0, 0) }
  ]);
  // buildDigest 输出 Markdown 一级标题「# Feed diff @ ...」，旧断言用 indexOf('Feed diff @') === 0
  // 判断，实际恒为 1（# 占第 0 位），35 项自检里这一项永久失败。改为校验一级标题前缀 + 本用例标记。
  return d.indexOf('`+`') >= 0
    && d.indexOf('`~`') >= 0
    && d.indexOf('# Feed diff @') === 0
    && d.indexOf('https://e/1') > 0;
});

// pass 判定纯函数：无失败即通过；部分源失败但至少一源成功仍通过；只有「全部源都失败」才 false。
// 与旧内联表达式 `failed.length === 0 || okFeeds > 0` 逐位等价，抽出来只为让自检能覆盖。
function passPolicy(okFeeds, failedCount) {
  const ok = Number(okFeeds) || 0;
  const bad = Number(failedCount) || 0;
  return bad === 0 || ok > 0;
}

ck('pass_policy_mixed', function () {
  return passPolicy(1, 1) === true   // 部分失败但至少一源活着 → pass
    && passPolicy(0, 1) === false    // 全部源失败 → fail
    && passPolicy(0, 0) === true     // 全部 304 / 未变更 → pass
    && passPolicy(2, 0) === true;    // 全成功 → pass
});

function runChecks() {
  const failures = [];
  const detail = [];
  for (let i = 0; i < CK.length; i += 1) {
    const name = CK[i][0];
    const fn = CK[i][1];
    let ok = false;
    let err = null;
    try {
      ok = !!fn();
    } catch (e) {
      ok = false;
      err = String(e && e.message ? e.message : e);
    }
    if (!ok) failures.push(name);
    detail.push({ name: name, ok: ok, error: err });
  }
  return { total: CK.length, passed: CK.length - failures.length, failures: failures, detail: detail };
}

// ---------- 输出 ----------

function emit(o) {
  const out = Object.assign({}, o);
  out.schema = SCHEMA;
  if (out.ok === undefined) out.ok = true;
  process.stdout.write(JSON.stringify(out) + '\n');
}

// ---------- 离线夹具探针（localFixture）----------
// 起一个本地 HTTP 服务提供确定性的 RSS，走真实 fetch -> parseFeed -> detectChanges 全链路，
// 断言「基线 fresh / 内容变更 updated / 新增 fresh / 条件请求 304 / 条目消失 gone / 404 分类 / digest 可复现」。
// 目的：不依赖外网也能让基准探针验证到解析与差分逻辑，而不是只验证「能发一个 HTTP 请求」。

async function runLocalFixture(t0, selfCheck) {
  const http = require('node:http');
  const asserts = [];
  const steps = [];
  const A = function (name, cond, detail) {
    asserts.push({ name: name, ok: !!cond, detail: String(detail === undefined ? '' : detail).slice(0, 200) });
  };

  function rssXml(title, items) {
    return '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>' + esc(title) + '</title>'
      + items.map(function (it) {
        return '<item><title>' + esc(it.t) + '</title><link>' + esc(it.l) + '</link>'
          + '<description>' + esc(it.s || '') + '</description>'
          + '<pubDate>' + esc(it.d) + '</pubDate>'
          + '<guid isPermaLink="false">' + esc(it.l) + '</guid></item>';
      }).join('') + '</channel></rss>';
  }

  const V1 = rssXml('Fixture v1', [
    { t: 'Alpha', l: 'https://ex.test/a', s: 'first', d: 'Mon, 24 Nov 2026 10:00:00 GMT' },
    { t: 'Beta', l: 'https://ex.test/b', s: 'second', d: 'Mon, 24 Nov 2026 09:00:00 GMT' }
  ]);
  const V2 = rssXml('Fixture v2', [
    { t: 'Alpha', l: 'https://ex.test/a', s: 'first EDITED', d: 'Mon, 24 Nov 2026 11:30:00 GMT' },
    { t: 'Beta', l: 'https://ex.test/b', s: 'second', d: 'Mon, 24 Nov 2026 09:00:00 GMT' },
    { t: 'Gamma', l: 'https://ex.test/c', s: 'third', d: 'Mon, 24 Nov 2026 11:00:00 GMT' }
  ]);
  const V3 = rssXml('Fixture v3', [
    { t: 'Beta', l: 'https://ex.test/b', s: 'second', d: 'Mon, 24 Nov 2026 09:00:00 GMT' }
  ]);

  let curBody = V1;
  let hits = 0;
  function etagOf(body) { return '"' + sha1(body) + '"'; }

  const server = http.createServer(function (req, res) {
    hits += 1;
    if (req.url && req.url.indexOf('/notfound') === 0) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
      return;
    }
    const body = curBody;
    const et = etagOf(body);
    if (req.headers['if-none-match'] === et) {
      res.writeHead(304, { ETag: et });
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/rss+xml; charset=utf-8',
      ETag: et,
      'Last-Modified': 'Mon, 24 Nov 2026 12:00:00 GMT'
    });
    res.end(body);
  });

  await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
  const port = server.address().port;
  const url = 'http://127.0.0.1:' + port + '/feed.xml';
  const opts = function (headers) {
    return { timeoutMs: 4000, maxRetries: 0, headers: headers || {}, deadline: Date.now() + 20000 };
  };
  function keysOf(items) {
    const o = {};
    (items || []).forEach(function (it) { o[it.key] = 1; });
    return o;
  }

  try {
    // 1) 基线：空 prev，全部条目应为 fresh
    const r1 = await fetchFeed(url, opts({}));
    steps.push({ step: 'fetch_v1', ok: !!r1.ok, status: r1.status, format: r1.format, items: (r1.items || []).length, ms: r1.ms });
    A('r1_ok', r1.ok);
    A('r1_status_200', r1.status === 200, 'status=' + r1.status);
    A('r1_format_rss', r1.format === 'rss', 'format=' + r1.format);
    A('r1_items_2', (r1.items || []).length === 2, 'n=' + (r1.items || []).length);
    const d1 = detectChanges(null, r1.items || []);
    A('r1_all_fresh', d1.fresh.length === 2 && d1.updated.length === 0 && d1.gone.length === 0,
      'fresh=' + d1.fresh.length + ' updated=' + d1.updated.length + ' gone=' + d1.gone.length);

    const prev1 = {
      etag: r1.etag || null,
      lastModified: r1.lastModified || null,
      keys: keysOf(r1.items),
      hashes: hashesOf(r1.items || []),
      links: linksOf(r1.items || []),
      truncated: false
    };

    // 2) 内容变更：Alpha 描述改变 -> updated；新增 Gamma -> fresh；Beta 不动
    curBody = V2;
    const r2 = await fetchFeed(url, opts(condHeaders(prev1)));
    steps.push({ step: 'fetch_v2', ok: !!r2.ok, notModified: !!r2.notModified, items: (r2.items || []).length });
    A('r2_ok', r2.ok);
    A('r2_not_304', !r2.notModified, 'notModified=' + r2.notModified);
    A('r2_items_3', (r2.items || []).length === 3, 'n=' + (r2.items || []).length);
    const d2 = detectChanges(prev1, r2.items || []);
    A('r2_fresh_1', d2.fresh.length === 1, 'fresh=' + d2.fresh.length);
    A('r2_fresh_is_gamma', d2.fresh.length === 1 && /Gamma/.test(d2.fresh[0].title || ''), d2.fresh[0] && d2.fresh[0].title);
    A('r2_updated_1', d2.updated.length === 1, 'updated=' + d2.updated.length);
    A('r2_updated_is_alpha', d2.updated.length === 1 && /Alpha/.test(d2.updated[0].title || ''), d2.updated[0] && d2.updated[0].title);
    A('r2_gone_0', d2.gone.length === 0, 'gone=' + d2.gone.length);

    // 3) 同一内容再请求：ETag 命中 -> 304，items 必须为空且 notModified=true
    const prev2 = {
      etag: r2.etag || null,
      lastModified: r2.lastModified || null,
      keys: keysOf(r2.items),
      hashes: mergeHashes(prev1, r2.items || []),
      links: linksOf(r2.items || []),
      truncated: false
    };
    const r3 = await fetchFeed(url, opts(condHeaders(prev2)));
    steps.push({ step: 'fetch_v2_cond', ok: !!r3.ok, notModified: !!r3.notModified, status: r3.status });
    A('r3_ok', r3.ok);
    A('r3_304_detected', r3.notModified === true && r3.status === 304, 'status=' + r3.status + ' notModified=' + r3.notModified);
    A('r3_items_empty', (r3.items || []).length === 0, 'n=' + (r3.items || []).length);

    // 4) 条目消失：v3 只剩 Beta -> Alpha/Gamma 应进 gone
    curBody = V3;
    const r4 = await fetchFeed(url, opts({}));
    const d4 = detectChanges(prev2, r4.items || []);
    steps.push({ step: 'fetch_v3', ok: !!r4.ok, items: (r4.items || []).length, gone: d4.gone.length });
    A('r4_ok', r4.ok);
    A('r4_gone_2', r4.ok && d4.gone.length === 2, 'gone=' + d4.gone.length);

    // 5) 404 必须被分类成失败而不是成功空 feed
    const r5 = await fetchFeed('http://127.0.0.1:' + port + '/notfound.xml', opts({}));
    steps.push({ step: 'fetch_404', ok: !!r5.ok, errOp: r5.errOp || null, status: r5.status });
    A('r5_404_classified', r5.ok === false && r5.status === 404, 'status=' + r5.status + ' errOp=' + r5.errOp);

    // 6) digest 确定性（同输入同输出，且带 + 标记）
    const one = [{ mark: '+', feed: url, title: 'X', link: 'https://ex.test/x', ts: 1 }];
    const dgA = buildDigest('2026-11-24T00:00:00.000Z', one);
    const dgB = buildDigest('2026-11-24T00:00:00.000Z', one);
    A('digest_deterministic', dgA === dgB && /\+/.test(String(dgA || '')), 'len=' + String(dgA || '').length);

    // 7) 服务端确实被打了多次（证明探针走的是真 HTTP，不是本地虚构）
    A('server_hits', hits >= 4, 'hits=' + hits);

    // 8) 内建 selfCheck 独立全绿
    A('selfcheck_green', selfCheck.passed === selfCheck.total, selfCheck.passed + '/' + selfCheck.total);
  } finally {
    try { server.close(); } catch (e) { /* 关闭失败只影响端口释放，OS 会回收，不影响断言结论 */ }
  }

  const failures = asserts.filter(function (a) { return !a.ok; });
  return {
    schema: SCHEMA,
    ok: true,
    pass: failures.length === 0,
    errOp: null,
    ts: new Date().toISOString(),
    ms: Date.now() - t0,
    mode: 'localFixture',
    outsourced: false,
    asserts: asserts.length,
    failures: failures,
    steps: steps,
    selfCheck: { total: selfCheck.total, passed: selfCheck.passed }
  };
}

// ---------- 主流程 ----------

async function main() {
  const t0 = Date.now();
  const arg = parseArg(process.argv[2]);
  const selfCheck = runChecks();

  // 离线夹具探针：不依赖外网，覆盖 fetch -> parse -> detectChanges -> digest 全链路
  if (arg.localFixture === true || arg.selfTest === true) {
    emit(await runLocalFixture(t0, selfCheck));
    return;
  }

  const urls = (function () {
    let list = asList(arg.urls);
    if (!list.length) list = asList(arg.feeds);
    if (!list.length) list = asList(arg.url);
    if (!list.length) {
      const q = typeof arg.query === 'string' ? arg.query.trim() : '';
      if (/^https?:\/\//i.test(q)) list = [q];
    }
    return list.filter(function (u) { return /^https?:\/\//i.test(u); });
  })();

  if (!urls.length) {
    emit({
      ok: true,
      pass: false,
      errOp: 'no_input',
      ts: new Date().toISOString(),
      ms: Date.now() - t0,
      budget: null,
      counts: { feeds: 0, okFeeds: 0, failedFeeds: 0, notModified: 0, entriesSeen: 0 },
      feeds: [],
      failed: [],
      gone: [],
      changes: [],
      changesTotal: 0,
      truncated: false,
      digest: '',
      notes: ['usage: pass {"urls":["https://..."]} or {"url":"https://..."} or a bare http(s) URL'],
      selfCheck: selfCheck
    });
    return;
  }

  const timeoutMs = clampInt(arg.timeoutMs, 9000, 2000, 25000);
  const totalBudgetMs = clampInt(arg.totalBudgetMs, 20000, 5000, 45000);
  const maxRetries = clampInt(arg.maxRetries, 2, 0, 4);
  const maxKeysPerFeed = clampInt(arg.maxKeysPerFeed, STATE_CAP, 20, STATE_CAP);
  const sinceHours = clampInt(arg.sinceHours, 0, 0, 8760);
  const all = arg.all === true;
  const store = arg.store !== false && arg.dryRun !== true;

  const statePath = (function () {
    const p = typeof arg.statePath === 'string' && arg.statePath.trim() ? arg.statePath.trim() : 'feed-diff-state.json';
    return path.isAbsolute(p) ? p : path.join(ROOM, p);
  })();

  const st = loadState(statePath);
  const deadline = t0 + totalBudgetMs;
  const cut = sinceHours > 0 ? Date.now() - sinceHours * 3600 * 1000 : 0;

  const feeds = [];
  const failed = [];
  const goneAll = [];
  const changes = [];
  const notes = [];
  let entriesSeen = 0;
  let okFeeds = 0;
  let notModifiedCount = 0;
  let truncatedAny = false;

  for (let i = 0; i < urls.length; i += 1) {
    const url = urls[i];
    const prev = (st.feeds && st.feeds[url]) || null;
    const r = await fetchFeed(url, {
      timeoutMs: timeoutMs,
      maxRetries: maxRetries,
      headers: condHeaders(prev),
      deadline: deadline
    });

    if (!r.ok) {
      failed.push({
        url: url,
        errOp: r.errOp || 'ERR',
        status: r.status === undefined ? null : r.status,
        error: r.error || null,
        ms: r.ms,
        hops: r.hops || 0
      });
      continue;
    }

    okFeeds += 1;

    if (r.notModified) {
      notModifiedCount += 1;
      feeds.push({
        url: url,
        finalUrl: r.finalUrl,
        status: r.status,
        notModified: true,
        entries: 0,
        fresh: 0,
        updated: 0,
        gone: 0,
        ms: r.ms
      });
      continue;
    }

    const items = (r.items || []).slice(0, maxKeysPerFeed);
    const truncated = (r.items || []).length > items.length;
    if (truncated) truncatedAny = true;

    entriesSeen += items.length;

    const d = detectChanges(prev, items);

    const freshIn = d.fresh.filter(function (it) { return withinWindow(it.ts, cut); });
    const updatedIn = d.updated.filter(function (it) { return withinWindow(it.ts, cut); });

    freshIn.forEach(function (it) {
      changes.push({ mark: '+', feed: url, title: it.title, link: it.link, ts: it.ts, key: it.key });
    });
    updatedIn.forEach(function (it) {
      changes.push({ mark: '~', feed: url, title: it.title, link: it.link, ts: it.ts, key: it.key });
    });
    d.gone.forEach(function (g) {
      goneAll.push({ feed: url, key: g.key, link: g.link });
      changes.push({ mark: '-', feed: url, title: g.title || g.link || g.key, link: g.link, ts: null, key: g.key });
    });

    feeds.push({
      url: url,
      finalUrl: r.finalUrl,
      status: r.status,
      notModified: false,
      format: r.format,
      title: r.title,
      entries: items.length,
      fresh: freshIn.length,
      updated: updatedIn.length,
      gone: d.gone.length,
      truncated: truncated,
      ms: r.ms
    });

    if (store) {
      st.feeds[url] = {
        etag: r.etag || null,
        lastModified: r.lastModified || null,
        keys: (function () {
          const o = {};
          items.forEach(function (it) { o[it.key] = 1; });
          return o;
        })(),
        hashes: mergeHashes(prev, items),
        links: linksOf(items),
        truncated: truncated,
        lastSeen: Date.now()
      };
    }
  }

  if (store && okFeeds > 0) {
    st.version = 1;
    st.updatedAt = new Date().toISOString();
    if (!saveState(statePath, st)) notes.push('state_save_failed');
  }
  if (truncatedAny) notes.push('baseline_truncated_gone_suppressed');

  const sorted = sortChanges(changes);
  const shown = all ? sorted : sorted.slice(0, 50);
  if (!all && sorted.length > shown.length) {
    notes.push('changes_limited_' + shown.length + '_of_' + sorted.length);
  }

  const pass = passPolicy(okFeeds, failed.length);
  const digest = buildDigest(new Date().toISOString(), shown);

  emit({
    ok: true,
    pass: pass,
    errOp: null,
    ts: new Date().toISOString(),
    ms: Date.now() - t0,
    budget: { totalMs: totalBudgetMs, timeoutMs: timeoutMs, maxRetries: maxRetries, deadlineHit: Date.now() >= deadline },
    counts: {
      feeds: urls.length,
      okFeeds: okFeeds,
      failedFeeds: failed.length,
      notModified: notModifiedCount,
      entriesSeen: entriesSeen
    },
    feeds: feeds,
    failed: failed,
    gone: goneAll,
    changes: shown,
    changesTotal: sorted.length,
    truncated: truncatedAny,
    digest: digest,
    notes: notes,
    selfCheck: selfCheck
  });
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  asList: asList,
  clampInt: clampInt,
  parseDate: parseDate,
  parseRetryAfter: parseRetryAfter,
  norm: norm,
  unesc: unesc,
  stripTags: stripTags,
  tag: tag,
  attr: attr,
  atomLink: atomLink,
  itemKey: itemKey,
  parseFeed: parseFeed,
  condHeaders: condHeaders,
  detectChanges: detectChanges,
  mergeHashes: mergeHashes,
  hashesOf: hashesOf,
  linksOf: linksOf,
  withinWindow: withinWindow,
  sortChanges: sortChanges,
  buildDigest: buildDigest,
  fmtUTC: fmtUTC,
  sha1: sha1,
  loadState: loadState,
  saveState: saveState,
  runChecks: runChecks,
  main: main
};

if (require.main === module) {
  main().catch(function (e) {
    emit({
      ok: false,
      pass: false,
      errOp: 'exception',
      ts: new Date().toISOString(),
      ms: 0,
      budget: null,
      counts: { feeds: 0, okFeeds: 0, failedFeeds: 0, notModified: 0, entriesSeen: 0 },
      feeds: [],
      failed: [],
      gone: [],
      changes: [],
      changesTotal: 0,
      truncated: false,
      digest: '',
      notes: [String((e && e.message) || e)],
      selfCheck: { total: 0, passed: 0, failures: ['exception'], detail: [] }
    });
    process.exitCode = 0;
  });
}







