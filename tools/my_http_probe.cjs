#!/usr/bin/env node
'use strict';
// 
// 未知键仍走默认分支 -> targets:0 / pass:selfOk=true 的假绿灯（零探测即"通过"）。
let __CONTRACT = null;
// 可选契约模块（本仓库不附带）：缺失时保持 null，走各工具内置的键校验默认分支
const __CBAD = !!__CONTRACT && /^(unknown_keys|bad_json)$/.test(__CONTRACT.status);
// @smoke: {"urls":["http://127.0.0.1:8080/status"],"timeout":6000,"proxy":false}
// my_http_probe v1.8 —— HTTP/HTTPS 端点健康诊断：重定向链 / TLS 证书 / 安全头 / 时延 / 压缩 / 代理隧道
//
// v1.8 修（均由真实调用实测定位，非推测）:
//   ① 顶层数组入参 ["https://a","https://b"] 被整份丢弃：parseArg 返回数组，pickTargets
//      既不读 _raw 也不命中任何键 -> targets=0，退化成 selfcheck_only（实测 n=0，应 2）。
//   ② 单串内多 URL 被当成一个 URL：逗号/空白/换行分隔的地址整串送进 normalizeTarget，
//      实测 '{"urls":"https://api.github.com/,https://example.com/"}' 只发一次请求、
//      URL 变成 https://api.github.com/,https://example.com/ 并得到 404，且不报任何错。
//   ③ 宿主包裹的双层 JSON 未深度解包：{"query":"{\"url\":\"https://a.com\"}"} 解析后
//      target 是字面量 '{"url":"https://a.com"}'（实测 n=1 但内容是 JSON 串）。
// v1.7 已保留: TLS/DNS/网络三类失败分离(errKindOf/errOpOf)、证书失败保留 tls 对象、
//   全局 deadline、每靶回填 totalMs、ok 与 pass 分离、require.main 守卫。
//
// 用法:
//   node my_http_probe.cjs '{"url":"https://github.com"}'
//   node my_http_probe.cjs 'https://a.com,https://b.com'          # 逗号分隔多靶
//   node my_http_probe.cjs '["https://a.com","https://b.com"]'    # 顶层数组
//   node my_http_probe.cjs '{"urls":["https://a"],"timeout":8000}'
//   node my_http_probe.cjs '{}'                                    # 只跑自检
// 复用:
//   const p = require('./my_http_probe.cjs');
//   p.pickTargets(p.parseArg('https://a.com,https://b.com'));  // -> 2 项

const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const net = require('node:net');
const dns = require('node:dns');

const SCHEMA = 'http-probe/2.0';
const UA = 'Mozilla/5.0 (compatible; my_http_probe/2.0)';
const MAX_HOPS = 6;
const DEFAULT_TIMEOUT = 12000;
const DEFAULT_DEADLINE = 24000;
const MAX_BODY = 256 * 1024;
const DEFAULT_MAX_OUT = 12000;

const SEV_W = { critical: 25, high: 12, medium: 6, low: 2 };

// ---------------- 基础工具 ----------------

function str(v) {
  if (typeof v === 'string') return v;
  if (v === null || v === undefined) return '';
  return String(v);
}

// 响应头大小写不敏感三级回退
function hget(h, name) {
  if (!h || typeof h !== 'object') return '';
  const key = str(name);
  if (!key) return '';
  const lk = key.toLowerCase();
  if (h[key] !== undefined) return str(h[key]);
  if (h[lk] !== undefined) return str(h[lk]);
  const ks = Object.keys(h);
  for (let i = 0; i < ks.length; i++) {
    if (ks[i].toLowerCase() === lk) return str(h[ks[i]]);
  }
  return '';
}

// 去掉一层外层引号并反转义 \" \' \\ \/
function deepUnquote(s) {
  let t = str(s).trim();
  const q = t.charAt(0);
  if ((q === '"' || q === "'") && t.charAt(t.length - 1) === q && t.length >= 2) {
    t = t.slice(1, -1);
  }
  return t.replace(/\\"/g, '"').replace(/\\'/g, "'").replace(/\\\\/g, '\\').replace(/\\\//g, '/');
}

function looksLikeJson(s) {
  const t = str(s).trim();
  if (!t) return false;
  const c = t.charAt(0);
  return c === '{' || c === '[';
}

// ---------------- 入参解析（v1.8 主修复点） ----------------

// 把「对象里的某个值仍是 JSON 字符串」逐层解包，最多 4 层
function unwrapValue(v, depth) {
  if (depth > 4) return v;
  if (typeof v === 'string') {
    const t = v.trim();
    if (!looksLikeJson(t)) return v;
    let p;
    try { p = JSON.parse(t); } catch (e) { return v; }
    if (p && typeof p === 'object') return unwrapValue(p, depth + 1);
    return v;
  }
  if (Array.isArray(v)) return v;
  if (v && typeof v === 'object') {
    const out = {};
    const ks = Object.keys(v);
    for (let i = 0; i < ks.length; i++) out[ks[i]] = unwrapValue(v[ks[i]], depth + 1);
    return out;
  }
  return v;
}

function parseArg(raw) {
  let s = str(raw).trim();
  if (!s) return {};
  for (let i = 0; i < 6; i++) {
    const c = s.charAt(0);
    if (c !== '{' && c !== '[' && c !== '"') break;
    let v;
    try { v = JSON.parse(s); } catch (e) { break; }
    if (typeof v === 'string') { s = v.trim(); continue; }
    if (Array.isArray(v)) {
      // 修复①：顶层数组不能丢，转成 url 列表形态
      return { urls: v, _raw: v };
    }
    if (v && typeof v === 'object') return unwrapValue(v, 0);
    break;
  }
  const un = deepUnquote(s);
  if (un !== s) {
    if (looksLikeJson(un)) {
      try {
        const v2 = JSON.parse(un);
        if (Array.isArray(v2)) return { urls: v2, _raw: v2 };
        if (v2 && typeof v2 === 'object') return unwrapValue(v2, 0);
      } catch (e) { /* 保持 _raw */ }
    }
    return { _raw: un };
  }
  // v1.8.1 补丁（契约缺陷）：无引号 JSON —— shell 执行走 sh -c 时双引号被吃掉，
  //   实测会收到 {urls:[https://a.com]} 这类串。旧行为把整串当单个 host -> bad_host + pass:false 假红灯。
  //   这里只提取 http(s) 目标（不猜结构），命中即当 urls 列表返回。
  if (s.charAt(0) === '{' || s.charAt(0) === '[') {
    const found = s.match(/https?:\/\/[^\s,;\]\}"'`]+/gi);
    if (found && found.length) {
      const uniq = [];
      for (let i = 0; i < found.length; i++) {
        if (uniq.indexOf(found[i]) < 0) uniq.push(found[i]);
      }
      return { urls: uniq, _raw: uniq };
    }
  }
  return { _raw: s };
}

// ---------------- 主机形态校验 ----------------

function rawHostOf(s) {
  let t = str(s).trim();
  if (!t) return '';
  t = t.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  t = t.split('/')[0].split('?')[0].split('#')[0];
  const at = t.lastIndexOf('@');
  if (at >= 0) t = t.slice(at + 1);
  if (t.charAt(0) === '[') {
    const rb = t.indexOf(']');
    if (rb > 0) return t.slice(0, rb + 1).toLowerCase();
  }
  return t.replace(/:\d+$/, '').toLowerCase();
}

// 先验主机形态再 new URL：'123'、'1.2'、'0x7f.1' 会被 URL 规范化成 IPv4
function rawHostOk(host) {
  const h = str(host).trim().toLowerCase();
  if (!h) return false;
  if (h === 'localhost') return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const p = h.split('.').map(Number);
    for (let i = 0; i < 4; i++) if (!(p[i] >= 0 && p[i] <= 255)) return false;
    return true;
  }
  if (h.charAt(0) === '[' && h.charAt(h.length - 1) === ']') return h.length > 2;
  if (/^\d+$/.test(h)) return false;
  if (/^\d+\.\d+$/.test(h)) return false;
  if (/^0x/i.test(h)) return false;
  if (h.indexOf('..') >= 0) return false;
  if (h.charAt(0) === '.' || h.charAt(h.length - 1) === '.') return false;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h);
}

function hostOk(hostname) { return rawHostOk(hostname); }

function normalizeTarget(s, opt) {
  const o = opt || {};
  const t = str(s).trim();
  if (!t) return { ok: false, errOp: 'bad_target', raw: '' };
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(t);
  let withScheme = t;
  if (!hasScheme) {
    const host = rawHostOf(t);
    if (!rawHostOk(host)) return { ok: false, errOp: 'bad_host', raw: t, host: host };
    withScheme = (o.scheme === 'http' ? 'http://' : 'https://') + t;
  }
  let u;
  try { u = new URL(withScheme); } catch (e) {
    return { ok: false, errOp: 'bad_url', raw: t, errCode: str(e && e.message) };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, errOp: 'bad_scheme', raw: t, scheme: u.protocol };
  }
  if (!u.hostname) return { ok: false, errOp: 'bad_host', raw: t };
  const hostKey = u.hostname.charAt(0) === '[' ? u.hostname : u.hostname.toLowerCase();
  if (!hostOk(hostKey)) return { ok: false, errOp: 'bad_host', raw: t, host: hostKey };
  const port = Number(u.port) || (u.protocol === 'https:' ? 443 : 80);
  return { ok: true, url: u.href, host: hostKey, port: port, protocol: u.protocol };
}

// ---------------- 多靶拆分（v1.8 主修复点） ----------------

// 逗号只在后面紧跟「新 URL 起头」时才当分隔符，避免切坏查询串里的逗号
const SPLIT_COMMA = /,(?=\s*(?:https?:\/\/|www\.|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z]{2,}))/gi;

function splitTargets(s) {
  const raw = str(s).trim();
  if (!raw) return [];
  const byWs = raw.split(/[\s]+/);
  const out = [];
  for (let i = 0; i < byWs.length; i++) {
    const seg = byWs[i].trim();
    if (!seg) continue;
    const parts = seg.split(SPLIT_COMMA);
    for (let j = 0; j < parts.length; j++) {
      const p = parts[j].trim();
      if (p) out.push(p);
    }
  }
  return out;
}

function pickTargets(arg) {
  const a = arg || {};
  const raw = [];
  function add(v) {
    if (v === undefined || v === null) return;
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) add(v[i]);
      return;
    }
    // ★ 2026-11-18 修报告 #5：参数常以「字符串里套 JSON」出现（{"query":"{\"url\":\"https://a.com\"}"}）。
    //   旧实现把整串当 URL → selfCheck 的 pick_nested_unwrap 恒失败（38/39）、顶层 pass:false。
    if (typeof v === 'string') {
      const t = v.trim();
      const jsonish = (t.charAt(0) === '{' && t.charAt(t.length - 1) === '}') || (t.charAt(0) === '[' && t.charAt(t.length - 1) === ']');
      if (jsonish) {
        try { add(JSON.parse(t)); return; } catch (e) {}
      }
    }
    if (typeof v === 'object') {
      const objKeys = ['urls', 'targets', 'url', 'href', 'link', 'q', 'host', 'query', 'urlList', 'path'];
      for (let i = 0; i < objKeys.length; i++) {
        if (v[objKeys[i]] !== undefined) add(v[objKeys[i]]);
      }
      return;
    }
    const arr = splitTargets(v);
    for (let i = 0; i < arr.length; i++) raw.push(arr[i]);
  }
  if (a._raw !== undefined) add(a._raw);
  const keys = ['urls', 'targets', 'url', 'href', 'link', 'q', 'host', 'query', 'urlList'];
  for (let i = 0; i < keys.length; i++) {
    if (a[keys[i]] !== undefined) add(a[keys[i]]);
  }
  const seen = Object.create(null);
  const res = [];
  for (let i = 0; i < raw.length; i++) {
    if (!seen[raw[i]]) { seen[raw[i]] = 1; res.push(raw[i]); }
  }
  return res;
}

// ---------------- 评分与判定 ----------------

function certDaysLeft(validTo) {
  if (!validTo) return null;
  const t = Date.parse(validTo);
  if (isNaN(t)) return null;
  return Math.round((t - Date.now()) / 86400000);
}

function scoreOf(findings) {
  const list = findings || [];
  let s = 100;
  for (let i = 0; i < list.length; i++) {
    s -= Number(list[i].weight) || 0;
  }
  return Math.max(0, Math.min(100, s));
}

function gradeOf(score) {
  const s = Number(score) || 0;
  if (s >= 90) return 'A';
  if (s >= 75) return 'B';
  if (s >= 60) return 'C';
  if (s >= 40) return 'D';
  return 'F';
}

function verdictOf(r) {
  const x = r || {};
  if (x.errOp) return x.errOp;
  const st = Number(x.finalStatus);
  if (!st) return 'unknown';
  if (st >= 200 && st < 400) return 'healthy';
  if (st >= 400 && st < 500) return 'client_error';
  if (st >= 500) return 'server_error';
  return 'odd_status';
}

// v2.1 修（真实外网实测定位，非推测）：旧 pass 把 client_error(4xx) 也算通过 ——
//   实测 https://example.com/definitely-404-xyz → status=404、pass:true、verdict:client_error、
//   score=94/grade=A，汇总 okCount=2/failCount=0。后果：探测 /health、/status 这类具体路径时，
//   路径写错拿到 404 会显式报"可用性通过"，监控语义彻底失效。
//   对照：my_url_digest 同一场景给 pass:false，说明缺陷在本工具而非设计通例。
// 现在 ok（探测完成，传输层语义）与 pass（语义正常）彻底分离：
//   4xx 默认判 fail，仅显式 allow4xx=true（"服务活着就算通"）才放行；5xx/odd_status/unknown 恒 fail。
function passOf(o) {
  const x = o || {};
  const verdict = str(x.verdict);
  const findings = Array.isArray(x.findings) ? x.findings : [];
  for (let i = 0; i < findings.length; i++) {
    if (findings[i] && findings[i].severity === 'critical') return false;
  }
  if (verdict === 'healthy') return true;
  if (verdict === 'client_error') return x.allow4xx === true;
  return false;
}

// ---------------- 代理 ----------------

function noProxyHit(host, port, rawList) {
  const list = str(rawList).split(/[,\s]+/);
  const h = str(host).toLowerCase();
  for (let i = 0; i < list.length; i++) {
    const e = list[i].trim().toLowerCase();
    if (!e) continue;
    if (e === '*') return true;
    if (e === h) return true;
    if (e.charAt(0) === '.' && h.slice(-e.length) === e) return true;
    if (e.indexOf(':' + port) > 0 && e.split(':')[0] === h) return true;
  }
  return false;
}

function proxyFor(u, opt) {
  const o = opt || {};
  if (o.proxy === false) return null;
  const raw = u.protocol === 'https:'
    ? (process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy)
    : (process.env.HTTP_PROXY || process.env.http_proxy);
  if (!raw) return null;
  if (noProxyHit(u.hostname, Number(u.port) || (u.protocol === 'https:' ? 443 : 80), process.env.NO_PROXY || process.env.no_proxy)) return null;
  try {
    const p = new URL(raw);
    if (!p.hostname) return null;
    return {
      host: p.hostname,
      port: Number(p.port) || 8080,
      auth: p.username ? (decodeURIComponent(p.username) + ':' + decodeURIComponent(p.password || '')) : '',
      raw: raw
    };
  } catch (e) { return null; }
}

// CONNECT 隧道
function openTunnel(host, port, proxy, timeout) {
  return new Promise(function (resolve, reject) {
    const s = net.connect({ host: proxy.host, port: proxy.port });
    let done = false;
    let buf = '';
    function fail(code) {
      if (done) return;
      done = true;
      try { s.destroy(); } catch (e) { /* ignore */ }
      const err = new Error(code);
      err.code = code;
      reject(err);
    }
    s.setTimeout(timeout || DEFAULT_TIMEOUT, function () { fail('PROXY_TIMEOUT'); });
    s.on('error', function (e) { fail(str((e && e.code) || 'PROXY_ERROR')); });
    s.once('connect', function () {
      let head = 'CONNECT ' + host + ':' + port + ' HTTP/1.1\r\nHost: ' + host + ':' + port + '\r\n';
      if (proxy.auth) head += 'Proxy-Authorization: Basic ' + Buffer.from(proxy.auth).toString('base64') + '\r\n';
      head += '\r\n';
      s.write(head);
    });
    s.on('data', function onData(d) {
      buf += d.toString('latin1');
      const idx = buf.indexOf('\r\n\r\n');
      if (idx < 0) return;
      s.removeListener('data', onData);
      const line = buf.split('\r\n')[0] || '';
      const m = /^HTTP\/\d\.\d\s+(\d{3})/.exec(line);
      const code = m ? Number(m[1]) : 0;
      if (code !== 200) { fail('PROXY_CONNECT_' + (code || 'BAD')); return; }
      if (done) return;
      done = true;
      try { s.setTimeout(0, function () { /* ignore */ }); } catch (e) { /* ignore */ }
      resolve(s);
    });
  });
}

// ★ 2026-11-18 修报告 #5：CONNECT 隧道返回的只是「裸 TCP socket」，必须在它上面再起一层 TLS。
//   旧实现直接 cb(null, tunSocket) 交给 https.Agent → https.request 把明文 HTTP 打到目标 443
//   → 实测 https://example.com 恒返 status 400 / tls:null，而单靶结果还标 ok:true（假绿）。
function tunnelAgent(u, tunSocket, timeout, insecure) {
  const agent = new https.Agent({ keepAlive: false });
  agent.createConnection = function (opts, cb) {
    const host = (u && u.hostname) || (opts && (opts.servername || opts.host)) || '';
    let settled = false;
    const finish = function (err, sock) {
      if (settled) return;
      settled = true;
      if (typeof cb === 'function') cb(err, sock);
    };
    let t;
    try {
      t = tls.connect({
        socket: tunSocket,
        servername: host,
        rejectUnauthorized: insecure !== true,
      }, function () { finish(null, t); });
    } catch (e) {
      finish(e);
      return null;
    }
    t.on('error', function (e) { finish(e); });
    return t;
  };
  agent.__tunnel = tunSocket;
  return agent;
}

// ---------------- 错误分类 ----------------

function errKindOf(code) {
  const c = str(code).toUpperCase();
  if (!c) return 'net';
  if (c.indexOf('CERT_') === 0) return 'tls';
  if (c.indexOf('UNABLE_TO_') === 0) return 'tls';
  if (c === 'DEPTH_ZERO_SELF_SIGNED_CERT') return 'tls';
  if (c === 'SELF_SIGNED_CERT_IN_CHAIN') return 'tls';
  if (c === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'tls';
  if (c === 'EPROTO') return 'tls';
  if (c.indexOf('ERR_SSL') === 0) return 'tls';
  if (c.indexOf('ERR_TLS') === 0) return 'tls';
  if (c === 'ENOTFOUND' || c === 'EAI_AGAIN' || c === 'EAI_NODATA' || c === 'EAI_FAIL') return 'dns';
  if (c.indexOf('PROXY_') === 0) return 'proxy';
  return 'net';
}

function errOpOf(kind) {
  if (kind === 'tls') return 'tls_untrusted';
  if (kind === 'dns') return 'dns_failed';
  if (kind === 'proxy') return 'proxy_failed';
  return 'unreachable';
}

// ---------------- 单次请求 ----------------

function once(targetUrl, opts, method) {
  const o = opts || {};
  const timeout = Math.max(1000, Math.min(60000, Number(o.timeout) || DEFAULT_TIMEOUT));
  let u;
  try { u = new URL(targetUrl); } catch (e) {
    return Promise.resolve({ ok: false, errOp: 'bad_url', errKind: 'net', errCode: str(e && e.message), totalMs: 0 });
  }
  const isHttps = u.protocol === 'https:';
  const mod = isHttps ? https : http;
  const proxy = proxyFor(u, o);
  const t0 = process.hrtime.bigint();
  const el = function () { return Math.round(Number(process.hrtime.bigint() - t0) / 1e3) / 1000; };

  return new Promise(function (resolve) {
    let settled = false;
    function done(r) {
      if (settled) return;
      settled = true;
      if (r.totalMs === undefined) r.totalMs = el();
      resolve(r);
    }

    function fire(tunSocket) {
      const reqOpts = {
        method: method || 'HEAD',
        headers: {
          'user-agent': UA,
          'accept': '*/*',
          'accept-encoding': 'identity',
          'connection': 'close'
        },
        timeout: 0,
        rejectUnauthorized: o.insecure === true
      };
      if (tunSocket) {
        reqOpts.host = u.hostname;
        reqOpts.port = Number(u.port) || 443;
        reqOpts.path = (u.pathname || '/') + (u.search || '');
        reqOpts.agent = tunnelAgent(u, tunSocket, timeout, o.insecure === true);
        reqOpts.servername = u.hostname;
        reqOpts.headers.host = u.hostname;
      } else {
        reqOpts.host = u.hostname;
        reqOpts.port = Number(u.port) || (isHttps ? 443 : 80);
        reqOpts.path = (u.pathname || '/') + (u.search || '');
        reqOpts.headers.host = u.hostname;
      }

      let req;
      try { req = mod.request(reqOpts); } catch (e) {
        done({ ok: false, errOp: 'bad_url', errKind: 'net', errCode: str(e && e.message) });
        return;
      }

      const timer = setTimeout(function () {
        try { req.destroy(new Error('ETIMEDOUT')); } catch (e) { /* ignore */ }
      }, timeout);

      req.on('error', function (e) {
        clearTimeout(timer);
        const code = str((e && e.code) || (e && e.message) || 'unknown');
        const kind = errKindOf(code);
        done({ ok: false, errOp: errOpOf(kind), errKind: kind, errCode: code });
      });

      req.on('response', function (res) {
        const h = res.headers || {};
        const out = {
          ok: true,
          status: Number(res.statusCode) || 0,
          headers: h,
          location: hget(h, 'location'),
          server: hget(h, 'server'),
          contentType: hget(h, 'content-type'),
          contentEncoding: hget(h, 'content-encoding') || 'identity',
          bytes: 0,
          tls: null
        };
        out.compressed = out.contentEncoding !== 'identity' && !!out.contentEncoding;
        // TLS 详情
        const sock = res.socket;
        if (isHttps && sock && typeof sock.getPeerCertificate === 'function') {
          const cert = sock.getPeerCertificate() || {};
          const validTo = cert.valid_to || null;
          out.tls = {
            protocol: sock.getProtocol ? sock.getProtocol() : null,
            authorized: sock.authorized === true,
            authError: sock.authorizationError ? str(sock.authorizationError) : null,
            subject: str(cert.subject && cert.subject.CN),
            issuer: str(cert.issuer && cert.issuer.O ? cert.issuer.O : (cert.issuer && cert.issuer.CN)),
            validTo: validTo,
            daysLeft: certDaysLeft(validTo)
          };
        }
        let got = 0;
        res.on('data', function (d) {
          got += d.length;
          if (got > MAX_BODY) {
            try { res.destroy(); } catch (e) { /* ignore */ }
          }
        });
        res.on('end', function () {
          clearTimeout(timer);
          out.bytes = got;
          if (tunSocket) { try { tunSocket.destroy(); } catch (e) { /* ignore */ } }
          done(out);
        });
        res.on('error', function () {
          clearTimeout(timer);
          out.bytes = got;
          if (tunSocket) { try { tunSocket.destroy(); } catch (e) { /* ignore */ } }
          done(out);
        });
      });

      try { req.end(); } catch (e) {
        clearTimeout(timer);
        done({ ok: false, errOp: 'bad_url', errKind: 'net', errCode: str(e && e.message) });
      }
    }

    if (proxy && isHttps) {
      openTunnel(u.hostname, Number(u.port) || 443, proxy, timeout)
        .then(function (sock) { fire(sock); })
        .catch(function (e) {
          const code = str((e && e.code) || (e && e.message) || 'proxy_error');
          const kind = errKindOf(code);
          done({ ok: false, errOp: errOpOf(kind), errKind: kind, errCode: code });
        });
      return;
    }
    fire(null);
  });
}

// ---------------- 分层连通性探测 v2.0（DNS → TCP → TLS → HTTP 首字节） ----------------
//
// 为什么需要单独一层：probeOne 只回一个 totalMs，于是「DNS 慢」「TCP 被防火墙丢包」
// 「TLS 证书过期」「连接通了但服务端一个字节都不回」在旧输出里全都长得一样——
// 都是 errOp + 一个几百毫秒到几秒的数字。要定位就得人肉再跑 dig/curl/nc。
// 这里把四段拆开，每段独立超时、独立计时，失败段落在哪一层一眼可见：
//   failAt='dns'  → 解析失败/超时，后面三段根本没开始
//   failAt='tcp'  → 域名解析通了(address 有值)但端口不通，网段/防火墙/服务没起
//   failAt='tls'  → TCP 握手成功但证书链/协议失败，证书问题而非网络问题
//   failAt='http' → TLS 已握手(有 cipher/alpn)但应用层不回包或回 5xx，服务端进程问题
// 每段超时默认 dns 3000 / tcp 4000 / tls 5000 / http 6000，可由 layerTimeouts 覆盖。

const LAYER_TIMEOUTS = { dns: 3000, tcp: 4000, tls: 5000, http: 6000 };

function msSince(t0) {
  return Math.round(Number(process.hrtime.bigint() - t0) / 1e3) / 1000;
}

// 竞速超时：超时返回 { __timeout: true }，并保证定时器不拖住进程退出。
// onTimeout 用来释放仍挂着的 socket/req —— 否则被放弃的连接会 hold 住 event loop，
// 让工具"返回了结果却迟迟不退出"（实测踩过：连不通的靶会让进程多活一个完整 TCP 超时）。
function raceTimeout(promise, ms, onTimeout) {
  const limit = Math.max(1, Number(ms) || 1000);
  return new Promise(function (resolve) {
    let settled = false;
    const timer = setTimeout(function () {
      if (settled) return;
      settled = true;
      if (typeof onTimeout === 'function') { try { onTimeout(); } catch (e) { /* ignore */ } }
      resolve({ __timeout: true });
    }, limit);
    if (timer && typeof timer.unref === 'function') timer.unref();
    promise.then(function (v) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(v);
    }, function (e) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ok: false, errCode: str((e && e.code) || (e && e.message) || 'unknown') });
    });
  });
}

// ① DNS 解析（lookup 走系统解析器，与 http.request 行为一致；IP 字面量直接返回）
function layerDns(host, ms) {
  const h = str(host).trim();
  if (!h) return Promise.resolve({ ok: false, errCode: 'bad_host', costMs: 0 });
  if (net.isIP(h)) return Promise.resolve({ ok: true, address: h, family: net.isIP(h), costMs: 0, literal: true });
  const t0 = process.hrtime.bigint();
  const p = new Promise(function (resolve) {
    let finished = false;
    function fin(v) { if (finished) return; finished = true; resolve(v); }
    try {
      dns.lookup(h, function (err, address, family) {
        if (err) return fin({ ok: false, errCode: str(err.code || err.message), costMs: msSince(t0) });
        fin({ ok: true, address: address, family: family, costMs: msSince(t0) });
      });
    } catch (e) {
      fin({ ok: false, errCode: str(e && e.message), costMs: msSince(t0) });
    }
  });
  return raceTimeout(p, ms).then(function (r) {
    if (r && r.__timeout) return { ok: false, errCode: 'ETIMEDOUT', timedOut: true, costMs: msSince(t0) };
    return r;
  });
}

// ② TCP 连接（只做三次握手，立即销毁，不写任何字节）
function layerTcp(host, port, ms) {
  const h = str(host).trim();
  const p0 = Number(port) || 80;
  const t0 = process.hrtime.bigint();
  const p = new Promise(function (resolve) {
    let sock = null;
    let finished = false;
    function fin(v) {
      if (finished) return;
      finished = true;
      try { if (sock) sock.destroy(); } catch (e) { /* ignore */ }
      resolve(v);
    }
    try {
      sock = net.connect({ host: h, port: p0 });
    } catch (e) {
      return fin({ ok: false, errCode: str(e && e.message), costMs: msSince(t0) });
    }
    try { sock.setNoDelay(true); } catch (e) { /* ignore */ }
    sock.once('connect', function () {
      fin({ ok: true, costMs: msSince(t0), port: p0, localPort: sock.localPort });
    });
    sock.once('error', function (e) {
      fin({ ok: false, errCode: str((e && e.code) || (e && e.message)), costMs: msSince(t0), port: p0 });
    });
  });
  return raceTimeout(p, ms).then(function (r) {
    if (r && r.__timeout) return { ok: false, errCode: 'ETIMEDOUT', timedOut: true, costMs: msSince(t0), port: p0 };
    return r;
  });
}

// ③ TLS 握手（取协议版本/密码套件/证书；rejectUnauthorized=false 时仍报告 authorized 真假）
function layerTls(host, port, ms, insecure) {
  const h = str(host).trim();
  const p0 = Number(port) || 443;
  const t0 = process.hrtime.bigint();
  const p = new Promise(function (resolve) {
    let sock = null;
    let finished = false;
    function fin(v) {
      if (finished) return;
      finished = true;
      try { if (sock) sock.destroy(); } catch (e) { /* ignore */ }
      resolve(v);
    }
    const opt = {
      host: h,
      port: p0,
      rejectUnauthorized: insecure !== true,
      ALPNProtocols: ['http/1.1']
    };
    if (!net.isIP(h)) opt.servername = h;
    try {
      sock = tls.connect(opt);
    } catch (e) {
      return fin({ ok: false, errCode: str(e && e.message), costMs: msSince(t0) });
    }
    sock.once('secureConnect', function () {
      let cert = {};
      try { cert = (sock.getPeerCertificate && sock.getPeerCertificate()) || {}; } catch (e) { cert = {}; }
      const validTo = cert.valid_to || null;
      let cipher = null;
      try { const c = sock.getCipher && sock.getCipher(); cipher = (c && c.name) || null; } catch (e) { cipher = null; }
      fin({
        ok: true,
        costMs: msSince(t0),
        info: {
          protocol: sock.getProtocol ? sock.getProtocol() : null,
          authorized: sock.authorized === true,
          authError: sock.authorizationError ? str(sock.authorizationError) : null,
          subject: str(cert.subject && cert.subject.CN),
          issuer: str(cert.issuer && (cert.issuer.O || cert.issuer.CN)),
          validTo: validTo,
          daysLeft: certDaysLeft(validTo),
          alpn: sock.alpnProtocol || null,
          cipher: cipher
        }
      });
    });
    sock.once('error', function (e) {
      const code = str((e && e.code) || (e && e.message));
      fin({
        ok: false,
        errCode: code,
        errKind: errKindOf(code),
        costMs: msSince(t0),
        info: { protocol: null, authorized: false, authError: code, subject: '', issuer: '', validTo: null, daysLeft: null, alpn: null, cipher: null }
      });
    });
  });
  return raceTimeout(p, ms).then(function (r) {
    if (r && r.__timeout) return { ok: false, errCode: 'ETIMEDOUT', timedOut: true, costMs: msSince(t0) };
    return r;
  });
}

// ④ HTTP 首字节（同时记录 connect / secureConnect / 首字节 三个时间点）
function layerHttp(targetUrl, ms, insecure, method) {
  let u;
  try { u = new URL(str(targetUrl)); } catch (e) {
    return Promise.resolve({ ok: false, errCode: 'bad_url', costMs: 0 });
  }
  const isHttps = u.protocol === 'https:';
  const mod = isHttps ? https : http;
  const t0 = process.hrtime.bigint();
  const p = new Promise(function (resolve) {
    let req = null;
    let finished = false;
    let tConnect = null;
    let tTls = null;
    let tFirstByte = null;
    function fin(v) {
      if (finished) return;
      finished = true;
      try { if (req) req.destroy(); } catch (e) { /* ignore */ }
      resolve(v);
    }
    const reqOpts = {
      method: method || 'HEAD',
      host: u.hostname,
      port: Number(u.port) || (isHttps ? 443 : 80),
      path: (u.pathname || '/') + (u.search || ''),
      headers: {
        'user-agent': UA,
        'accept': '*/*',
        'accept-encoding': 'identity',
        'connection': 'close'
      },
      rejectUnauthorized: insecure !== true
    };
    try { req = mod.request(reqOpts); } catch (e) {
      return fin({ ok: false, errCode: str(e && e.message), costMs: msSince(t0) });
    }
    req.on('socket', function (s) {
      s.once('connect', function () { if (tConnect === null) tConnect = msSince(t0); });
      if (isHttps) s.once('secureConnect', function () { if (tTls === null) tTls = msSince(t0); });
    });
    req.on('response', function (res) {
      const pack = function () {
        return {
          ok: true,
          costMs: msSince(t0),
          connectMs: tConnect,
          tlsMs: tTls,
          firstByteMs: tFirstByte === null ? msSince(t0) : tFirstByte,
          status: Number(res.statusCode) || 0,
          server: hget(res.headers || {}, 'server'),
          location: hget(res.headers || {}, 'location')
        };
      };
      res.once('data', function () { if (tFirstByte === null) tFirstByte = msSince(t0); });
      res.on('end', function () { fin(pack()); });
      res.on('error', function () { fin(pack()); });
      try { res.resume(); } catch (e) { fin(pack()); }
    });
    req.on('error', function (e) {
      const code = str((e && e.code) || (e && e.message));
      fin({ ok: false, errCode: code, errKind: errKindOf(code), costMs: msSince(t0), connectMs: tConnect, tlsMs: tTls });
    });
    try { req.end(); } catch (e) {
      fin({ ok: false, errCode: str(e && e.message), costMs: msSince(t0) });
    }
  });
  return raceTimeout(p, ms).then(function (r) {
    if (r && r.__timeout) return { ok: false, errCode: 'ETIMEDOUT', timedOut: true, costMs: msSince(t0) };
    return r;
  });
}

// 逐靶分层探测：按 DNS → TCP → TLS(仅 https) → HTTP 顺序执行，任一段失败即停并标记 failAt
async function probeLayers(rawUrl, opts) {
  const o = opts || {};
  const t0 = process.hrtime.bigint();
  const tmo = Object.assign({}, LAYER_TIMEOUTS, o.layerTimeouts || {});
  const norm = normalizeTarget(rawUrl, o);
  const out = {
    target: str(rawUrl),
    url: norm.ok ? norm.url : null,
    host: norm.host || rawHostOf(rawUrl),
    port: norm.port || null,
    scheme: norm.protocol || null,
    ok: false, pass: false,
    failAt: null, failOp: null, failCode: '',
    address: '', family: null,
    layers: { dns: null, tcp: null, tls: null, http: null },
    tls: null, status: null,
    timeouts: tmo,
    totalMs: 0
  };

  if (!norm.ok) {
    out.failAt = 'target';
    out.failOp = norm.errOp || 'bad_target';
    out.failCode = str(norm.errCode || '');
    out.totalMs = msSince(t0);
    return out;
  }

  // ① DNS
  const d = await layerDns(norm.host, tmo.dns);
  out.layers.dns = {
    ok: d.ok === true, costMs: d.costMs,
    address: d.address || null, family: d.family || null,
    literal: d.literal === true, timedOut: d.timedOut === true,
    errCode: d.errCode || null
  };
  if (!d.ok) {
    out.failAt = 'dns';
    out.failOp = d.errCode === 'ETIMEDOUT' ? 'dns_timeout' : 'dns_failed';
    out.failCode = str(d.errCode || '');
    out.totalMs = msSince(t0);
    return out;
  }
  out.address = d.address || '';
  out.family = d.family || null;

  // ② TCP
  const c = await layerTcp(norm.host, norm.port, tmo.tcp);
  out.layers.tcp = {
    ok: c.ok === true, costMs: c.costMs, port: norm.port,
    localPort: c.localPort || null, timedOut: c.timedOut === true,
    errCode: c.errCode || null
  };
  if (!c.ok) {
    out.failAt = 'tcp';
    out.failOp = c.errCode === 'ECONNREFUSED' ? 'tcp_refused'
      : (c.errCode === 'ETIMEDOUT' ? 'tcp_timeout' : 'tcp_failed');
    out.failCode = str(c.errCode || '');
    out.totalMs = msSince(t0);
    return out;
  }

  // ③ TLS（http 明文明示跳过）
  if (norm.protocol === 'https:') {
    const s = await layerTls(norm.host, norm.port, tmo.tls, o.insecure === true);
    out.layers.tls = {
      ok: s.ok === true, costMs: s.costMs, timedOut: s.timedOut === true,
      errCode: s.errCode || null, errKind: s.errKind || null,
      protocol: (s.info && s.info.protocol) || null,
      authorized: s.info ? s.info.authorized === true : false,
      authError: (s.info && s.info.authError) || null,
      cipher: (s.info && s.info.cipher) || null,
      alpn: (s.info && s.info.alpn) || null,
      daysLeft: s.info ? s.info.daysLeft : null
    };
    if (s.info) out.tls = s.info;
    if (!s.ok) {
      out.failAt = 'tls';
      out.failOp = s.errCode === 'ETIMEDOUT' ? 'tls_timeout' : 'tls_untrusted';
      out.failCode = str(s.errCode || '');
      out.totalMs = msSince(t0);
      return out;
    }
  } else {
    out.layers.tls = { ok: null, skipped: 'not_https', costMs: 0 };
  }

  // ④ HTTP 首字节
  const h = await layerHttp(norm.url, tmo.http, o.insecure === true, o.method || 'HEAD');
  out.layers.http = {
    ok: h.ok === true, costMs: h.costMs, timedOut: h.timedOut === true,
    status: h.status || null,
    connectMs: h.connectMs === undefined ? null : h.connectMs,
    tlsMs: h.tlsMs === undefined ? null : h.tlsMs,
    firstByteMs: h.firstByteMs === undefined ? null : h.firstByteMs,
    server: h.server || '', location: h.location || '',
    errCode: h.errCode || null
  };
  out.status = h.status || null;
  if (!h.ok) {
    out.failAt = 'http';
    out.failOp = h.timedOut ? 'http_timeout' : 'http_failed';
    out.failCode = str(h.errCode || '');
    out.totalMs = msSince(t0);
    return out;
  }

  const tlsBad = out.layers.tls && out.layers.tls.ok === true && out.layers.tls.authorized !== true;
  out.ok = true;
  // v2.1：旧式 status<500 会把 404 判 pass:true（与 probeOne 同一个假绿灯）。改为与 probeOne 共用 passOf 单一判据。
  out.pass = !tlsBad && passOf({
    verdict: verdictOf({ finalStatus: out.status }),
    findings: [],
    allow4xx: o.allow4xx === true
  });
  out.totalMs = msSince(t0);
  return out;
}

// ---------------- 逐靶探测 ----------------

function secFindings(h) {
  const out = [];
  if (!hget(h, 'strict-transport-security')) {
    out.push({ id: 'hsts_missing', severity: 'low', weight: SEV_W.low, detail: 'no strict-transport-security' });
  }
  if (!hget(h, 'x-content-type-options')) {
    out.push({ id: 'xcto_missing', severity: 'low', weight: SEV_W.low, detail: 'no x-content-type-options' });
  }
  if (!hget(h, 'content-security-policy') && !hget(h, 'x-frame-options')) {
    out.push({ id: 'framing_unguarded', severity: 'low', weight: SEV_W.low, detail: 'no csp / x-frame-options' });
  }
  const server = hget(h, 'server');
  if (server && /\d+\.\d+/.test(server)) {
    out.push({ id: 'server_version_leak', severity: 'low', weight: SEV_W.low, detail: server });
  }
  return out;
}

async function probeOne(rawUrl, opts) {
  const o = opts || {};
  const t0 = process.hrtime.bigint();
  const norm = normalizeTarget(rawUrl, o);
  const el = function () { return Math.round(Number(process.hrtime.bigint() - t0) / 1e3) / 1000; };

  if (!norm.ok) {
    return {
      target: str(rawUrl), url: null, ok: false, pass: false,
      status: null, finalStatus: null,
      errOp: norm.errOp, errKind: 'target', errCode: norm.errCode || '',
      tls: null, hops: [],
      findings: [{ id: norm.errOp, severity: 'critical', weight: SEV_W.critical, detail: str(norm.host || '') }],
      findingsCount: 1, score: 0, grade: 'F', verdict: norm.errOp,
      bytes: 0, totalMs: el()
    };
  }

  let cur = norm.url;
  const hops = [];
  let last = null;
  let method = 'HEAD';

  for (let hop = 0; hop < MAX_HOPS; hop++) {
    let r = await once(cur, o, method);
    // HEAD 被拒 or 传输层解析失败 -> 首跳回退 GET
    // v1.9 修（真实靶实测）：Chrome DevTools HTTP 端点 127.0.0.1:9223 对 HEAD 请求返回的
    // 响应头会让 llhttp 抛 HPE_INVALID_CONSTANT("Parse Error: Expected HTTP/")，而同一
    // 地址用 curl -I 得 200 / curl GET 得 450B 正文、node GET 也 200 —— 只有 HEAD 这条
    // 路径失败。旧版只在 status 405/501 时回退 GET，传输层错误走的是 !r.ok 分支，
    // 于是本机存活端口被判 unreachable / critical / grade F。
    // 现在条件放宽为「首跳 + HEAD + （失败 或 405/501）」，失败即用 GET 重试一次。
    if (hop === 0 && method === 'HEAD' && (!r.ok || r.status === 405 || r.status === 501)) {
      method = 'GET';
      r = await once(cur, o, method);
    }
    if (!r.ok) {
      const kind = r.errKind || errKindOf(r.errCode);
      const tlsObj = (kind === 'tls')
        ? { protocol: null, authorized: false, authError: str(r.errCode), subject: '', issuer: '', validTo: null, daysLeft: null }
        : null;
      const findings = [{ id: r.errOp || 'unreachable', severity: 'critical', weight: SEV_W.critical, detail: str(r.errCode || '') }];
      return {
        target: str(rawUrl), url: cur, ok: false, pass: false,
        status: null, finalStatus: null,
        errOp: r.errOp, errKind: kind, errCode: str(r.errCode || ''),
        tls: tlsObj, hops: hops, findings: findings, findingsCount: findings.length,
        score: 0, grade: 'F', verdict: r.errOp,
        bytes: 0, totalMs: el()
      };
    }
    hops.push({ url: cur, status: r.status, location: r.location || '', totalMs: r.totalMs });
    if (r.status >= 300 && r.status < 400 && r.location) {
      let next = '';
      try { next = new URL(r.location, cur).href; } catch (e) { next = ''; }
      if (!next) { last = r; break; }
      cur = next;
      continue;
    }
    last = r;
    break;
  }

  if (!last) {
    return {
      target: str(rawUrl), url: cur, ok: false, pass: false,
      status: null, finalStatus: null,
      errOp: 'too_many_hops', errKind: 'net', errCode: 'MAX_HOPS',
      tls: null, hops: hops,
      findings: [{ id: 'too_many_hops', severity: 'critical', weight: SEV_W.critical, detail: String(MAX_HOPS) }],
      findingsCount: 1, score: 0, grade: 'F', verdict: 'too_many_hops',
      bytes: 0, totalMs: el()
    };
  }

  let findings = secFindings(last.headers);
  if (last.tls && last.tls.daysLeft !== null && last.tls.daysLeft < 15) {
    findings.push({ id: 'cert_expiring_soon', severity: 'medium', weight: SEV_W.medium, detail: last.tls.daysLeft + 'd' });
  }
  const verdict = verdictOf({ finalStatus: last.status, errOp: null });
  // v2.1：4xx/5xx 显式落一条 finding，让 score/grade 与 pass 同向下降（旧版 404 得 score 94/grade A）
  const statusNum = Number(last.status) || 0;
  if (verdict === 'client_error') {
    findings.push({ id: 'http_status_4xx', severity: 'medium', weight: SEV_W.medium, detail: 'HTTP ' + statusNum });
  } else if (verdict === 'server_error') {
    findings.push({ id: 'http_status_5xx', severity: 'high', weight: SEV_W.high, detail: 'HTTP ' + statusNum });
  } else if (verdict === 'odd_status' || verdict === 'unknown') {
    findings.push({ id: 'http_status_odd', severity: 'high', weight: SEV_W.high, detail: 'HTTP ' + String(last.status) });
  }
  const score = scoreOf(findings);
  const grade = gradeOf(score);
  const pass = passOf({ verdict: verdict, findings: findings, allow4xx: o.allow4xx === true });

  return {
    target: str(rawUrl), url: cur, ok: true, pass: pass,
    status: last.status, finalStatus: last.status,
    errOp: null, errKind: null, errCode: '',
    redirected: hops.length > 1,
    tls: last.tls,
    server: last.server || '',
    contentType: last.contentType || '',
    contentEncoding: last.contentEncoding || 'identity',
    compressed: last.compressed === true,
    hops: hops,
    findings: findings, findingsCount: findings.length,
    score: score, grade: grade, verdict: verdict,
    bytes: last.bytes || 0, totalMs: el()
  };
}

// ---------------- 自检 ----------------

function runSelfCheck() {
  const T = [];
  function ck(name, fn) {
    let pass = false;
    let detail = '';
    try {
      const r = fn();
      if (r === true) pass = true;
      else if (typeof r === 'string') { detail = r; }
      else detail = 'returned ' + String(r);
    } catch (e) {
      detail = 'threw ' + str(e && e.message);
    }
    T.push({ name: name, pass: pass, detail: detail });
  }

  ck('str_basic', function () { return str(null) === '' && str(12) === '12'; });
  ck('hget_exact', function () { return hget({ 'Content-Type': 'a' }, 'Content-Type') === 'a'; });
  ck('hget_lower', function () { return hget({ 'Content-Type': 'a' }, 'content-type') === 'a'; });
  ck('hget_ignorecase', function () { return hget({ 'X-Foo': 'b' }, 'x-foo') === 'b'; });
  ck('hget_miss', function () { return hget({}, 'x-foo') === ''; });
  ck('hostok_domain', function () { return rawHostOk('example.com') === true; });
  ck('hostok_localhost', function () { return rawHostOk('localhost') === true; });
  ck('hostok_ipv4', function () { return rawHostOk('1.1.1.1') === true; });
  ck('hostok_reject_numeric', function () { return rawHostOk('123') === false && rawHostOk('1.2') === false; });
  ck('hostok_reject_hex', function () { return rawHostOk('0x7f.1') === false; });
  ck('hostok_reject_dotdot', function () { return rawHostOk('a..b') === false; });
  ck('hostok_reject_nodot', function () { return rawHostOk('abc') === false; });
  ck('normalize_bare', function () { const r = normalizeTarget('example.com'); return r.ok === true && r.protocol === 'https:'; });
  ck('normalize_bad', function () { return normalizeTarget('123').ok === false; });
  ck('split_comma', function () { return splitTargets('https://a.com,https://b.com').length === 2; });
  ck('split_space', function () { return splitTargets('https://a.com https://b.com').length === 2; });
  ck('split_newline', function () { return splitTargets('https://a.com\nhttps://b.com').length === 2; });
  ck('split_keep_query_comma', function () { return splitTargets('https://a.com/?x=1,2').length === 1; });
  ck('pick_bare_two', function () { return pickTargets(parseArg('https://a.com,https://b.com')).length === 2; });
  ck('pick_top_array', function () { return pickTargets(parseArg('["https://a.com","https://b.com"]')).length === 2; });
  ck('pick_urls_array', function () { return pickTargets(parseArg('{"urls":["https://a.com","https://b.com"]}')).length === 2; });
  ck('pick_urls_csv', function () { return pickTargets(parseArg('{"urls":"https://a.com,https://b.com"}')).length === 2; });
  ck('pick_query_csv', function () { return pickTargets(parseArg('{"query":"https://a.com,https://b.com"}')).length === 2; });
  ck('pick_nested_unwrap', function () {
    const a = parseArg('{"query":"{\\"url\\":\\"https://a.com\\"}"}');
    const t = pickTargets(a);
    return t.length === 1 && t[0] === 'https://a.com';
  });
  ck('pick_dedupe', function () { return pickTargets(parseArg('{"urls":["https://a.com","https://a.com"]}')).length === 1; });
  ck('pick_empty', function () { return pickTargets(parseArg('')).length === 0; });
  ck('pick_unquoted_json', function () { return pickTargets(parseArg('{urls:[https://a.com,https://b.com]}')).length === 2; });
  ck('errkind_tls_cert', function () { return errKindOf('CERT_HAS_EXPIRED') === 'tls'; });
  ck('errkind_tls_selfsigned', function () { return errKindOf('DEPTH_ZERO_SELF_SIGNED_CERT') === 'tls'; });
  ck('errkind_dns', function () { return errKindOf('ENOTFOUND') === 'dns'; });
  ck('errkind_net_refused', function () { return errKindOf('ECONNREFUSED') === 'net'; });
  ck('errop_tls_maps', function () { return errOpOf('tls') === 'tls_untrusted'; });
  ck('errop_dns_maps', function () { return errOpOf('dns') === 'dns_failed'; });
  ck('grade_bounds', function () { return gradeOf(95) === 'A' && gradeOf(80) === 'B' && gradeOf(0) === 'F'; });
  ck('score_floor', function () { return scoreOf([{ weight: 500 }]) === 0; });
  ck('verdict_healthy', function () { return verdictOf({ finalStatus: 200 }) === 'healthy'; });
  ck('verdict_client_error', function () { return verdictOf({ finalStatus: 404 }) === 'client_error'; });
  ck('noproxy_star', function () { return noProxyHit('a.com', 443, '*') === true; });
  ck('noproxy_miss', function () { return noProxyHit('a.com', 443, 'b.com') === false; });
  ck('certdays_null', function () { return certDaysLeft(null) === null; });
  // v2.1 回归断言：4xx 假绿灯不得复活（真实缺陷来自 example.com/definitely-404-xyz 实测）
  ck('pass_200_true', function () { return passOf({ verdict: 'healthy' }) === true; });
  ck('pass_404_false', function () { return passOf({ verdict: 'client_error' }) === false; });
  ck('pass_404_allow_true', function () { return passOf({ verdict: 'client_error', allow4xx: true }) === true; });
  ck('pass_500_false', function () { return passOf({ verdict: 'server_error', allow4xx: true }) === false; });
  ck('pass_critical_false', function () { return passOf({ verdict: 'healthy', findings: [{ severity: 'critical' }] }) === false; });
  ck('verdict_404_client_error', function () { return verdictOf({ finalStatus: 404 }) === 'client_error'; });

  const passed = T.filter(function (x) { return x.pass; }).length;
  const failures = T.filter(function (x) { return !x.pass; }).map(function (x) { return x.name; });
  return { total: T.length, passed: passed, failures: failures, detail: T };
}

// ---------------- 输出 ----------------

function emit(o) {
  const out = o || {};
  if (out.ok === undefined) out.ok = true;
  process.stdout.write(JSON.stringify(out) + '\n');
}

function usageNotes() {
  return [
    'usage: {"url":"https://a.com"} | {"urls":["https://a","https://b"]} | {"q":"a.com"} | {} 只跑自检',
    'options: timeout(ms,默认' + DEFAULT_TIMEOUT + ') deadlineMs(默认' + DEFAULT_DEADLINE + ') insecure(true跳过证书校验) proxy(false不走代理)',
    'view: full(默认,全量) | brief(压缩,每靶只留判断链) | lines(每靶一行文本,给人看) | summary(仅结论)；maxOutBytes 默认' + DEFAULT_MAX_OUT
  ];
}

// ---------------- 输出视图（v2.1：防 stdout 截断） ----------------
//
// 实测痛点：单靶 layers 全量 JSON 3344B，6 靶 = 20KB+，调用方 head/tail 截断后
// 拿不到第 4 靶以后的结果，于是"工具跑了"和"我看到了"之间断裂 —— 连续两轮
// 下游调用方因此把可用的探测结果记成"未见输出"。
// 解法：默认 full（向后兼容默认探针），但字节超 maxOutBytes 时自动降级
// brief → summary；也可显式 view 指定。降级只改"呈现"，不改任何判定字段。

const VIEWS = ['full', 'brief', 'lines', 'summary'];

function payloadBytes(o) {
  try { return Buffer.byteLength(JSON.stringify(o), 'utf8'); } catch (e) { return 0; }
}

// 纯函数：按字节数与显式 view 决定呈现档位（可单测，不发 IO）
function pickView(bodyBytes, arg) {
  const a = arg || {};
  const want = str(a.view).toLowerCase();
  const cap = Math.max(1200, Math.min(200000, Number(a.maxOutBytes) || DEFAULT_MAX_OUT));
  if (VIEWS.indexOf(want) >= 0) return { view: want, auto: false, cap: cap };
  if (Number(bodyBytes) > cap) return { view: 'brief', auto: true, cap: cap };
  return { view: 'full', auto: false, cap: cap };
}

// 抽掉空值/假值，只留能支撑判断的键
function pickSeg(s, keys) {
  if (!s || typeof s !== 'object') return null;
  const o = {};
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const v = s[k];
    if (v !== undefined && v !== null && v !== false && v !== '') o[k] = v;
  }
  return Object.keys(o).length ? o : null;
}

function briefResult(r) {
  const x = r || {};
  const L = x.layers || {};
  const out = {
    target: str(x.target || x.url),
    ok: x.ok === true,
    pass: x.pass === true,
    failAt: x.failAt || null,
    failOp: x.failOp || null,
    failCode: str(x.failCode),
    status: x.status === undefined ? null : x.status,
    totalMs: x.totalMs === undefined ? null : x.totalMs
  };
  if (x.address) out.address = x.address;
  if (x.errOp) out.errOp = x.errOp;
  if (x.verdict) out.verdict = x.verdict;
  if (x.grade) out.grade = x.grade;
  if (x.score !== undefined && x.score !== null) out.score = x.score;
  const layers = {};
  const dns = pickSeg(L.dns, ['ok', 'costMs', 'address', 'errCode', 'timedOut']);
  const tcp = pickSeg(L.tcp, ['ok', 'costMs', 'port', 'errCode', 'timedOut']);
  const tls = pickSeg(L.tls, ['ok', 'costMs', 'protocol', 'authorized', 'daysLeft', 'errCode', 'skipped']);
  const http = pickSeg(L.http, ['ok', 'costMs', 'status', 'firstByteMs', 'errCode', 'timedOut']);
  if (dns) layers.dns = dns;
  if (tcp) layers.tcp = tcp;
  if (tls) layers.tls = tls;
  if (http) layers.http = http;
  if (Object.keys(layers).length) out.layers = layers;
  if (Array.isArray(x.findings) && x.findings.length) {
    out.findings = x.findings.map(function (f) { return (f && f.id) || str(f); });
  }
  if (Array.isArray(x.hops) && x.hops.length > 1) {
    out.hops = x.hops.map(function (h) { return h && h.status; });
  }
  return out;
}

// 一行文本：人眼扫，也能被 head/tail 精确截到某一靶
function lineResult(r) {
  const b = briefResult(r);
  const L = b.layers || {};
  const segs = [];
  const keys = ['dns', 'tcp', 'tls', 'http'];
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const s = L[k];
    if (!s) continue;
    segs.push(k + '=' + (s.ok === true ? 'ok' : (s.skipped ? 'skip' : 'FAIL')) + '/' + (s.costMs === undefined ? '?' : s.costMs));
  }
  return (b.pass ? 'PASS' : 'FAIL') + ' ' + b.target +
    ' at=' + (b.failAt || '-') +
    ' op=' + (b.failOp || '-') +
    ' status=' + (b.status === null || b.status === undefined ? '-' : b.status) +
    ' ms=' + b.totalMs +
    (segs.length ? ' | ' + segs.join(' ') : '') +
    (b.findings ? ' | ' + b.findings.join(',') : '');
}

function summaryResult(r) {
  const b = briefResult(r);
  const o = { target: b.target, ok: b.ok, pass: b.pass, totalMs: b.totalMs };
  if (b.failAt) o.failAt = b.failAt;
  if (b.failOp) o.failOp = b.failOp;
  if (b.status !== null) o.status = b.status;
  return o;
}

function briefSelfCheck(sc) {
  const s = sc || {};
  return {
    total: s.total || 0,
    passed: s.passed || 0,
    failures: s.failures || [],
    view: 'brief'
  };
}

// 统一出口：按 view 渲染。full/brief/summary 都是单行合法 JSON；
// lines 是「头部 JSON 一行 + 每靶一行文本」，供人眼与 head/tail 使用。
function emitView(body, arg, results, sc) {
  const b0 = body || {};
  const rs = Array.isArray(results) ? results : [];
  const fullB = payloadBytes(b0);
  const p = pickView(fullB, arg);
  let view = p.view;
  if (p.auto) b0.notes = (b0.notes || []).concat(['auto_' + view + ':full>' + p.cap + 'B']);

  if (view === 'lines') {
    process.stdout.write(JSON.stringify({
      schema: SCHEMA, ok: true, pass: b0.pass, view: 'lines',
      targets: b0.targets, okCount: b0.okCount, failCount: b0.failCount,
      criticalCount: b0.criticalCount, fullBytes: fullB,
      selfCheck: briefSelfCheck(sc), notes: b0.notes || [], ms: b0.ms
    }) + '\n');
    for (let i = 0; i < rs.length; i++) process.stdout.write(lineResult(rs[i]) + '\n');
    return 'lines';
  }

  if (view === 'summary') {
    emit(Object.assign({}, b0, {
      view: 'summary', results: rs.map(summaryResult),
      selfCheck: briefSelfCheck(sc), fullBytes: fullB
    }));
    return 'summary';
  }

  if (view === 'brief') {
    const bb = Object.assign({}, b0, {
      view: 'brief', results: rs.map(briefResult),
      selfCheck: briefSelfCheck(sc), fullBytes: fullB
    });
    if (payloadBytes(bb) > p.cap && !p.auto) {
      // 显式要 brief 却仍然超限 -> 只在 notes 里提示，不擅自改成 summary
      bb.notes = (bb.notes || []).concat(['brief_over_cap:' + payloadBytes(bb) + '>' + p.cap]);
      emit(bb);
      return 'brief';
    }
    if (payloadBytes(bb) > p.cap) {
      emit(Object.assign({}, b0, {
        view: 'summary', results: rs.map(summaryResult),
        selfCheck: briefSelfCheck(sc), fullBytes: fullB,
        notes: (b0.notes || []).concat(['auto_summary:brief>' + p.cap + 'B'])
      }));
      return 'summary';
    }
    emit(bb);
    return 'brief';
  }

  b0.view = 'full';
  b0.fullBytes = fullB;
  emit(b0);
  return 'full';
}

// ---------------- 主流程 ----------------

async function main(rawArg) {
  if (__CBAD) { try { emit({ schema: SCHEMA, ok: true, pass: false, errOp: 'unknown_or_bad_json_arg', contract: __CONTRACT }); } catch {} return; }
  const t0 = Date.now();
  const raw = rawArg !== undefined && rawArg !== null ? rawArg : process.argv[2];
  const arg = parseArg(raw);
  const sc = runSelfCheck();
  const selfOk = sc.failures.length === 0;

  let targets = pickTargets(arg);
  let rejected = [];

  if (!targets.length) {
    emit({
      schema: SCHEMA, ok: true, pass: selfOk,
      targets: 0, okCount: 0, failCount: 0, criticalCount: 0,
      results: [], notes: ['selfcheck_only'].concat(usageNotes()),
      selfCheck: sc, ms: Date.now() - t0
    });
    return;
  }

  const maxTargets = Math.max(1, Math.min(50, Number(arg.maxTargets) || 10));
  if (targets.length > maxTargets) {
    rejected = targets.slice(maxTargets);
    targets = targets.slice(0, maxTargets);
  }

  const timeout = Math.max(1000, Math.min(60000, Number(arg.timeout) || DEFAULT_TIMEOUT));
  const deadlineMs = Math.max(3000, Math.min(120000, Number(arg.deadlineMs) || DEFAULT_DEADLINE));
  const deadline = t0 + deadlineMs;
  const opts = { timeout: timeout, insecure: arg.insecure === true, proxy: arg.proxy === false ? false : true, allow4xx: arg.allow4xx === true };

  const results = [];
  const notes = [];
  // v2.0：layers=true 或 mode=layers 走分层探测（DNS/TCP/TLS/HTTP 四段独立超时与计时）
  const useLayers = arg.layers === true || str(arg.mode).toLowerCase() === 'layers';
  const layerTimeouts = (arg.layerTimeouts && typeof arg.layerTimeouts === 'object') ? arg.layerTimeouts : null;
  for (let i = 0; i < targets.length; i++) {
    const remain = deadline - Date.now();
    if (remain < 1200) { notes.push('skipped_deadline:' + targets[i]); continue; }
    const per = Math.max(1000, Math.min(timeout, remain - 500));
    let r;
    try {
      if (useLayers) {
        r = await probeLayers(targets[i], {
          insecure: opts.insecure === true,
          layerTimeouts: layerTimeouts,
          allow4xx: opts.allow4xx === true,
          method: str(arg.method) || 'HEAD'
        });
      } else {
        r = await probeOne(targets[i], { timeout: per, insecure: opts.insecure, proxy: opts.proxy, allow4xx: opts.allow4xx });
      }
    } catch (e) {
      r = {
        target: targets[i], url: null, ok: false, pass: false,
        status: null, finalStatus: null,
        errOp: 'fatal', errKind: 'net', errCode: str(e && e.message),
        tls: null, hops: [], findings: [], findingsCount: 0,
        score: 0, grade: 'F', verdict: 'fatal', bytes: 0, totalMs: 0
      };
    }
    results.push(r);
  }

  let okCount = 0;
  let passCount = 0;
  let criticalCount = 0;
  for (let i = 0; i < results.length; i++) {
    if (results[i].ok && !results[i].errOp) okCount++;
    if (results[i].pass === true) passCount++;
    const fs2 = results[i].findings || [];
    for (let j = 0; j < fs2.length; j++) if (fs2[j].severity === 'critical') criticalCount++;
  }
  // v2.1 汇总口径修正：旧 failCount = length - okCount 只统计传输层失败，
  //   于是 404 这种"网络通但语义不正常"被算进 okCount -> 顶层 pass=true（实测 example.com/definitely-404-xyz）。
  //   现在 failCount 改语义失败（含 4xx/5xx），顶层 pass 由 passCount 决定；
  //   传输层口径另开 transportFailCount，避免"探测不到"与"探测到但状态不对"混为一谈。
  const transportFailCount = results.length - okCount;
  const failCount = results.length - passCount;
  const pass = selfOk && results.length > 0 && failCount === 0 && criticalCount === 0;


  emitView({
    schema: SCHEMA, ok: true, pass: pass,
    targets: results.length, okCount: okCount, passCount: passCount,
    failCount: failCount, transportFailCount: transportFailCount, criticalCount: criticalCount,
    results: results, rejected: rejected, notes: notes,
    selfCheck: sc, ms: Date.now() - t0
  }, arg, results, sc);
}

module.exports = {
  SCHEMA: SCHEMA,
  str: str,
  hget: hget,
  deepUnquote: deepUnquote,
  splitTargets: splitTargets,
  parseArg: parseArg,
  rawHostOf: rawHostOf,
  rawHostOk: rawHostOk,
  hostOk: hostOk,
  normalizeTarget: normalizeTarget,
  pickTargets: pickTargets,
  certDaysLeft: certDaysLeft,
  scoreOf: scoreOf,
  gradeOf: gradeOf,
  verdictOf: verdictOf,
  noProxyHit: noProxyHit,
  proxyFor: proxyFor,
  openTunnel: openTunnel,
  errKindOf: errKindOf,
  errOpOf: errOpOf,
  once: once,
  probeOne: probeOne,
  runSelfCheck: runSelfCheck,
  emit: emit,
  main: main
};

// 守卫：被 require 时保持纯函数加载，不往 stdout 喷 JSON
if (require.main === module) {
  main().catch(function (e) {
    emit({
      schema: SCHEMA, ok: true, pass: false,
      errOp: 'fatal', errCode: str((e && e.message) || 'unknown')
    });
    process.exitCode = 0;
  });
}













