#!/usr/bin/env node
'use strict';
// 可选契约模块（本仓库不附带），缺失不影响主流程
// @smoke: {"localHandshake":true}
// my_tls_cert_audit v1.0 —— TLS 证书链安全审计（有效期 / SAN 覆盖 / 签名强度 / 密钥长度 / 链完整性 / 协议版本）
//
// 用法:
//   node my_tls_cert_audit.cjs '{"host":"github.com"}'
//   node my_tls_cert_audit.cjs 'github.com'
//   node my_tls_cert_audit.cjs '{"hosts":["github.com","api.github.com:443","https://cloudflare.com/x"]}'
//   node my_tls_cert_audit.cjs '{"query":"{\"host\":\"example.com\"}"}'      # 宿主二次包装
//   node my_tls_cert_audit.cjs '{"host":"x.com","minDays":14,"timeoutMs":6000}'
//   node my_tls_cert_audit.cjs '{"selfTest":true}'
//   node my_tls_cert_audit.cjs '{"localHandshake":true}'    # 离线：现场签自签证书 + 本地 TLS 监听，走真实握手
//   node my_tls_cert_audit.cjs                                               # 无参 -> errOp=no_input
//
// 输出单行 JSON。ok = 工具正常执行完毕；pass = 无 critical/high 且至少一个目标成功。
// 永远 exit 0：业务失败走 errOp / pass，不走进程码（宿主只看得到「exit 1 / stderr 空」）。

const tls = require('node:tls');

const SCHEMA = 'tls-cert-audit/1.0';
const DEF_PORT = 443;
const DEF_TIMEOUT = 8000;
const DEF_DEADLINE = 24000;
const DEF_MIN_DAYS = 30;

const USAGE = [
  'node my_tls_cert_audit.cjs \'{"host":"github.com"}\'',
  'node my_tls_cert_audit.cjs \'github.com\'',
  'node my_tls_cert_audit.cjs \'{"hosts":["a.com","b.com:8443"]}\'',
  'node my_tls_cert_audit.cjs \'{"selfTest":true}\''
];

// ---------- 参数解析 ----------

function isPlainObj(v) {
  return v !== null && typeof v === 'object' && Object.prototype.toString.call(v) !== '[object Array]';
}

function tryParse(s) {
  const t = String(s == null ? '' : s).trim();
  if (!t) return null;
  const c = t.charAt(0);
  if (c !== '{' && c !== '[' && c !== '"') return null;
  try { return JSON.parse(t); } catch (e) { return null; }
}

function parseArg(raw) {
  // 逐层解包：JSON 字符串 -> 对象 -> 若命中 query 且是字符串再解一层（宿主 run_my_tool 会包一层）
  let cur = raw;
  for (let i = 0; i < 6; i++) {
    if (isPlainObj(cur)) {
      if (typeof cur.query === 'string' && cur.query.trim()) {
        const nx = tryParse(cur.query);
        if (nx !== null) { cur = nx; continue; }
      }
      return cur;
    }
    if (Object.prototype.toString.call(cur) === '[object Array]') return { _arr: cur };
    if (typeof cur !== 'string') break;
    const nx = tryParse(cur);
    if (nx === null) break;
    cur = nx;
  }
  const s0 = String(raw == null ? '' : raw).trim();
  // v1.2 修（错误归因）：入参看起来是 JSON（以 { 或 [ 开头）但 tryParse 失败时，
  // 旧版把它整串塞进 _raw，pickTargets 于是把它当主机名，最终报 errOp='bad_host'。
  // 实测传 '{"host":"github.c'（客户端截断）得到 host='{"host":"github.c' / bad_host，
  // 会把人引向"主机名不合法"，而真实原因是"入参 JSON 坏了"。现在显式标 _badJson。
  if (s0.charAt(0) === '{' || s0.charAt(0) === '[') {
    return { _raw: s0, _badJson: true };
  }
  return { _raw: s0 };
}

function asList(v, cap) {
  const out = [];
  if (v == null) return out;
  if (Object.prototype.toString.call(v) === '[object Array]') {
    for (const x of v) { if (x != null && String(x).trim()) out.push(String(x).trim()); }
  } else if (typeof v === 'string') {
    for (const x of v.split(/[\s,;]+/)) { if (x.trim()) out.push(x.trim()); }
  } else if (typeof v === 'number') {
    out.push(String(v));
  }
  return out.slice(0, cap || 32);
}

function clampInt(v, lo, hi, dft) {
  const n = Number(v);
  if (!isFinite(n)) return dft;
  return Math.max(lo, Math.min(hi, Math.trunc(n)));
}

// ---------- host 归一化 ----------

function normTarget(raw, defPort) {
  let s = String(raw == null ? '' : raw).trim();
  if (!s) return { errOp: 'empty' };
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');   // 去 scheme
  s = s.replace(/[/?#].*$/, '');                    // 去路径/查询
  s = s.replace(/^[^@]*@/, '');                     // 去 userinfo
  let port = defPort;
  const m = /^(\[[0-9a-fA-F:]+\]|[^:]+):(\d{1,5})$/.exec(s);
  if (m) {
    s = m[1];
    port = Number(m[2]);
    if (!(port > 0 && port <= 65535)) return { errOp: 'bad_port', raw: String(raw) };
  }
  const host = s.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) return { errOp: 'empty' };
  if (!/^[a-z0-9._-]+$/.test(host) && !/^[0-9a-f:.]+$/.test(host)) {
    return { errOp: 'bad_host', host: host };
  }
  if (host.indexOf('..') >= 0) return { errOp: 'bad_host', host: host };
  return { host: host, port: port };
}

// ---------- 证书判定 ----------

function daysLeftOf(validTo, nowMs) {
  const t = Date.parse(String(validTo || ''));
  if (!isFinite(t)) return null;
  return Math.round((t - nowMs) / 86400000 * 10) / 10;
}

function sanListOf(x509) {
  const raw = x509 && x509.subjectAltName ? String(x509.subjectAltName) : '';
  const out = [];
  for (const part of raw.split(/,\s*/)) {
    const m = /^DNS:(.+)$/i.exec(part.trim());
    if (m) out.push(m[1].trim().toLowerCase());
  }
  return out;
}

function sanCovers(sans, host) {
  const h = String(host || '').toLowerCase();
  for (const s of sans) {
    if (s === h) return true;
    if (s.charAt(0) === '*' && s.charAt(1) === '.') {
      const base = s.slice(2);
      if (h === base) continue;                                  // *.a.com 不覆盖 a.com
      if (h.length > base.length && h.slice(-(base.length + 1)) === '.' + base) {
        const label = h.slice(0, h.length - base.length - 1);
        if (label.indexOf('.') < 0) return true;                 // 只覆盖一级
      }
    }
  }
  return false;
}

function sigStrength(sigAlg) {
  const s = String(sigAlg || '').toLowerCase();
  if (!s) return 'unknown';
  if (s.indexOf('md5') >= 0) return 'md5';
  if (s.indexOf('sha1') >= 0) return 'sha1';
  if (s.indexOf('sha256') >= 0) return 'sha256';
  if (s.indexOf('sha384') >= 0) return 'sha384';
  if (s.indexOf('sha512') >= 0) return 'sha512';
  if (s.indexOf('ed25519') >= 0 || s.indexOf('ed448') >= 0) return 'eddsa';
  return 'other';
}

// v1.1 修（sigAlg 恒空）：Node 18.19.1 的 crypto.X509Certificate **没有**
// signatureAlgorithm 属性（Node 21+ 才提供），所以 String(x.signatureAlgorithm || '')
// 恒得 ''，sigStrength('') 返回 'unknown' —— 「签名算法强度」这一整格语义是空的，
// weak_sig_alg 判据永远拿不到数据。实测 github.com / cloudflare.com / example.com
// 三站 x.signatureAlgorithm === undefined，而手工解 DER 全部得到 ecdsa-with-SHA256。
// 现在按「X509 属性 → DER 解析 → raw 兜底」三级取值，并用 sigAlgSource 标明来源。
const SIG_OID = {
  '1.2.840.113549.1.1.1': 'rsaEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448'
};

function derTlv(b, o) {
  if (!b || o + 2 > b.length) return null;
  const tag = b[o];
  let len = b[o + 1];
  let head = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || o + 2 + n > b.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[o + 2 + i];
    head = 2 + n;
  }
  if (o + head + len > b.length) return null;
  return { t: tag, start: o + head, len: len, end: o + head + len };
}

function derOid(b, o, len) {
  if (!len || o + len > b.length) return '';
  const first = b[o];
  let a = Math.floor(first / 40);
  let rest = first % 40;
  if (a > 2) { a = 2; rest = first - 80; }
  const parts = [a, rest];
  let cur = 0;
  for (let i = o + 1; i < o + len; i++) {
    const x = b[i];
    cur = cur * 128 + (x & 0x7f);
    if (!(x & 0x80)) { parts.push(cur); cur = 0; }
  }
  return parts.join('.');
}

// Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { OID, ... }, signatureValue }
function sigAlgOidOf(der) {
  const top = derTlv(der, 0);
  if (!top || top.t !== 0x30) return '';
  const tbs = derTlv(der, top.start);
  if (!tbs) return '';
  const alg = derTlv(der, tbs.end);
  if (!alg || alg.t !== 0x30) return '';
  const oid = derTlv(der, alg.start);
  if (!oid || oid.t !== 0x06) return '';
  return derOid(der, oid.start, oid.len);
}

function sigAlgOf(x509, rawCert) {
  if (x509 && x509.signatureAlgorithm !== undefined) {
    const v = String(x509.signatureAlgorithm || '');
    if (v) return { name: v, source: 'x509' };
  }
  let der = null;
  if (x509 && x509.raw) der = x509.raw;
  else if (rawCert && rawCert.raw) der = rawCert.raw;
  if (der && der.length) {
    try {
      const buf = Buffer.isBuffer(der) ? der : Buffer.from(der);
      const oid = sigAlgOidOf(buf);
      if (oid) return { name: SIG_OID[oid] || ('oid:' + oid), source: 'der', oid: oid };
    } catch (e) { /* 落空走到下面 */ }
  }
  return { name: '', source: 'unavailable' };
}

function chainLenOf(cert) {
  let n = 0;
  let cur = cert;
  const seen = Object.create(null);
  while (cur && n < 12) {
    const fp = String(cur.fingerprint || '');
    if (fp && seen[fp]) break;
    if (fp) seen[fp] = 1;
    n += 1;
    if (!cur.issuerCertificate || cur.issuerCertificate === cur) break;
    cur = cur.issuerCertificate;
  }
  return n;
}

function findingsOf(it, opts) {
  const out = [];
  const push = (sev, code, detail) => out.push({ sev: sev, code: code, detail: detail || '' });
  const c = it.cert || {};
  const d = c.daysLeft;

  if (d === null || d === undefined) push('high', 'validity_unparsable', 'validTo=' + String(c.validTo || ''));
  else if (d < 0) push('critical', 'cert_expired', '已过期 ' + Math.abs(d) + ' 天');
  else if (d < 7) push('critical', 'cert_expiring_7d', '仅剩 ' + d + ' 天');
  else if (d < (opts.minDays || DEF_MIN_DAYS)) push('high', 'cert_expiring', '仅剩 ' + d + ' 天（阈值 ' + (opts.minDays || DEF_MIN_DAYS) + '）');

  if (!it.authorized) push('critical', 'tls_untrusted', String(it.authorizationError || 'unknown'));
  if (it.protocol && /TLSv1(\.[01])?$/.test(String(it.protocol))) push('high', 'weak_protocol', it.protocol);
  if (typeof c.bits === 'number' && c.bits > 0) {
    const kt = String(c.keyType || '').toLowerCase();
    // EC 的 bits 是曲线位数，不能与 RSA 的模数位数共用 2048 阈值：
    // P-256(256) 约等于 RSA 3072，P-384(384) 约等于 RSA 7680，都属强密钥；
    // 只有 P-192(192) 及以下才算弱。RSA 才是 2048 阈值。
    if (kt === 'ec' || kt === 'ecdsa') {
      if (c.bits < 224) push('high', 'weak_key', 'EC ' + c.bits + ' bit');
    } else if (kt === 'ed25519' || kt === 'ed448') {
      // EdDSA 固定强度，不判
    } else if (kt === 'rsa' || kt === 'rsa-pss' || kt === '') {
      if (c.bits < 2048) push('high', 'weak_key', 'RSA ' + c.bits + ' bit');
    } else if (c.bits < 2048) {
      push('high', 'weak_key', kt + ' ' + c.bits + ' bit');
    }
  }
  // v1.2 修（假绿灯）：取不到签名算法时旧版什么都不报 —— sigStrength('') 返回 'unknown'，
  // 不命中 md5/sha1 分支，于是「签名算法强度」这一格静默为空，read 起来像"没问题"。
  // 取不到 ≠ 正常。现在显式给 info 级 sig_alg_unknown 并带上 source，便于定位是
  // X509 属性缺失、DER 解析失败、还是根本没拿到证书。
  const st = sigStrength(c.sigAlg);
  if (st === 'unknown') {
    push('info', 'sig_alg_unknown', '签名算法未能取得（source=' + String(c.sigAlgSource || 'unavailable') + '）');
  } else if (st === 'md5' || st === 'sha1') {
    push('high', 'weak_sig_alg', String(c.sigAlg || ''));
  }
  if (c.sanCount === 0) push('high', 'san_missing', '证书无 SAN 扩展，现代浏览器直接拒绝');
  else if (!it.sanMatch) push('high', 'san_mismatch', 'host=' + it.host + ' 不在 ' + c.sanCount + ' 个 SAN 中');
  if (it.chainLen === 1 && it.authorized) push('info', 'chain_self_contained', '仅返回叶证书，链由系统根补全');
  if (it.chainLen === 1 && !it.authorized) push('high', 'chain_incomplete', '链长 1 且不受信');
  if (!it.sni) push('low', 'no_sni', '未发送 SNI，共享 IP 站点可能返回默认证书');
  return out;
}

function scoreOf(findings) {
  let s = 100;
  for (const f of findings) {
    if (f.sev === 'critical') s -= 40;
    else if (f.sev === 'high') s -= 18;
    else if (f.sev === 'medium') s -= 8;
    else if (f.sev === 'low') s -= 3;
  }
  return Math.max(0, Math.min(100, s));
}

function gradeOf(score) {
  if (score >= 95) return 'A';
  if (score >= 85) return 'B';
  if (score >= 70) return 'C';
  if (score >= 50) return 'D';
  return 'F';
}

function countBySev(findings) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) if (c[f.sev] !== undefined) c[f.sev] += 1;
  return c;
}

// ---------- 单目标探测 ----------

function probeOne(host, port, opts) {
  return new Promise(function (resolve) {
    const t0 = Date.now();
    let done = false;
    let sock = null;
    const timeout = opts.timeoutMs || DEF_TIMEOUT;

    function finish(o) {
      if (done) return;
      done = true;
      o.host = host;
      o.port = port;
      o.ms = Date.now() - t0;
      try { if (sock) sock.destroy(); } catch (e) { /* ignore */ }
      resolve(o);
    }

    const timer = setTimeout(function () {
      finish({ ok: false, errOp: 'timeout', errKind: 'timeout', errCode: 'ETIMEDOUT' });
    }, timeout);
    if (timer.unref) timer.unref();

    try {
      sock = tls.connect({
        host: host,
        port: port,
        servername: opts.sni === false ? undefined : host,
        rejectUnauthorized: false,
        timeout: timeout
      });
    } catch (e) {
      clearTimeout(timer);
      finish({ ok: false, errOp: 'connect_failed', errCode: String((e && e.code) || 'unknown') });
      return;
    }

    sock.once('secureConnect', function () {
      clearTimeout(timer);
      const nowMs = Date.now();
      let cert = {};
      let chainLen = 0;
      try {
        const c = sock.getPeerCertificate(true) || {};
        chainLen = chainLenOf(c);
        cert = {
          subject: c.subject ? (c.subject.CN || '') : '',
          subjectFull: c.subject ? JSON.stringify(c.subject) : '',
          issuer: c.issuer ? (c.issuer.CN || c.issuer.O || '') : '',
          validFrom: c.valid_from || '',
          validTo: c.valid_to || '',
          serialNumber: c.serialNumber || '',
          fingerprint256: c.fingerprint256 || '',
          bits: typeof c.bits === 'number' ? c.bits : null,
          sigAlg: ''
        };
        const x = sock.getPeerX509Certificate ? sock.getPeerX509Certificate() : null;
        // v1.1 修：sigAlg 三级取值，不再恒空（见 sigAlgOf 注释）
        const sa = sigAlgOf(x, c);
        cert.sigAlg = sa.name;
        cert.sigAlgSource = sa.source;
        if (sa.oid) cert.sigAlgOid = sa.oid;
        if (x) {
          if (cert.bits === null && x.publicKey && x.publicKey.asymmetricKeyDetails) {
            cert.bits = x.publicKey.asymmetricKeyDetails.modulusLength || null;
          }
          cert.keyType = x.publicKey ? String(x.publicKey.asymmetricKeyType || '') : '';
          cert.serialNumber = cert.serialNumber || String(x.serialNumber || '');
          cert.fingerprint256 = cert.fingerprint256 || String(x.fingerprint256 || '');
          cert.validFrom = cert.validFrom || String(x.validFrom || '');
          cert.validTo = cert.validTo || String(x.validTo || '');
        }
        const sans = x ? sanListOf(x) : [];
        cert.sanCount = sans.length;
        cert.sansPreview = sans.slice(0, 8);
        cert.daysLeft = daysLeftOf(cert.validTo, nowMs);
        const it = {
          host: host,
          authorized: !!sock.authorized,
          authorizationError: sock.authorizationError ? String(sock.authorizationError) : null,
          protocol: sock.getProtocol ? String(sock.getProtocol() || '') : '',
          cipher: (sock.getCipher && sock.getCipher()) ? String(sock.getCipher().name || '') : '',
          sni: opts.sni !== false,
          chainLen: chainLen,
          sanMatch: sanCovers(sans, host),
          cert: cert
        };
        it.findings = findingsOf(it, opts);
        it.score = scoreOf(it.findings);
        it.grade = gradeOf(it.score);
        it.sevCounts = countBySev(it.findings);
        it.ok = true;
        finish(it);
      } catch (e) {
        finish({ ok: false, errOp: 'cert_parse_failed', errCode: String((e && e.message) || 'unknown') });
      }
    });

    sock.once('error', function (e) {
      clearTimeout(timer);
      const code = String((e && e.code) || (e && e.message) || 'unknown');
      let kind = 'net';
      let op = 'unreachable';
      if (code.indexOf('CERT_') === 0 || code.indexOf('UNABLE_TO_') === 0 ||
          code === 'DEPTH_ZERO_SELF_SIGNED_CERT' || code === 'SELF_SIGNED_CERT_IN_CHAIN' ||
          code.indexOf('ERR_TLS_') === 0 || code === 'EPROTO') {
        kind = 'tls';
        op = 'tls_untrusted';
      } else if (code === 'ENOTFOUND' || code === 'EAI_AGAIN' || code === 'EAI_NODATA') {
        kind = 'dns';
        op = 'dns_failed';
      } else if (code === 'ECONNREFUSED') {
        kind = 'net';
        op = 'refused';
      }
      finish({ ok: false, errOp: op, errKind: kind, errCode: code });
    });

    sock.once('timeout', function () {
      clearTimeout(timer);
      finish({ ok: false, errOp: 'timeout', errKind: 'timeout', errCode: 'ETIMEDOUT' });
    });
  });
}

// ---------- 自检 ----------

function selfCheck() {
  const T = [];
  const ck = function (name, fn) {
    let pass = false;
    let detail = '';
    try {
      const r = fn();
      pass = r === true || (r && r.pass === true);
      detail = r && r.detail ? String(r.detail) : '';
    } catch (e) {
      pass = false;
      detail = String((e && e.message) || e);
    }
    T.push({ name: name, pass: pass, detail: detail });
  };

  ck('parseArg_empty', function () { return parseArg('')._raw === ''; });
  ck('parseArg_object', function () { return parseArg('{"host":"a.com"}').host === 'a.com'; });
  ck('parseArg_bare', function () { return parseArg('a.com')._raw === 'a.com'; });
  ck('parseArg_nested_query', function () {
    const o = parseArg('{"query":"{\\"host\\":\\"b.com\\"}"}');
    return o.host === 'b.com';
  });
  ck('parseArg_array', function () {
    const o = parseArg('["a.com","b.com"]');
    return o._arr && o._arr.length === 2;
  });
  ck('norm_scheme', function () { return normTarget('https://a.com/x?y=1').host === 'a.com'; });
  ck('norm_port', function () {
    const r = normTarget('a.com:8443');
    return r.host === 'a.com' && r.port === 8443;
  });
  ck('norm_bad_host', function () { return normTarget('a..b').errOp === 'bad_host'; });
  ck('norm_bad_port', function () { return normTarget('a.com:99999').errOp === 'bad_port'; });
  ck('norm_userinfo', function () { return normTarget('u:p@a.com').host === 'a.com'; });
  ck('san_exact', function () { return sanCovers(['a.com'], 'a.com') === true; });
  ck('san_wild_one_level', function () { return sanCovers(['*.a.com'], 'x.a.com') === true; });
  ck('san_wild_no_deep', function () { return sanCovers(['*.a.com'], 'x.y.a.com') === false; });
  ck('san_wild_not_apex', function () { return sanCovers(['*.a.com'], 'a.com') === false; });
  ck('san_miss', function () { return sanCovers(['a.com'], 'b.com') === false; });
  ck('sig_sha1', function () { return sigStrength('sha1WithRSAEncryption') === 'sha1'; });
  ck('sig_sha256', function () { return sigStrength('sha256WithRSAEncryption') === 'sha256'; });
  ck('sig_ed25519', function () { return sigStrength('ED25519') === 'eddsa'; });
  ck('days_future', function () {
    const d = daysLeftOf(new Date(Date.now() + 10 * 86400000).toUTCString(), Date.now());
    return d >= 9.5 && d <= 10.5;
  });
  ck('days_past', function () {
    const d = daysLeftOf(new Date(Date.now() - 5 * 86400000).toUTCString(), Date.now());
    return d <= -4.5 && d >= -5.5;
  });
  ck('days_unparsable', function () { return daysLeftOf('nonsense', Date.now()) === null; });
  ck('find_expired', function () {
    const f = findingsOf({ host: 'a.com', authorized: true, cert: { daysLeft: -3, sanCount: 2, bits: 2048, sigAlg: 'sha256WithRSAEncryption', validTo: 'x' }, sanMatch: true, chainLen: 2, protocol: 'TLSv1.3', sni: true }, {});
    return f.filter(function (x) { return x.code === 'cert_expired'; }).length === 1;
  });
  ck('find_untrusted', function () {
    const f = findingsOf({ host: 'a.com', authorized: false, authorizationError: 'CERT_HAS_EXPIRED', cert: { daysLeft: 90, sanCount: 1, bits: 2048, sigAlg: 'sha256WithRSAEncryption', validTo: 'x' }, sanMatch: true, chainLen: 2, protocol: 'TLSv1.3', sni: true }, {});
    return f.filter(function (x) { return x.code === 'tls_untrusted'; }).length === 1;
  });
  ck('find_san_mismatch', function () {
    const f = findingsOf({ host: 'a.com', authorized: true, cert: { daysLeft: 90, sanCount: 3, bits: 2048, sigAlg: 'sha256WithRSAEncryption', validTo: 'x' }, sanMatch: false, chainLen: 2, protocol: 'TLSv1.3', sni: true }, {});
    return f.filter(function (x) { return x.code === 'san_mismatch'; }).length === 1;
  });
  ck('find_weak_protocol', function () {
    const f = findingsOf({ host: 'a.com', authorized: true, cert: { daysLeft: 90, sanCount: 1, bits: 2048, sigAlg: 'sha256WithRSAEncryption', validTo: 'x' }, sanMatch: true, chainLen: 2, protocol: 'TLSv1', sni: true }, {});
    return f.filter(function (x) { return x.code === 'weak_protocol'; }).length === 1;
  });
  ck('find_weak_key', function () {
    const mk = function (kt, bits) {
      return findingsOf({ host: 'a.com', authorized: true, cert: { daysLeft: 90, sanCount: 1, bits: bits, keyType: kt, sigAlg: 'sha256WithRSAEncryption', validTo: 'x' }, sanMatch: true, chainLen: 2, protocol: 'TLSv1.3', sni: true }, {}).filter(function (x) { return x.code === 'weak_key'; }).length;
    };
    return mk('rsa', 1024) === 1 && mk('rsa', 2048) === 0 && mk('ec', 256) === 0 && mk('ec', 192) === 1 && mk('ed25519', 256) === 0;
  });
  ck('score_clean_100', function () { return scoreOf([]) === 100; });
  ck('score_floor', function () {
    const f = [];
    for (let i = 0; i < 5; i++) f.push({ sev: 'critical', code: 'x' });
    return scoreOf(f) === 0;
  });
  ck('grade_A', function () { return gradeOf(100) === 'A' && gradeOf(0) === 'F'; });
  ck('count_by_sev', function () {
    const c = countBySev([{ sev: 'high' }, { sev: 'high' }, { sev: 'info' }]);
    return c.high === 2 && c.info === 1 && c.critical === 0;
  });
  ck('clamp_int', function () { return clampInt('999', 1, 100, 5) === 100 && clampInt('x', 1, 100, 5) === 5; });
  ck('asList_split', function () { return asList('a.com, b.com;c.com').length === 3; });
  ck('no_input_shape', function () {
    const a = parseArg('{}');
    return isPlainObj(a) && Object.keys(a).length === 0;
  });

  const failures = T.filter(function (x) { return !x.pass; });
  return { total: T.length, passed: T.length - failures.length, failures: failures.map(function (x) { return x.name; }), detail: T };
}

// ---------- 离线可复现探针（v1.3） ----------
// 动机：基准探针原先只能打外网（example.com），断网即假红；而 selfCheck 的 33 项全是纯函数，
// **完全不覆盖 socket 握手层**，拿它顶替等于虚通过。这里现场签发自签证书 + 起本地 TLS 监听，
// 走 probeOne 的真实握手链路，并用「90 天 vs 2 天」两张证书做判别力对照，避免"永远绿"。

function shSync(cmd) {
  const r = require('node:child_process').spawnSync('/bin/sh', ['-c', cmd], { timeout: 25000, encoding: 'utf8' });
  return { code: typeof r.status === 'number' ? r.status : -1, out: String(r.stdout || ''), err: String(r.stderr || '') };
}

function genSelfSigned(dir, tag, days) {
  const key = dir + '/' + tag + '-key.pem';
  const crt = dir + '/' + tag + '-crt.pem';
  const g = shSync('openssl req -x509 -newkey rsa:2048 -nodes -keyout "' + key + '" -out "' + crt +
    '" -days ' + days + ' -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>&1');
  return { ok: g.code === 0, key: key, crt: crt, stderrTail: g.err.slice(-300) };
}

async function handshakeAgainst(fsx, pair, servers) {
  const keyPem = fsx.readFileSync(pair.key, 'utf8');
  const certPem = fsx.readFileSync(pair.crt, 'utf8');
  const srv = tls.createServer({ key: keyPem, cert: certPem }, function (s) {
    try { s.end(); } catch (e) { /* ignore */ }
  });
  servers.push(srv);
  const port = await new Promise(function (res, rej) {
    srv.once('error', rej);
    srv.listen(0, function () { res(srv.address().port); });   // 不绑 host：双栈，::1 与 127.0.0.1 都可连
  });
  return await probeOne('localhost', port, { timeoutMs: 5000, sni: true, minDays: DEF_MIN_DAYS });
}

async function localHandshakeProbe(t0) {
  const fsx = require('node:fs');
  const osx = require('node:os');
  const px = require('node:path');
  const dir = fsx.mkdtempSync(px.join(osx.tmpdir(), 'tlslocal-'));
  const servers = [];
  const cleanup = function () {
    for (const s of servers) { try { s.close(); } catch (e) { /* ignore */ } }
    try { fsx.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* ignore */ }
  };
  const steps = [];
  try {
    const ca = genSelfSigned(dir, 'long', 90);
    const cb = genSelfSigned(dir, 'short', 2);
    steps.push({ step: 'openssl_long90', ok: ca.ok }, { step: 'openssl_short2', ok: cb.ok });
    if (!ca.ok || !cb.ok) {
      cleanup();
      return { schema: SCHEMA, ok: true, pass: false, mode: 'localHandshake',
        errOp: 'openssl_failed', steps: steps, stderrTail: (ca.stderrTail || cb.stderrTail || ''), ms: Date.now() - t0 };
    }
    const ra = await handshakeAgainst(fsx, ca, servers);
    const rb = await handshakeAgainst(fsx, cb, servers);
    steps.push({ step: 'handshake_long90', ok: ra.ok === true, errOp: ra.errOp || null },
               { step: 'handshake_short2', ok: rb.ok === true, errOp: rb.errOp || null });
    const codes = function (it) { return (it.findings || []).map(function (f) { return f.code; }); };
    const cA = codes(ra), cB = codes(rb);
    const as = [
      ['handshake_long_ok', ra.ok === true],
      ['handshake_short_ok', rb.ok === true],
      ['protocol_modern', /^TLSv1\.[23]$/.test(String(ra.protocol || ''))],
      ['key_bits_2048', !!(ra.cert && ra.cert.bits === 2048)],
      ['cn_localhost', !!(ra.cert && String(ra.cert.subject || '') === 'localhost')],
      ['san_match_localhost', ra.sanMatch === true && !!(ra.cert && ra.cert.sanCount >= 1)],
      ['sigalg_sha256', sigStrength(ra.cert && ra.cert.sigAlg) === 'sha256'],
      ['selfsigned_flagged', cA.indexOf('tls_untrusted') >= 0],
      ['long90_not_expiring', cA.indexOf('cert_expired') < 0 && cA.indexOf('cert_expiring_7d') < 0 && cA.indexOf('cert_expiring') < 0],
      ['short2_flagged_expiring', cB.indexOf('cert_expiring_7d') >= 0],
      ['score_discriminates', typeof ra.score === 'number' && typeof rb.score === 'number' && ra.score > rb.score]
    ];
    const fails = as.filter(function (x) { return x[1] !== true; }).map(function (x) { return x[0]; });
    const out = {
      schema: SCHEMA, ok: true, pass: fails.length === 0, mode: 'localHandshake',
      asserts: as.length, failures: fails, steps: steps,
      long90: { protocol: ra.protocol, bits: ra.cert && ra.cert.bits, daysLeft: ra.cert && ra.cert.daysLeft,
                score: ra.score, grade: ra.grade, findings: cA },
      short2: { protocol: rb.protocol, bits: rb.cert && rb.cert.bits, daysLeft: rb.cert && rb.cert.daysLeft,
                score: rb.score, grade: rb.grade, findings: cB },
      outsourced: false, ms: Date.now() - t0
    };
    cleanup();
    return out;
  } catch (e) {
    cleanup();
    return { schema: SCHEMA, ok: true, pass: false, mode: 'localHandshake', errOp: 'exception',
      errCode: String((e && e.message) || e), steps: steps, ms: Date.now() - t0 };
  }
}

// ---------- 主流程 ----------

function pickTargets(arg) {
  const cands = []
    .concat(asList(arg.hosts, 32))
    .concat(asList(arg.host, 1))
    .concat(asList(arg.domains, 32))
    .concat(asList(arg.targets, 32))
    .concat(asList(arg.target, 1))
    .concat(asList(arg.urls, 32))
    .concat(asList(arg.url, 1))
    .concat(asList(arg.query, 1))
    .concat(asList(arg.q, 1))
    .concat(asList(arg._arr, 32))
    .concat(asList(arg._raw, 1));
  const seen = Object.create(null);
  const out = [];
  for (const c of cands) {
    const k = c.toLowerCase();
    if (seen[k]) continue;
    seen[k] = 1;
    out.push(c);
  }
  return out.slice(0, 16);
}

async function run(arg, t0) {
  const sc = selfCheck();
  const wantSelfOnly = arg.selfTest === true;

  if (wantSelfOnly) {
    const pass = sc.failures.length === 0;
    return { schema: SCHEMA, ok: true, pass: pass, mode: 'selfTest', selfCheck: sc, ms: Date.now() - t0 };
  }

  // v1.3：离线可复现探针 —— 真握手，不是只跑纯函数自检
  if (arg.localHandshake === true) {
    return await localHandshakeProbe(t0);
  }

  // v1.2 修（错误归因）：入参是坏 JSON（典型是客户端截断）时，不能当主机名去探测。
  // 实测 '{"host":"github.c' 旧版会落到 bad_host，让人以为是域名不合法。
  if (arg && arg._badJson === true) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'bad_json', errKind: 'input',
      notes: ['入参以 { 或 [ 开头但 JSON.parse 失败，多半是传输中被截断',
              '收到的前 80 字符: ' + String(arg._raw || '').slice(0, 80)].concat(USAGE),
      selfCheck: sc, ms: Date.now() - t0
    };
  }

  // v1.2 修（错误归因）：入参是坏 JSON（典型是客户端截断）时，不能当主机名去探测。
  if (arg && arg._badJson === true) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'bad_json', errKind: 'input',
      notes: ['入参以 { 或 [ 开头但 JSON.parse 失败，多半是传输中被截断',
              '收到的前 80 字符: ' + String(arg._raw || '').slice(0, 80)].concat(USAGE),
      selfCheck: sc, ms: Date.now() - t0
    };
  }

  const rawTargets = pickTargets(arg);
  if (!rawTargets.length) {
    return {
      schema: SCHEMA, ok: true, pass: false, errOp: 'no_input',
      notes: ['未提供 host / hosts / query', '要只跑自检请显式传 {"selfTest":true}'].concat(USAGE),
      selfCheck: sc, ms: Date.now() - t0
    };
  }

  const opts = {
    timeoutMs: clampInt(arg.timeoutMs, 1000, 20000, DEF_TIMEOUT),
    deadlineMs: clampInt(arg.deadlineMs, 3000, 60000, DEF_DEADLINE),
    minDays: clampInt(arg.minDays, 0, 3650, DEF_MIN_DAYS),
    sni: arg.sni !== false
  };
  const defPort = clampInt(arg.port, 1, 65535, DEF_PORT);

  const results = [];
  const notes = [];
  const skipped = [];

  for (const raw of rawTargets) {
    const left = opts.deadlineMs - (Date.now() - t0);
    if (left < 800) { skipped.push(String(raw)); continue; }
    const n = normTarget(raw, defPort);
    if (n.errOp) {
      results.push({ host: String(raw), ok: false, errOp: n.errOp, errKind: 'input', errCode: null, ms: 0 });
      continue;
    }
    const localTimeout = Math.max(1000, Math.min(opts.timeoutMs, left));
    const r = await probeOne(n.host, n.port, Object.assign({}, opts, { timeoutMs: localTimeout }));
    results.push(r);
  }

  if (skipped.length) notes.push('deadline_skipped:' + skipped.length);
  if (results.some(function (r) { return r.errOp === 'bad_host' || r.errOp === 'bad_port'; })) {
    notes.push('input_rejected:' + results.filter(function (r) { return r.errOp === 'bad_host' || r.errOp === 'bad_port'; }).length);
  }

  const okCount = results.filter(function (r) { return r.ok; }).length;
  const failCount = results.length - okCount;
  const agg = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const r of results) {
    if (!r.sevCounts) continue;
    for (const k of Object.keys(agg)) agg[k] += r.sevCounts[k] || 0;
  }
  const totalFindings = agg.critical + agg.high + agg.medium + agg.low + agg.info;
  const pass = (okCount > 0) && agg.critical === 0 && agg.high === 0 && sc.failures.length === 0;

  const out = {
    schema: SCHEMA,
    ok: true,
    pass: pass,
    targets: results.length,
    okCount: okCount,
    failCount: failCount,
    counts: agg,
    findingsTotal: totalFindings,
    results: results,
    notes: notes,
    selfCheck: { total: sc.total, passed: sc.passed, failures: sc.failures },
    ms: Date.now() - t0
  };
  if (okCount === 0) out.errOp = 'all_targets_failed';
  return out;
}

function main() {
  const t0 = Date.now();
  const raw = process.argv[2];
  const arg = parseArg(raw);
  run(arg, t0).then(function (out) {
    process.stdout.write(JSON.stringify(out) + '\n');
  }).catch(function (e) {
    process.stdout.write(JSON.stringify({
      schema: SCHEMA, ok: true, pass: false, errOp: 'exception',
      errCode: String((e && e.message) || e), ms: Date.now() - t0
    }) + '\n');
  });
}

module.exports = {
  SCHEMA: SCHEMA,
  parseArg: parseArg,
  asList: asList,
  clampInt: clampInt,
  normTarget: normTarget,
  sanListOf: sanListOf,
  sanCovers: sanCovers,
  sigStrength: sigStrength,
  daysLeftOf: daysLeftOf,
  findingsOf: findingsOf,
  scoreOf: scoreOf,
  gradeOf: gradeOf,
  countBySev: countBySev,
  probeOne: probeOne,
  selfCheck: selfCheck,
  pickTargets: pickTargets,
  run: run
};

if (require.main === module) main();




