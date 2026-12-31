'use strict';

const crypto = require('crypto');
const dns = require('dns');
const net = require('net');

const MAX_JSON_BODY_BYTES = 2 * 1024 * 1024;
const MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024;

function md5(str) {
  return crypto.createHash('md5').update(str).digest('hex').toLowerCase();
}

function sha256(str) {
  return crypto.createHash('sha256').update(str).digest('hex').toLowerCase();
}

function generateDeviceCode() {
  return 'web_' + crypto.randomBytes(24).toString('base64url').slice(0, 32);
}

// 带超时保护的网络请求 (防止网关偶发挂起导致保活循环永久阻塞)
async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function isPrivateIPv4(ip) {
  if (!net.isIPv4(ip)) return false;
  const parts = ip.split('.').map(Number);
  if (parts[0] === 0) return true;                                          // 0.0.0.0/8
  if (parts[0] === 10) return true;                                         // 10.0.0.0/8
  if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;   // 100.64.0.0/10 CGNAT / 云元数据
  if (parts[0] === 127) return true;                                        // 127.0.0.0/8 loopback
  if (parts[0] === 169 && parts[1] === 254) return true;                    // 169.254.0.0/16 link-local / IMDS
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;    // 172.16.0.0/12
  if (parts[0] === 192 && parts[1] === 0 && parts[2] === 0) return true;    // 192.0.0.0/24
  if (parts[0] === 192 && parts[1] === 168) return true;                    // 192.168.0.0/16
  if (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) return true; // 198.18.0.0/15
  if (parts[0] >= 224) return true;                                         // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return false;
}

// SSRF 防护：校验 URL/IP 是否为安全的外部公共 HTTP/HTTPS 地址
function isPrivateIpOrHost(hostname) {
  let h = (hostname || '').toLowerCase().trim();
  if (!h) return true;
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.slice(1, -1);
  }
  const zoneIdx = h.indexOf('%');
  if (zoneIdx >= 0) h = h.slice(0, zoneIdx);
  if (!h) return true;

  if (h === 'localhost' || h.endsWith('.localhost') || h === '127.0.0.1' || h === '::1' || h === '0.0.0.0') return true;
  if (h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home.arpa')) return true;

  if (net.isIPv4(h)) {
    return isPrivateIPv4(h);
  }

  if (net.isIPv6(h)) {
    if (h === '::1' || h === '::' || h === '0:0:0:0:0:0:0:1' || h === '0:0:0:0:0:0:0:0') return true;
    const mappedDot = h.match(/^(?:0{0,4}:){0,5}::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mappedDot) return isPrivateIPv4(mappedDot[1]);
    const mappedHex = h.match(/^(?:0{0,4}:){0,5}::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1], 16);
      const lo = parseInt(mappedHex[2], 16);
      const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateIPv4(v4);
    }
    const firstHextet = h.split(':')[0] || '';
    if (/^fe[89ab][0-9a-f]?$/.test(firstHextet)) return true; // fe80::/10 link-local
    if (/^f[cd][0-9a-f]{0,2}$/.test(firstHextet)) return true; // fc00::/7 ULA
    if (/^ff[0-9a-f]{0,2}$/.test(firstHextet)) return true;   // ff00::/8 multicast
    if (firstHextet === '100' && h.startsWith('100::')) return true;
  }

  return false;
}

function maskWebhookForLog(rawUrl) {
  const s = String(rawUrl || '');
  if (!s) return '';
  try {
    const clean = s.split('@SEC')[0].trim();
    const u = new URL(clean);
    return `${u.protocol}//${u.host}${u.pathname.slice(0, 24)}${u.pathname.length > 24 ? '…' : ''}`;
  } catch (e) {
    return s.length > 10 ? s.slice(0, 4) + '****' + s.slice(-3) : '****';
  }
}

function isValidWebhookTarget(channel, rawTarget) {
  if (!rawTarget || typeof rawTarget !== 'string') return false;
  const target = rawTarget.trim();
  if (!target) return false;

  const ch = channel || 'webhook';
  if (ch === 'serverchan' || ch === 'pushplus') {
    return /^[\w\-]{6,128}$/.test(target);
  }
  if (ch === 'telegram') {
    return /^[\w\-:]+@[\w\-]+$/.test(target);
  }
  if (ch === 'dingtalk' && /^[a-zA-Z0-9_\-]{32,128}$/.test(target)) {
    return true;
  }

  try {
    let checkUrl = target;
    if (ch === 'dingtalk' && target.includes('@SEC')) {
      checkUrl = target.split('@SEC')[0].trim();
    } else if (ch === 'feishu' && target.includes('@')) {
      const idx = target.lastIndexOf('@');
      checkUrl = target.slice(0, idx).trim();
    }
    const u = new URL(checkUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if (isPrivateIpOrHost(u.hostname)) return false;
    return true;
  } catch (e) {
    return false;
  }
}

function isValidWebhookUrl(rawUrl) {
  return isValidWebhookTarget('webhook', rawUrl);
}

async function assertSafePublicUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('仅允许 HTTP/HTTPS 协议');
  }
  if (u.username || u.password) {
    throw new Error('禁止 URL 包含身份认证段');
  }
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateIpOrHost(host)) {
    throw new Error('拒绝访问内网或私有地址');
  }
  if (!net.isIP(host)) {
    const records = await dns.promises.lookup(host, { all: true });
    if (!records || records.length === 0) {
      throw new Error('目标域名解析失败');
    }
    for (const r of records) {
      if (isPrivateIpOrHost(r.address)) {
        throw new Error(`安全拦截：目标域名解析到私有/内网 IP (${r.address})`);
      }
    }
  }
  return u.toString();
}

function canUserAccessAccount(session, account) {
  if (!session || !account) return false;
  if (session.role === 'admin') return true;
  return account.ownerId === session.userId;
}

function escapeHtmlServer(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(val) {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/** 脱敏账号对象用于 API 返回：绝不向前端/轮询接口下发明文云账号密码或上游会话密钥 */
function sanitizeAccountForApi(acc) {
  if (!acc || typeof acc !== 'object') return acc;
  const { password, savedLoginInfo, _smsCodeKey, ...safe } = acc;
  safe.hasPassword = Boolean(password);
  return safe;
}

function buildAuthCookieHeader(token, remember = false, isSecure = false) {
  const parts = [
    `token=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax'
  ];
  if (remember) parts.push(`Max-Age=${30 * 24 * 3600}`);
  if (isSecure) parts.push('Secure');
  return parts.join('; ');
}

function buildClearCookieHeader() {
  return 'token=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0';
}

function isRequestHttps(req) {
  return !!(req?.socket?.encrypted || String(req?.headers?.['x-forwarded-proto'] || '').toLowerCase() === 'https');
}

function jsonResponse(res, data, statusCode = 200, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function parseJsonBody(req, maxBytes = MAX_JSON_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(val);
    };
    req.on('data', chunk => {
      total += chunk.length;
      if (total > maxBytes) {
        const err = new Error('请求体过大');
        err.statusCode = 413;
        try { req.destroy(); } catch (e) {}
        finish(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('error', err => finish(err));
    req.on('aborted', () => finish(new Error('请求已中止')));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      try {
        const parsed = JSON.parse(body || '{}');
        finish(null, parsed && typeof parsed === 'object' ? parsed : {});
      } catch (e) {
        finish(null, {});
      }
    });
  });
}

function isSameOriginForCookieCsrf(req) {
  const host = String(req.headers.host || '').toLowerCase();
  if (!host) return false;
  const origin = req.headers.origin;
  if (origin) {
    try {
      return new URL(origin).host.toLowerCase() === host;
    } catch (e) {
      return false;
    }
  }
  const referer = req.headers.referer;
  if (referer) {
    try {
      return new URL(referer).host.toLowerCase() === host;
    } catch (e) {
      return false;
    }
  }
  return true;
}

module.exports = {
  MAX_JSON_BODY_BYTES,
  MAX_PROXY_BODY_BYTES,
  md5,
  sha256,
  generateDeviceCode,
  fetchWithTimeout,
  isPrivateIPv4,
  isPrivateIpOrHost,
  maskWebhookForLog,
  isValidWebhookTarget,
  isValidWebhookUrl,
  assertSafePublicUrl,
  canUserAccessAccount,
  escapeHtmlServer,
  safeJsonForScript,
  sanitizeAccountForApi,
  buildAuthCookieHeader,
  buildClearCookieHeader,
  isRequestHttps,
  jsonResponse,
  parseJsonBody,
  isSameOriginForCookieCsrf
};
