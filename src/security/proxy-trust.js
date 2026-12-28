'use strict';

const net = require('net');

const LOOPBACK_CIDRS = ['127.0.0.0/8', '::1/128'];

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function expandIpv6(ip) {
  let clean = ip.toLowerCase();
  // Strip zone index if present (e.g. fe80::1%eth0)
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  // Convert trailing IPv4 dotted-quad (e.g. ::ffff:127.0.0.1) to two hex hextets
  const lastColon = clean.lastIndexOf(':');
  if (lastColon !== -1 && clean.slice(lastColon + 1).includes('.')) {
    const v4Int = ipv4ToInt(clean.slice(lastColon + 1));
    if (v4Int === null) return null;
    const hi = ((v4Int >>> 16) & 0xFFFF).toString(16);
    const lo = (v4Int & 0xFFFF).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = clean.split(':');
  }
  if (groups.length !== 8) return null;

  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function parseCidr(entry) {
  const raw = String(entry || '').trim();
  if (!raw) return null;
  const slashIdx = raw.indexOf('/');
  const addrPart = (slashIdx === -1 ? raw : raw.slice(0, slashIdx)).trim().replace(/^::ffff:/i, '');
  const family = net.isIP(addrPart);
  if (family === 4) {
    const prefix = slashIdx === -1 ? 32 : parseInt(raw.slice(slashIdx + 1), 10);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
    const ipInt = ipv4ToInt(addrPart);
    if (ipInt === null) return null;
    const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
    return { family: 4, net: (ipInt & mask) >>> 0, mask };
  }
  if (family === 6) {
    const prefix = slashIdx === -1 ? 128 : parseInt(raw.slice(slashIdx + 1), 10);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    const ipBig = expandIpv6(addrPart);
    if (ipBig === null) return null;
    const mask = prefix === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << BigInt(128 - prefix)) - 1n));
    return { family: 6, net: ipBig & mask, mask };
  }
  return null;
}

function normalizeIp(raw) {
  if (!raw) return '';
  let s = String(raw).trim();
  if (!s) return '';
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (/^::ffff:/i.test(s)) {
    const mapped = s.slice(7);
    if (net.isIP(mapped) === 4) return mapped;
  }
  const zoneIdx = s.indexOf('%');
  if (zoneIdx !== -1) s = s.slice(0, zoneIdx);
  return net.isIP(s) ? s : '';
}

function ipInCidr(ip, cidrObj) {
  const norm = normalizeIp(ip);
  if (!norm || !cidrObj) return false;
  const family = net.isIP(norm);
  if (family !== cidrObj.family) return false;
  if (family === 4) {
    const ipInt = ipv4ToInt(norm);
    return ipInt !== null && ((ipInt & cidrObj.mask) >>> 0) === cidrObj.net;
  }
  const ipBig = expandIpv6(norm);
  return ipBig !== null && (ipBig & cidrObj.mask) === cidrObj.net;
}

function parseTrustedProxies(rawSpec = null) {
  const raw = rawSpec !== null
    ? String(rawSpec)
    : (process.env.SPLICECAST_TRUSTED_PROXIES !== undefined
      ? process.env.SPLICECAST_TRUSTED_PROXIES
      : 'loopback');
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed === 'none' || trimmed === 'off' || trimmed === 'false') {
    return [];
  }
  const tokens = trimmed.split(',').map((t) => t.trim()).filter(Boolean);
  const parsed = [];
  for (const tok of tokens) {
    if (tok === 'loopback') {
      for (const c of LOOPBACK_CIDRS) {
        const p = parseCidr(c);
        if (p) parsed.push(p);
      }
      continue;
    }
    const p = parseCidr(tok);
    if (p) parsed.push(p);
  }
  return parsed;
}

const LOOPBACK_PARSED = LOOPBACK_CIDRS.map(parseCidr).filter(Boolean);

function isLoopbackIp(ip) {
  const norm = normalizeIp(ip);
  if (!norm) return false;
  return LOOPBACK_PARSED.some((c) => ipInCidr(norm, c));
}

function isTrustedProxy(ip, trustedList = null) {
  const norm = normalizeIp(ip);
  if (!norm) return false;
  const list = trustedList || parseTrustedProxies();
  return list.some((c) => ipInCidr(norm, c));
}

function resolveClientIp(req, options = {}) {
  if (!req) return '';
  const headers = req.headers || {};
  const remoteRaw = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
  const directIp = normalizeIp(remoteRaw);
  const trustedList = options.trustedProxies || parseTrustedProxies();
  const trustCf = options.trustCfHeaders !== undefined
    ? Boolean(options.trustCfHeaders)
    : (process.env.SPLICECAST_TRUST_CF_HEADERS !== '0');

  if (!directIp || !isTrustedProxy(directIp, trustedList)) {
    return directIp || '127.0.0.1';
  }

  // Only trust forwarding headers when the direct socket peer is in trustedProxies.
  if (trustCf) {
    for (const key of ['cf-connecting-ip', 'true-client-ip']) {
      const candidate = normalizeIp(headers[key]);
      if (candidate) return candidate;
    }
  }

  const xReal = normalizeIp(headers['x-real-ip']);
  if (xReal && !isLoopbackIp(xReal)) return xReal;

  const xff = headers['x-forwarded-for'];
  if (xff) {
    const chain = String(xff)
      .split(',')
      .map((part) => normalizeIp(part))
      .filter(Boolean);
    // Walk right-to-left skipping trusted proxy hops so spoofed leftmost values are ignored.
    for (let i = chain.length - 1; i >= 0; i--) {
      if (!isTrustedProxy(chain[i], trustedList)) {
        return chain[i];
      }
    }
    if (chain.length > 0) return chain[0];
  }

  return directIp;
}

const VALID_HOST_HEADER_RE = /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?)(?::\d{1,5})?$/;

function isValidHostHeader(host) {
  const h = String(host || '').trim();
  if (!h || h.length > 255) return false;
  if (!VALID_HOST_HEADER_RE.test(h)) return false;
  const portMatch = /:(\d{1,5})$/.exec(h);
  if (portMatch) {
    const port = parseInt(portMatch[1], 10);
    if (port < 1 || port > 65535) return false;
  }
  return true;
}

function resolvePublicBaseUrl(req, options = {}) {
  const configured = (options.publicBaseUrl !== undefined
    ? String(options.publicBaseUrl)
    : String(process.env.SPLICECAST_PUBLIC_BASE_URL || '')).trim().replace(/\/+$/, '');
  if (configured) {
    return configured;
  }

  const headers = (req && req.headers) || {};
  const remoteRaw = req && req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
  const directIp = normalizeIp(remoteRaw);
  const trustedList = options.trustedProxies || parseTrustedProxies();
  const isTrusted = Boolean(directIp && isTrustedProxy(directIp, trustedList));

  let proto = (req && req.socket && req.socket.encrypted) ? 'https' : 'http';
  let host = '';

  if (isTrusted) {
    const fwdProto = String(headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    if (fwdProto === 'http' || fwdProto === 'https') {
      proto = fwdProto;
    }
    const fwdHost = String(headers['x-forwarded-host'] || '').split(',')[0].trim();
    if (isValidHostHeader(fwdHost)) {
      host = fwdHost;
    }
  }

  if (!host) {
    const rawHost = String(headers.host || '').trim();
    if (isValidHostHeader(rawHost)) {
      host = rawHost;
    }
  }

  if (!host) {
    const fallbackPort = options.port || parseInt(process.env.PORT || '9000', 10) || 9000;
    return `http://127.0.0.1:${fallbackPort}`;
  }

  return `${proto}://${host}`;
}

module.exports = {
  ipv4ToInt,
  expandIpv6,
  parseCidr,
  normalizeIp,
  ipInCidr,
  parseTrustedProxies,
  isLoopbackIp,
  isTrustedProxy,
  resolveClientIp,
  isValidHostHeader,
  resolvePublicBaseUrl,
};
