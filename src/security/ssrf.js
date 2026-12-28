'use strict';

const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const { URL } = require('url');
const {
  SPLICECAST_VERSION,
  VAST_REQUEST_TIMEOUT_MS,
  MAX_OUTBOUND_REDIRECTS,
  sharedHttpAgent,
  sharedHttpsAgent,
} = require('../config/env');
const { ipv4ToInt, expandIpv6 } = require('./proxy-trust');
const { sanitizeUrlForDisplay } = require('./privacy');

const dnsSafetyCache = new Map(); // hostname -> { ip, family, expiresAt }
const DNS_CACHE_TTL_MS = 60 * 1000;

const IPV4_NON_PUBLIC_RANGES = [
  ['0.0.0.0', 8],          // "This host on this network"
  ['10.0.0.0', 8],         // RFC1918
  ['100.64.0.0', 10],      // CGNAT RFC6598
  ['127.0.0.0', 8],        // Loopback
  ['169.254.0.0', 16],     // Link-local & cloud metadata
  ['172.16.0.0', 12],      // RFC1918
  ['192.0.0.0', 24],       // IETF protocol assignments
  ['192.0.2.0', 24],       // TEST-NET-1
  ['192.168.0.0', 16],     // RFC1918
  ['198.18.0.0', 15],      // Benchmarking
  ['224.0.0.0', 4],        // Multicast
  ['240.0.0.0', 4],        // Reserved + broadcast
].map(([addr, prefix]) => {
  const ipInt = ipv4ToInt(addr);
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  return { net: (ipInt & mask) >>> 0, mask };
});

const IPV6_NON_PUBLIC_RANGES = [
  ['::', 128],             // Unspecified
  ['::1', 128],            // Loopback
  ['fc00::', 7],           // Unique local (fc00:: - fdff::)
  ['fe80::', 10],          // Link-local
  ['fec0::', 10],          // Deprecated site-local
  ['ff00::', 8],           // Multicast
  ['64:ff9b::', 96],       // NAT64 well-known prefix
  ['100::', 64],           // Discard-only
  ['2001:db8::', 32],      // Documentation
].map(([addr, prefix]) => {
  const ipBig = expandIpv6(addr);
  const mask = prefix === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << BigInt(128 - prefix)) - 1n));
  return { net: ipBig & mask, mask };
});

function isAllowPrivateEnabled() {
  return process.env.SPLICECAST_ALLOW_PRIVATE === '1' || process.env.SSAI_ALLOW_PRIVATE === '1';
}

function getAllowedPrivateHosts() {
  return (process.env.SPLICECAST_ALLOWED_PRIVATE_HOSTS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function isHostAllowlisted(hostname) {
  const h = String(hostname || '').toLowerCase();
  const list = getAllowedPrivateHosts();
  if (!h || list.length === 0) return false;
  return list.includes(h);
}

function isPublicIpv4Int(ipInt) {
  return !IPV4_NON_PUBLIC_RANGES.some((r) => ((ipInt & r.mask) >>> 0) === r.net);
}

function isPublicIp(ip) {
  if (!ip) return false;
  let clean = String(ip).trim();
  if (!clean) return false;
  if (clean.startsWith('[') && clean.endsWith(']')) clean = clean.slice(1, -1);
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  const family = net.isIP(clean);
  if (family === 4) {
    const ipInt = ipv4ToInt(clean);
    return ipInt !== null && isPublicIpv4Int(ipInt);
  }
  if (family === 6) {
    const ipBig = expandIpv6(clean);
    if (ipBig === null) return false;
    // Unwrap IPv4-mapped IPv6 addresses (::ffff:0:0/96) — covers dotted and hex forms!
    const v4MappedPrefix = 0xFFFF00000000n;
    if ((ipBig >> 32n) === 0xFFFFn) {
      const embeddedV4 = Number(ipBig & 0xFFFFFFFFn) >>> 0;
      return isPublicIpv4Int(embeddedV4);
    }
    // Also reject IPv4-compatible IPv6 (::/96 excluding :: and ::1 already blocked)
    if ((ipBig >> 32n) === 0n) {
      return false;
    }
    if ((ipBig & v4MappedPrefix) === v4MappedPrefix && (ipBig >> 48n) === 0n) {
      const embeddedV4 = Number(ipBig & 0xFFFFFFFFn) >>> 0;
      return isPublicIpv4Int(embeddedV4);
    }
    return !IPV6_NON_PUBLIC_RANGES.some((r) => (ipBig & r.mask) === r.net);
  }
  return false;
}

function createPinnedLookup(validatedIp, validatedFamily = 0) {
  const family = validatedFamily || net.isIP(validatedIp) || 4;
  return function pinnedLookup(_hostname, opts, cb) {
    const callback = typeof opts === 'function' ? opts : cb;
    const wantAll = Boolean(opts && typeof opts === 'object' && opts.all);
    if (wantAll) {
      return process.nextTick(() => callback(null, [{ address: validatedIp, family }]));
    }
    return process.nextTick(() => callback(null, validatedIp, family));
  };
}

async function validateOutboundUrl(urlStr) {
  let u;
  try {
    u = new URL(urlStr);
  } catch (err) {
    throw new Error(`Invalid URL: ${err.message}`);
  }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error(`Protocol '${u.protocol}' rejected. Only http: and https: allowed.`);
  }

  if (u.username || u.password) {
    throw new Error('Embedded credentials in URLs are rejected.');
  }

  const rawHostname = u.hostname.toLowerCase();
  const hostname = rawHostname.startsWith('[') && rawHostname.endsWith(']')
    ? rawHostname.slice(1, -1)
    : rawHostname;
  const bypassPrivate = isAllowPrivateEnabled() || isHostAllowlisted(hostname);

  if ((hostname === 'localhost' || hostname.endsWith('.localhost')) && !bypassPrivate) {
    throw new Error(`Access to '${hostname}' is rejected.`);
  }

  const literalFamily = net.isIP(hostname);
  if (literalFamily) {
    if (!bypassPrivate && !isPublicIp(hostname)) {
      throw new Error(`Outbound destination IP '${hostname}' is private or reserved.`);
    }
    return {
      url: u,
      ip: hostname,
      family: literalFamily,
      lookup: createPinnedLookup(hostname, literalFamily),
    };
  }

  if (!bypassPrivate) {
    const now = Date.now();
    const cached = dnsSafetyCache.get(hostname);
    if (cached && cached.expiresAt > now) {
      return {
        url: u,
        ip: cached.ip,
        family: cached.family,
        lookup: createPinnedLookup(cached.ip, cached.family),
      };
    }
    try {
      const records = await dns.promises.lookup(hostname, { all: true });
      if (!records || records.length === 0) {
        throw new Error(`DNS resolution failed for host '${hostname}'.`);
      }
      for (const rec of records) {
        if (!isPublicIp(rec.address)) {
          throw new Error(`Host '${hostname}' resolved to private/reserved IP '${rec.address}'.`);
        }
      }
      const chosen = records[0];
      const family = chosen.family || net.isIP(chosen.address) || 4;
      if (dnsSafetyCache.size > 500) dnsSafetyCache.clear();
      dnsSafetyCache.set(hostname, { ip: chosen.address, family, expiresAt: now + DNS_CACHE_TTL_MS });
      return {
        url: u,
        ip: chosen.address,
        family,
        lookup: createPinnedLookup(chosen.address, family),
      };
    } catch (err) {
      throw new Error(`DNS safety check failed for '${hostname}': ${err.message}`);
    }
  }

  return {
    url: u,
    ip: hostname,
    family: 0,
    lookup: undefined,
  };
}

function fetchUrl(urlStr, options = {}) {
  const opts = typeof options === 'number' ? { timeoutMs: options } : (options || {});
  const maxRedirects = opts.maxRedirects !== undefined ? opts.maxRedirects : MAX_OUTBOUND_REDIRECTS;
  const redirectDepth = opts._redirectDepth || 0;

  return new Promise(async (resolve, reject) => {
    let validated;
    try {
      validated = await validateOutboundUrl(urlStr);
    } catch (err) {
      return reject(err);
    }

    const u = validated.url;
    const isHttps = u.protocol === 'https:';
    const lib = isHttps ? https : http;
    const timeoutMs = opts.timeoutMs || VAST_REQUEST_TIMEOUT_MS;
    const maxBytes = opts.maxBytes || 15 * 1024 * 1024;
    const bareHost = u.hostname.replace(/^\[|\]$/g, '');

    const reqOptions = {
      method: opts.method || 'GET',
      hostname: bareHost,
      port: u.port || (isHttps ? 443 : 80),
      path: u.pathname + u.search,
      headers: {
        'User-Agent': `SpliceCast/${SPLICECAST_VERSION}`,
        ...(opts.headers || {}),
      },
      agent: isHttps ? sharedHttpsAgent : sharedHttpAgent,
      ...(validated.lookup ? { lookup: validated.lookup } : {}),
      ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
      timeout: timeoutMs,
    };

    const req = lib.request(reqOptions, (res) => {
      if (
        [301, 302, 303, 307, 308].includes(res.statusCode) &&
        res.headers &&
        res.headers.location &&
        redirectDepth < maxRedirects
      ) {
        let nextUrl;
        try {
          nextUrl = new URL(res.headers.location, u).toString();
        } catch (err) {
          res.resume();
          return reject(new Error(`Invalid redirect URL: ${err.message}`));
        }
        res.resume();
        fetchUrl(nextUrl, { ...opts, _redirectDepth: redirectDepth + 1 })
          .then(resolve)
          .catch(reject);
        return;
      }

      res.setTimeout(timeoutMs, () => {
        res.destroy(new Error(`HTTP response timeout after ${timeoutMs}ms`));
      });

      const readWithLimit = (asText) => new Promise((resVal, rejVal) => {
        const chunks = [];
        let total = 0;
        res.on('data', (d) => {
          total += d.length;
          if (total > maxBytes) {
            res.destroy();
            rejVal(new Error(`Response limit exceeded (${maxBytes} bytes)`));
            return;
          }
          chunks.push(d);
        });
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resVal(asText ? buf.toString('utf8') : buf);
        });
        res.on('error', rejVal);
      });

      resolve({
        ok: res.statusCode >= 200 && res.statusCode < 300,
        status: res.statusCode,
        headers: res.headers,
        finalUrl: u.toString(),
        body: res,
        text: () => readWithLimit(true),
        buffer: () => readWithLimit(false),
      });
    });

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`HTTP request timeout after ${timeoutMs}ms (${sanitizeUrlForDisplay(urlStr)})`));
    });
    req.on('error', reject);
    req.end();
  });
}

module.exports = {
  isPublicIp,
  isAllowPrivateEnabled,
  isHostAllowlisted,
  createPinnedLookup,
  validateOutboundUrl,
  fetchUrl,
};
