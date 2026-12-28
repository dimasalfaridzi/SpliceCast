'use strict';

const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const { URL } = require('url');
const {
  ALLOW_PRIVATE_NETWORKS,
  SPLICECAST_VERSION,
  VAST_REQUEST_TIMEOUT_MS,
  sharedHttpAgent,
  sharedHttpsAgent,
} = require('../config/env');

const dnsSafetyCache = new Map(); // hostname -> { ip, expiresAt }
const DNS_CACHE_TTL_MS = 60 * 1000;

function isPublicIp(ip) {
  if (!ip) return false;
  if (/^127\./.test(ip)) return false;
  if (/^10\./.test(ip)) return false;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip)) return false;
  if (/^192\.168\./.test(ip)) return false;
  if (/^169\.254\./.test(ip)) return false; // Cloud metadata endpoints
  if (/^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\./.test(ip)) return false; // CGNAT
  if (/^0\./.test(ip) || /^224\./.test(ip) || /^240\./.test(ip)) return false;
  if (ip === '::1') return false;
  if (/^fe80:/i.test(ip) || /^fc00:/i.test(ip) || /^fd00:/i.test(ip)) return false;
  return true;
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

  const hostname = u.hostname.toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    if (!ALLOW_PRIVATE_NETWORKS) throw new Error(`Access to '${hostname}' is rejected.`);
  }

  if (net.isIP(hostname)) {
    if (!ALLOW_PRIVATE_NETWORKS && !isPublicIp(hostname)) {
      throw new Error(`Outbound destination IP '${hostname}' is private or reserved.`);
    }
    return { url: u, ip: hostname };
  }

  if (!ALLOW_PRIVATE_NETWORKS) {
    const now = Date.now();
    const cached = dnsSafetyCache.get(hostname);
    if (cached && cached.expiresAt > now) {
      return { url: u, ip: cached.ip };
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
      if (dnsSafetyCache.size > 500) dnsSafetyCache.clear();
      dnsSafetyCache.set(hostname, { ip: records[0].address, expiresAt: now + DNS_CACHE_TTL_MS });
      return { url: u, ip: records[0].address };
    } catch (err) {
      throw new Error(`DNS safety check failed for '${hostname}': ${err.message}`);
    }
  }

  return { url: u, ip: hostname };
}

function fetchUrl(urlStr, options = {}) {
  const opts = typeof options === 'number' ? { timeoutMs: options } : (options || {});
  return new Promise(async (resolve, reject) => {
    let validated;
    try {
      validated = await validateOutboundUrl(urlStr);
    } catch (err) {
      return reject(err);
    }

    const u = validated.url;
    const lib = u.protocol === 'https:' ? https : http;
    const timeoutMs = opts.timeoutMs || VAST_REQUEST_TIMEOUT_MS;
    const maxBytes = opts.maxBytes || 15 * 1024 * 1024;
    const reqOptions = {
      method: opts.method || 'GET',
      hostname: u.hostname,
      port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search,
      headers: {
        'User-Agent': `SpliceCast/${SPLICECAST_VERSION}`,
        ...(opts.headers || {}),
      },
      agent: u.protocol === 'https:' ? sharedHttpsAgent : sharedHttpAgent,
      timeout: timeoutMs,
    };

    const req = lib.request(reqOptions, (res) => {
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
        body: res,
        text: () => readWithLimit(true),
        buffer: () => readWithLimit(false),
      });
    });

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`HTTP request timeout after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.end();
  });
}

module.exports = {
  isPublicIp,
  validateOutboundUrl,
  fetchUrl,
};
