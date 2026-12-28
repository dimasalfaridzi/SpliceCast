'use strict';

const http = require('http');
const https = require('https');
const {
  SPLICECAST_VERSION,
  sharedHttpAgent,
  sharedHttpsAgent,
} = require('../config/env');
const { isPublicIp, validateOutboundUrl } = require('../security/ssrf');

async function fireVastBeacon(urlStr, eventName, station, listenerCtx = null) {
  try {
    const validated = await validateOutboundUrl(urlStr);
    const u = validated.url;
    const lib = u.protocol === 'https:' ? https : http;
    const headers = {
      'User-Agent': (listenerCtx && listenerCtx.userAgent) || `Mozilla/5.0 (compatible; SpliceCast-Beacon/${SPLICECAST_VERSION})`,
    };
    if (listenerCtx && isPublicIp(listenerCtx.clientIp)) {
      headers['X-Forwarded-For'] = listenerCtx.clientIp;
      headers['X-Real-IP'] = listenerCtx.clientIp;
    }
    if (listenerCtx && listenerCtx.refererUrl) {
      headers['Referer'] = listenerCtx.refererUrl;
    }

    const req = lib.get(u, {
      timeout: 4000,
      agent: u.protocol === 'https:' ? sharedHttpsAgent : sharedHttpAgent,
      headers,
    }, (res) => {
      res.resume();
      console.log(`📡 VAST beacon fired: ${eventName} → HTTP ${res.statusCode} [${station}]`);
    });
    req.on('timeout', () => { req.destroy(); });
    req.on('error', (err) => {
      console.error(`⚠️ VAST beacon error (${eventName}):`, err.message);
    });
    req.end();
  } catch (err) {
    console.error(`⚠️ VAST beacon safety rejection (${eventName}):`, err.message);
  }
}

module.exports = {
  fireVastBeacon,
};
