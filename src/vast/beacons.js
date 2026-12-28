'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const {
  SPLICECAST_VERSION,
  sharedHttpAgent,
  sharedHttpsAgent,
} = require('../config/env');
const { isPublicIp, validateOutboundUrl } = require('../security/ssrf');
const { getPrivacyForwardIpToVast, sanitizeUrlForDisplay } = require('../security/privacy');

async function fireVastBeacon(urlStr, eventName, station, listenerCtx = null) {
  try {
    const validated = await validateOutboundUrl(urlStr);
    const u = validated.url;
    const isHttps = u.protocol === 'https:';
    const lib = isHttps ? https : http;
    const bareHost = u.hostname.replace(/^\[|\]$/g, '');
    const headers = {
      'User-Agent': (listenerCtx && listenerCtx.userAgent) || `Mozilla/5.0 (compatible; SpliceCast-Beacon/${SPLICECAST_VERSION})`,
    };
    if (getPrivacyForwardIpToVast() && listenerCtx && isPublicIp(listenerCtx.clientIp)) {
      headers['X-Forwarded-For'] = listenerCtx.clientIp;
      headers['X-Real-IP'] = listenerCtx.clientIp;
    }
    if (listenerCtx && listenerCtx.refererUrl) {
      headers['Referer'] = listenerCtx.refererUrl;
    }

    const req = lib.get(u, {
      timeout: 4000,
      agent: isHttps ? sharedHttpsAgent : sharedHttpAgent,
      ...(validated.lookup ? { lookup: validated.lookup } : {}),
      ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
      headers,
    }, (res) => {
      res.resume();
      console.log(`📡 VAST beacon fired: ${eventName} → HTTP ${res.statusCode} [${station}]`);
    });
    req.on('timeout', () => { req.destroy(); });
    req.on('error', (err) => {
      console.error(`⚠️ VAST beacon error (${eventName}, ${sanitizeUrlForDisplay(urlStr)}):`, err.message);
    });
    req.end();
  } catch (err) {
    console.error(`⚠️ VAST beacon safety rejection (${eventName}, ${sanitizeUrlForDisplay(urlStr)}):`, err.message);
  }
}

module.exports = {
  fireVastBeacon,
};
