'use strict';

const fs = require('fs');
const crypto = require('crypto');
const { isLoopbackIp, normalizeIp } = require('./proxy-trust');

function getConfiguredAdminToken() {
  const envToken = (process.env.SPLICECAST_ADMIN_TOKEN || process.env.SSAI_ADMIN_TOKEN || '').trim();
  if (envToken) return envToken;

  const tokenFile = (process.env.SPLICECAST_ADMIN_TOKEN_FILE || '').trim();
  if (tokenFile) {
    try {
      const fromFile = fs.readFileSync(tokenFile, 'utf8').trim();
      if (fromFile) return fromFile;
    } catch (err) {
      console.error(`⚠️ Failed to read SPLICECAST_ADMIN_TOKEN_FILE (${tokenFile}): ${err.message}`);
    }
  }
  return '';
}

function isInsecureLocalAdminAllowed() {
  return process.env.SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN === '1';
}

function timingSafeTokenMatch(provided, expected) {
  if (!provided || !expected) return false;
  const hProvided = crypto.createHash('sha256').update(String(provided)).digest();
  const hExpected = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(hProvided, hExpected);
}

function extractRequestAdminToken(req) {
  const headers = (req && req.headers) || {};
  const authHeader = String(headers.authorization || '').trim();
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const xToken = String(headers['x-admin-token'] || '').trim();
  return xToken;
}

function hasForwardingHeaders(req) {
  const headers = (req && req.headers) || {};
  return Boolean(
    headers['x-forwarded-for'] ||
    headers['cf-connecting-ip'] ||
    headers['true-client-ip'] ||
    headers['x-real-ip'] ||
    headers.forwarded
  );
}

function sendJsonError(res, statusCode, message, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify({ ok: false, error: message }));
}

function authorizeAdminRequest(req, res) {
  const configuredToken = getConfiguredAdminToken();

  if (configuredToken) {
    const provided = extractRequestAdminToken(req);
    if (!provided || !timingSafeTokenMatch(provided, configuredToken)) {
      sendJsonError(res, 401, 'Unauthorized', {
        'WWW-Authenticate': 'Bearer realm="SpliceCast Admin"',
      });
      return false;
    }
    return true;
  }

  // Fail closed unless explicitly opted in for direct loopback-only access.
  if (isInsecureLocalAdminAllowed()) {
    const directIp = normalizeIp(req && req.socket && req.socket.remoteAddress);
    if (isLoopbackIp(directIp) && !hasForwardingHeaders(req)) {
      return true;
    }
  }

  sendJsonError(
    res,
    503,
    'Admin API disabled: configure SPLICECAST_ADMIN_TOKEN or SPLICECAST_ADMIN_TOKEN_FILE'
  );
  return false;
}

function requireHttpMethod(req, res, allowedMethods) {
  const method = String((req && req.method) || 'GET').toUpperCase();
  const list = Array.isArray(allowedMethods)
    ? allowedMethods.map((m) => String(m).toUpperCase())
    : [String(allowedMethods).toUpperCase()];
  if (list.includes(method)) {
    return true;
  }
  sendJsonError(res, 405, `Method ${method} not allowed`, {
    Allow: list.join(', '),
  });
  return false;
}

function logAdminAuthStartupWarnings() {
  const token = getConfiguredAdminToken();
  if (!token) {
    if (isInsecureLocalAdminAllowed()) {
      console.warn(
        '⚠️ [SECURITY WARNING] SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN=1 is enabled without SPLICECAST_ADMIN_TOKEN. Direct loopback requests can access admin endpoints.'
      );
    } else {
      console.warn(
        'ℹ️ [SECURITY] No SPLICECAST_ADMIN_TOKEN configured. Administrative endpoints will return 503 (fail-closed).'
      );
    }
  }
}

module.exports = {
  getConfiguredAdminToken,
  isInsecureLocalAdminAllowed,
  timingSafeTokenMatch,
  extractRequestAdminToken,
  authorizeAdminRequest,
  requireHttpMethod,
  logAdminAuthStartupWarnings,
};
