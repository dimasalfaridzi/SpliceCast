'use strict';

const crypto = require('crypto');
const net = require('net');
const { URL } = require('url');

// Ephemeral per-process salt for hashed IPs when no external salt is configured.
const PROCESS_IP_SALT = process.env.SPLICECAST_IP_HASH_SALT || crypto.randomBytes(32).toString('hex');

const SENSITIVE_QUERY_KEY_RE = /^(token|api[_-]?key|key|secret|auth|pass(word)?|sig(nature)?|access[_-]?token|client[_-]?secret|session|jwt)$/i;

function getPrivacyIpMode() {
  const mode = String(process.env.SPLICECAST_PRIVACY_IP_MODE || 'masked').trim().toLowerCase();
  return ['masked', 'hashed', 'full', 'none'].includes(mode) ? mode : 'masked';
}

function getPrivacyStoreUa() {
  return process.env.SPLICECAST_PRIVACY_STORE_UA !== '0';
}

function getPrivacyForwardIpToVast() {
  return process.env.SPLICECAST_FORWARD_IP_TO_VAST !== '0';
}

function maskIp(ip) {
  const raw = String(ip || '').trim();
  const clean = raw.startsWith('::ffff:') ? raw.slice(7) : raw;
  const family = net.isIP(clean);
  if (family === 4) {
    const parts = clean.split('.');
    parts[3] = '0';
    return parts.join('.');
  }
  if (family === 6) {
    const lower = clean.toLowerCase();
    // Expand compressed groups to preserve first 48 bits (/48)
    const halves = lower.split('::');
    if (halves.length === 2) {
      const left = halves[0] ? halves[0].split(':') : [];
      const right = halves[1] ? halves[1].split(':') : [];
      const missing = Math.max(0, 8 - left.length - right.length);
      const full = [...left, ...Array(missing).fill('0'), ...right];
      return `${full.slice(0, 3).join(':')}::`;
    }
    const groups = lower.split(':');
    return `${groups.slice(0, 3).join(':')}::`;
  }
  return '';
}

function formatIpForStorage(ip, modeOverride = null) {
  const clean = String(ip || '').trim().replace(/^::ffff:/i, '');
  if (!clean) return '';
  const mode = modeOverride ? String(modeOverride).trim().toLowerCase() : getPrivacyIpMode();
  if (mode === 'none') return '';
  if (mode === 'full') return clean;
  if (mode === 'hashed') {
    const digest = crypto
      .createHash('sha256')
      .update(`${PROCESS_IP_SALT}::${clean}`)
      .digest('hex')
      .slice(0, 16);
    return `ip_${digest}`;
  }
  return maskIp(clean);
}

function formatUaForStorage(ua, storeUaOverride = null) {
  const enabled = storeUaOverride === null ? getPrivacyStoreUa() : Boolean(storeUaOverride);
  if (!enabled) return '';
  return String(ua || '').slice(0, 1024);
}

function sanitizeUrlForDisplay(urlStr) {
  if (!urlStr) return '';
  const raw = String(urlStr).trim();
  try {
    const u = new URL(raw);
    if (u.username) u.username = '';
    if (u.password) u.password = '';
    for (const key of Array.from(u.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEY_RE.test(key)) {
        u.searchParams.set(key, '[REDACTED]');
      }
    }
    return u.toString();
  } catch (_) {
    return raw.replace(/([?&](?:token|api[_-]?key|key|secret|auth|pass(?:word)?|sig(?:nature)?|access[_-]?token|client[_-]?secret|session|jwt)=)[^&#]*/gi, '$1[REDACTED]');
  }
}

module.exports = {
  getPrivacyIpMode,
  getPrivacyStoreUa,
  getPrivacyForwardIpToVast,
  maskIp,
  formatIpForStorage,
  formatUaForStorage,
  sanitizeUrlForDisplay,
};
