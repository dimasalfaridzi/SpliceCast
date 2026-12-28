'use strict';

const { URL } = require('url');

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function resolveVastMacros(templateUrl, ctx = {}) {
  if (!templateUrl) return '';
  const refererHostOrDomain = ctx.refererHost || ctx.sourcePlatform || '';
  const nowStr = String(Date.now());
  const macros = {
    '\\[IP\\]': encodeURIComponent(ctx.clientIp || ''),
    '\\[CLIENTIP\\]': encodeURIComponent(ctx.clientIp || ''),
    '\\[UA\\]': encodeURIComponent(ctx.userAgent || ''),
    '\\[USERAGENT\\]': encodeURIComponent(ctx.userAgent || ''),
    '\\[TIMESTAMP\\]': nowStr,
    '\\[CB\\]': nowStr,
    '\\[CACHEBUSTING\\]': nowStr,
    '\\[STATION\\]': encodeURIComponent(ctx.stationSlug || ''),
    '\\[PLACEMENT\\]': encodeURIComponent(ctx.placement || 'mid_roll'),
    '\\[CITY\\]': encodeURIComponent(ctx.city || ''),
    '\\[PROVINCE\\]': encodeURIComponent(ctx.province || ''),
    '\\[REGION\\]': encodeURIComponent(ctx.province || ''),
    '\\[COUNTRY\\]': encodeURIComponent(ctx.country || ''),
    '\\[LAT\\]': encodeURIComponent(ctx.latitude || ''),
    '\\[LON\\]': encodeURIComponent(ctx.longitude || ''),
    '\\[AGE\\]': encodeURIComponent(ctx.age || ''),
    '\\[AGE_GROUP\\]': encodeURIComponent(ctx.age || ''),
    '\\[GENDER\\]': encodeURIComponent(ctx.gender || ''),
    '\\[UID\\]': encodeURIComponent(ctx.uid || ctx.listenerId || ''),
    '\\[LISTENER_ID\\]': encodeURIComponent(ctx.listenerId || ''),
    '\\[INTERESTS\\]': encodeURIComponent(ctx.interests || ''),
    '\\[SRC\\]': encodeURIComponent(ctx.src || ctx.sourcePlatform || ''),
    '\\[SOURCE\\]': encodeURIComponent(ctx.sourcePlatform || ''),
    '\\[APP_NAME\\]': encodeURIComponent(ctx.sourcePlatform || ''),
    '\\[REFERER\\]': encodeURIComponent(ctx.refererUrl || ''),
    '\\[REFERRER\\]': encodeURIComponent(ctx.refererUrl || ''),
    '\\[REFERER_HOST\\]': encodeURIComponent(refererHostOrDomain),
    '\\[DOMAIN\\]': encodeURIComponent(refererHostOrDomain),
    '\\[PAGE_URL\\]': encodeURIComponent(ctx.pageUrl || ctx.refererUrl || ''),
    '\\[GENRE\\]': encodeURIComponent(ctx.genre || ''),
    '\\[DEVICE\\]': encodeURIComponent(ctx.deviceType || ''),
    '\\[SLOT\\]': encodeURIComponent(ctx.slot || ''),
  };

  let resolved = String(templateUrl);
  for (const [k, v] of Object.entries(macros)) {
    resolved = resolved.replace(new RegExp(k, 'gi'), v);
  }

  // Substitute dynamic custom audience fields via [CUSTOM:<key>] or [<key>]
  if (ctx.custom && typeof ctx.custom === 'object') {
    for (const [rawKey, rawVal] of Object.entries(ctx.custom)) {
      const key = String(rawKey || '').trim();
      if (!key) continue;
      const encodedVal = encodeURIComponent(rawVal === undefined || rawVal === null ? '' : String(rawVal));
      const escaped = escapeRegExp(key);
      resolved = resolved.replace(new RegExp(`\\[CUSTOM:${escaped}\\]`, 'gi'), encodedVal);
      resolved = resolved.replace(new RegExp(`\\[${escaped}\\]`, 'gi'), encodedVal);
    }
  }

  return resolved;
}

function lookupForwardValue(ctx, sourceKey) {
  if (!ctx || !sourceKey) return '';
  const key = String(sourceKey).trim();
  if (!key) return '';

  if (key.startsWith('custom.')) {
    const customKey = key.slice(7);
    return ctx.custom && Object.prototype.hasOwnProperty.call(ctx.custom, customKey)
      ? String(ctx.custom[customKey] ?? '')
      : '';
  }

  if (Object.prototype.hasOwnProperty.call(ctx, key) && key !== 'custom' && key !== 'ipGeo') {
    const val = ctx[key];
    return val === undefined || val === null ? '' : String(val);
  }

  if (ctx.custom && Object.prototype.hasOwnProperty.call(ctx.custom, key)) {
    const val = ctx.custom[key];
    return val === undefined || val === null ? '' : String(val);
  }

  return '';
}

function parseForwardParamsSpec(spec) {
  const entries = [];
  if (!spec) return entries;

  if (Array.isArray(spec)) {
    for (const item of spec) {
      const raw = String(item || '').trim();
      if (!raw) continue;
      const eqIdx = raw.indexOf('=');
      if (eqIdx > 0) {
        const paramKey = raw.slice(0, eqIdx).trim();
        const sourceKey = raw.slice(eqIdx + 1).trim();
        if (paramKey && sourceKey) entries.push([paramKey, sourceKey]);
      } else {
        entries.push([raw, raw]);
      }
    }
    return entries;
  }

  if (typeof spec === 'string') {
    return parseForwardParamsSpec(spec.split(','));
  }

  if (typeof spec === 'object') {
    for (const [paramKey, sourceKey] of Object.entries(spec)) {
      const k = String(paramKey || '').trim();
      const s = String(sourceKey || '').trim();
      if (k && s) entries.push([k, s]);
    }
  }

  return entries;
}

function buildVastRequestUrl(templateUrl, ctx = {}, forwardParams = null) {
  if (!templateUrl) return '';
  const resolved = resolveVastMacros(templateUrl, ctx);
  const entries = parseForwardParamsSpec(forwardParams);
  if (entries.length === 0) return resolved;

  let u;
  try {
    u = new URL(resolved);
  } catch (_) {
    return resolved;
  }

  for (const [paramKey, sourceKey] of entries) {
    const val = lookupForwardValue(ctx, sourceKey).trim();
    if (!val) continue;
    if (!u.searchParams.has(paramKey)) {
      u.searchParams.set(paramKey, val);
    }
  }

  return u.toString();
}

module.exports = {
  resolveVastMacros,
  parseForwardParamsSpec,
  buildVastRequestUrl,
};
