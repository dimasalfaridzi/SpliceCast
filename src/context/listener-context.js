'use strict';

const crypto = require('crypto');
const { URL } = require('url');
const { getAudienceConfig } = require('../config/runtime-config');
const { getRealClientIp, getGeoFromIp } = require('./geo');

const DEFAULT_SOURCE_DOMAINS = {
  radio_garden: ['radio.garden'],
  onlineradiobox: ['onlineradiobox.com', 'onlineradiobox.ru'],
  tunein: ['tunein.com', 'opml.radiotime.com', 'radiotime.com'],
  streema: ['streema.com'],
  mytuner: ['mytuner-radio.com', 'mytuner.mobi'],
};

const DEFAULT_SOURCE_ALIASES = {
  radio_garden: ['radio_garden', 'radiogarden', 'radio-garden', 'radio garden', 'radio.garden'],
  onlineradiobox: ['onlineradiobox', 'online_radio_box', 'orb', 'onlineradiobox.com', 'onlineradiobox.ru'],
  tunein: ['tunein', 'tune_in', 'tune-in', 'tunein.com', 'radiotime', 'radiotime.com'],
  streema: ['streema', 'streema.com', 'simpleradio', 'simple_radio', 'simple radio'],
  mytuner: ['mytuner', 'my_tuner', 'mytuner-radio', 'mytuner-radio.com', 'mytuner.mobi'],
  station_web: ['station_web', 'station_website', 'web', 'website', 'webplayer', 'web-player', 'web_player', 'official_web'],
  dedicated_player: ['dedicated_player', 'dedicated', 'app', 'desktop_app', 'desktop_player', 'mobile_app', 'media_player'],
  unknown: ['unknown', 'direct', 'none'],
};

const DEFAULT_GENDER_ALIASES = {
  male: ['m', 'male'],
  female: ['f', 'female'],
};

function mergeMapOfArrays(base, extra) {
  const merged = {};
  for (const [k, list] of Object.entries(base || {})) {
    merged[k] = Array.isArray(list) ? list.map((v) => String(v).trim().toLowerCase()).filter(Boolean) : [];
  }
  if (extra && typeof extra === 'object') {
    for (const [k, list] of Object.entries(extra)) {
      const key = String(k || '').trim();
      if (!key || !Array.isArray(list)) continue;
      const existing = new Set(merged[key] || []);
      for (const item of list) {
        const clean = String(item || '').trim().toLowerCase();
        if (clean) existing.add(clean);
      }
      merged[key] = Array.from(existing);
    }
  }
  return merged;
}

function normalizeAge(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  return /^\d{1,3}(?:-\d{1,3}|\+)?$/.test(s) ? s : '';
}

function normalizeGender(raw, extraAliases = null) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  const map = mergeMapOfArrays(DEFAULT_GENDER_ALIASES, extraAliases);
  for (const [canonical, aliases] of Object.entries(map)) {
    if (s === canonical.toLowerCase() || aliases.includes(s)) {
      return canonical;
    }
  }
  return '';
}

function normalizeCsvList(raw, options = {}) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const multi = options.multi !== false;
  const maxLength = Number.isInteger(options.maxLength) ? options.maxLength : 256;
  const allowedSet = Array.isArray(options.allowed) && options.allowed.length > 0
    ? new Set(options.allowed.map((v) => {
      const str = String(v).trim();
      return options.uppercase ? str.toUpperCase() : (options.lowercase ? str.toLowerCase() : str);
    }))
    : null;
  let patternRe = null;
  if (options.pattern) {
    try { patternRe = new RegExp(options.pattern); } catch (_) { patternRe = null; }
  }

  const rawParts = s.split(',');
  const out = [];
  const seen = new Set();

  for (const part of rawParts) {
    let token = part.trim();
    if (!token) continue;
    if (options.uppercase) token = token.toUpperCase();
    else if (options.lowercase) token = token.toLowerCase();

    if (allowedSet && !allowedSet.has(token)) continue;
    if (patternRe && !patternRe.test(token)) continue;

    const dedupeKey = token.toLowerCase();
    if (!seen.has(dedupeKey)) {
      seen.add(dedupeKey);
      out.push(token);
      if (!multi) break;
    }
  }

  return out.join(',').slice(0, maxLength);
}

function normalizeInterests(raw) {
  return normalizeCsvList(raw, { multi: true, maxLength: 512 });
}

function normalizeCustomFieldValue(raw, rule = {}) {
  return normalizeCsvList(raw, {
    multi: rule.multi !== false,
    uppercase: rule.uppercase === true,
    lowercase: rule.lowercase === true,
    allowed: Array.isArray(rule.allowed) ? rule.allowed : null,
    pattern: typeof rule.pattern === 'string' ? rule.pattern : '',
    maxLength: Number.isInteger(rule.maxLength) ? rule.maxLength : 256,
  });
}

function extractCustomAudienceFields(params, customFieldsCfg = {}) {
  const custom = {};
  if (!params || typeof params.get !== 'function') return custom;

  if (customFieldsCfg && typeof customFieldsCfg === 'object') {
    for (const [fieldName, rawRule] of Object.entries(customFieldsCfg)) {
      const cleanName = String(fieldName || '').trim();
      if (!cleanName || !/^[a-zA-Z0-9_-]{1,64}$/.test(cleanName)) continue;
      const rule = rawRule && typeof rawRule === 'object' ? rawRule : {};
      const candidates = [cleanName, ...(Array.isArray(rule.aliases) ? rule.aliases : [])];
      let rawVal = '';
      for (const key of candidates) {
        const v = params.get(String(key));
        if (v !== null && String(v).trim() !== '') {
          rawVal = v;
          break;
        }
      }
      if (rawVal !== '') {
        const normalized = normalizeCustomFieldValue(rawVal, rule);
        if (normalized) custom[cleanName] = normalized;
      }
    }
  }

  // Also support ad-hoc ctx_<name> query parameters without requiring config edits.
  if (typeof params.entries === 'function') {
    for (const [k, v] of params.entries()) {
      if (!k.startsWith('ctx_')) continue;
      const attrName = k.slice(4).trim();
      if (!attrName || !/^[a-zA-Z0-9_-]{1,64}$/.test(attrName)) continue;
      if (Object.prototype.hasOwnProperty.call(custom, attrName)) continue;
      const val = String(v || '').trim().slice(0, 128);
      if (val) custom[attrName] = val;
    }
  }

  return custom;
}

function makeStableListenerId(clientIp, userAgent) {
  const ip = String(clientIp || '').trim();
  const ua = String(userAgent || '').trim();
  if (!ip && !ua) return '';
  return crypto.createHash('sha256').update(`${ip}::${ua}`).digest('hex').slice(0, 24);
}

function extractRefererHost(rawUrlOrHost) {
  const raw = String(rawUrlOrHost || '').trim();
  if (!raw) return '';
  try {
    const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw.replace(/^\/+/, '')}`;
    const parsed = new URL(candidate);
    let host = (parsed.hostname || '').toLowerCase();
    if (host.startsWith('www.')) host = host.slice(4);
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) ? host : '';
  } catch (_) {
    return '';
  }
}

function matchHostToCanonicalSource(host, extraDomains = null) {
  if (!host) return null;
  const sourceDomains = mergeMapOfArrays(DEFAULT_SOURCE_DOMAINS, extraDomains);
  for (const [sourceId, domains] of Object.entries(sourceDomains)) {
    for (const dom of domains) {
      if (host === dom || host.endsWith('.' + dom)) {
        return sourceId;
      }
    }
  }
  return null;
}

function normalizeSourceContext(rawSource, refererUrl, userAgent, audienceCfg = null) {
  const cleanRefererUrl = String(refererUrl || '').trim().slice(0, 1000);
  const refererHost = extractRefererHost(cleanRefererUrl);
  const raw = String(rawSource || '').trim().toLowerCase();
  const sourceDomains = mergeMapOfArrays(DEFAULT_SOURCE_DOMAINS, audienceCfg && audienceCfg.source_domains);
  const sourceAliases = mergeMapOfArrays(DEFAULT_SOURCE_ALIASES, audienceCfg && audienceCfg.source_aliases);

  if (raw) {
    for (const [id, aliases] of Object.entries(sourceAliases)) {
      if (aliases.includes(raw)) {
        return {
          sourcePlatform: id,
          refererUrl: cleanRefererUrl,
          refererHost,
          sourceMethod: 'param',
        };
      }
    }
    const rawHost = extractRefererHost(raw);
    if (rawHost) {
      return {
        sourcePlatform: matchHostToCanonicalSource(rawHost, audienceCfg && audienceCfg.source_domains) || 'station_web',
        refererUrl: cleanRefererUrl,
        refererHost: refererHost || rawHost,
        sourceMethod: 'param',
      };
    }
  }

  if (refererHost) {
    return {
      sourcePlatform: matchHostToCanonicalSource(refererHost, audienceCfg && audienceCfg.source_domains) || 'station_web',
      refererUrl: cleanRefererUrl,
      refererHost,
      sourceMethod: 'referer',
    };
  }

  const ua = String(userAgent || '').toLowerCase();
  if (ua) {
    const uaNeedles = {
      tunein: ['tunein', 'radiotime'],
      radio_garden: ['radiogarden', 'radio garden', 'radio.garden'],
      onlineradiobox: ['onlineradiobox', 'online radio box'],
      streema: ['streema', 'simple radio', 'simpleradio'],
      mytuner: ['mytuner'],
    };
    for (const [id, needles] of Object.entries(uaNeedles)) {
      if (needles.some((n) => ua.includes(n))) {
        return { sourcePlatform: id, refererUrl: '', refererHost: '', sourceMethod: 'user_agent' };
      }
    }
    // Check any custom configured source ids present in UA
    for (const [id, doms] of Object.entries(sourceDomains)) {
      if (Object.prototype.hasOwnProperty.call(uaNeedles, id)) continue;
      if (doms.some((d) => ua.includes(d))) {
        return { sourcePlatform: id, refererUrl: '', refererHost: '', sourceMethod: 'user_agent' };
      }
    }
    if (/foobar2000|vlc|winamp|lavf|ffmpeg|itunes|applecoremedia|exoplayer|dalvik|bass\/|radiologik|audiotags|mpv|mplayer|xmms|audacious/i.test(ua)) {
      return { sourcePlatform: 'dedicated_player', refererUrl: '', refererHost: '', sourceMethod: 'user_agent' };
    }
  }

  return { sourcePlatform: 'unknown', refererUrl: cleanRefererUrl, refererHost, sourceMethod: 'none' };
}

function normalizeDeviceContext(rawDevice, userAgent) {
  const raw = String(rawDevice || '').trim().toLowerCase();
  const aliases = {
    mobile: ['mobile', 'phone', 'smartphone', 'handphone', 'android', 'ios', 'iphone'],
    desktop: ['desktop', 'pc', 'laptop', 'computer', 'web', 'mac', 'windows', 'linux'],
    tablet: ['tablet', 'ipad', 'tab'],
    smart_speaker: ['smart_speaker', 'speaker', 'smartspeaker', 'alexa', 'echo', 'google_home', 'home', 'sonos', 'smarttv', 'tv', 'automotive', 'car', 'carplay', 'android_auto'],
    unknown: ['unknown', 'other'],
  };
  if (raw) {
    for (const [id, list] of Object.entries(aliases)) {
      if (list.includes(raw)) return id;
    }
  }
  const ua = String(userAgent || '');
  if (!ua) return 'unknown';
  if (/alexa|echo|googlehome|google home|sonos|chromecast|smart[-_ ]?speaker|appletv|roku|tizen|webos|carplay|android auto|automotive/i.test(ua)) {
    return 'smart_speaker';
  }
  if (/ipad|tablet|playbook|silk/i.test(ua)) return 'tablet';
  if (/iphone|ipod|android|mobile|blackberry|iemobile|opera mini|exoplayer|dalvik/i.test(ua)) return 'mobile';
  if (/windows|macintosh|mac os x|linux|x11|foobar2000|winamp|vlc|lavf|itunes/i.test(ua)) return 'desktop';
  return 'unknown';
}

function extractListenerContext(req, getGeoFn = getGeoFromIp, audienceCfg = null) {
  const effAudienceCfg = audienceCfg || getAudienceConfig();
  const headers = (req && req.headers) || {};
  const clientIp = getRealClientIp(req);
  const userAgent = String(headers['user-agent'] || '');
  const ipGeo = getGeoFn(clientIp) || {};

  let params = new URLSearchParams();
  try {
    const parsedUrl = new URL(req && req.url ? req.url : '/', 'http://localhost');
    params = parsedUrl.searchParams;
  } catch (_) {}

  const queryAge = normalizeAge(params.get('age') || params.get('age_group') || '');
  const queryGender = normalizeGender(params.get('gender') || '', effAudienceCfg.gender_aliases);
  const queryCity = (params.get('city') || params.get('location') || '').trim();
  const queryProvince = (params.get('province') || params.get('region') || params.get('state') || '').trim();
  const queryCountry = (params.get('country') || '').trim();
  const queryLat = (params.get('lat') || '').trim();
  const queryLon = (params.get('lon') || '').trim();
  const queryInterests = normalizeInterests(params.get('interests') || '');
  const custom = extractCustomAudienceFields(params, effAudienceCfg.custom_fields);

  const rawListenerId = (
    params.get('listenerId') ||
    params.get('listener_id') ||
    params.get('uid') ||
    params.get('deviceID') ||
    params.get('device_id') ||
    ''
  ).trim().toLowerCase();
  const listenerId = rawListenerId || makeStableListenerId(clientIp, userAgent);
  const queryUid = (params.get('uid') || params.get('listener_id') || params.get('listenerId') || '').trim() || listenerId;

  const querySource = (params.get('source') || params.get('platform') || params.get('src') || '').trim();
  const queryDevice = (params.get('device') || '').trim();
  const rawPageUrl = (params.get('PageUrl') || params.get('page_url') || '').trim();
  const rawReferer = String(headers['referer'] || headers['origin'] || params.get('referer') || rawPageUrl || '').trim();

  const srcCtx = normalizeSourceContext(querySource, rawReferer, userAgent, effAudienceCfg);
  const deviceType = normalizeDeviceContext(queryDevice, userAgent);

  const rawSrcParam = (params.get('src') || '').trim();
  const src = rawSrcParam || (srcCtx.sourcePlatform !== 'unknown' ? srcCtx.sourcePlatform : '');
  const pageUrl = rawPageUrl || srcCtx.refererUrl || '';
  const genre = (params.get('genre') || '').trim();
  const slot = (params.get('slot') || '').trim();

  const city = queryCity || ipGeo.city || '';
  const province = queryProvince || ipGeo.region || '';
  const country = (queryCountry || ipGeo.country || '').toUpperCase();
  const latitude = queryLat || (ipGeo.ll && ipGeo.ll[0] != null ? String(ipGeo.ll[0]) : '');
  const longitude = queryLon || (ipGeo.ll && ipGeo.ll[1] != null ? String(ipGeo.ll[1]) : '');

  const hasParamGeo = Boolean(queryCity || queryProvince || queryCountry || (queryLat && queryLon));
  const hasIpGeo = Boolean(ipGeo.city || ipGeo.region || ipGeo.country || (ipGeo.ll && ipGeo.ll.length === 2));
  const geoSource = hasParamGeo ? 'param' : (hasIpGeo ? 'geoip' : 'unknown');

  return {
    clientIp,
    userAgent,
    ipGeo,
    age: queryAge,
    gender: queryGender,
    city,
    province,
    country,
    latitude,
    longitude,
    geoSource,
    interests: queryInterests,
    custom,
    listenerId,
    uid: queryUid,
    sourcePlatform: srcCtx.sourcePlatform,
    refererUrl: srcCtx.refererUrl,
    refererHost: srcCtx.refererHost,
    src,
    pageUrl,
    genre,
    slot,
    deviceType,
  };
}

module.exports = {
  DEFAULT_SOURCE_DOMAINS,
  DEFAULT_SOURCE_ALIASES,
  DEFAULT_GENDER_ALIASES,
  normalizeAge,
  normalizeGender,
  normalizeCsvList,
  normalizeInterests,
  normalizeCustomFieldValue,
  extractCustomAudienceFields,
  makeStableListenerId,
  extractRefererHost,
  matchHostToCanonicalSource,
  normalizeSourceContext,
  normalizeDeviceContext,
  extractListenerContext,
};
