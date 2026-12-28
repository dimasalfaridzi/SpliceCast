'use strict';

const { SPLICECAST_VERSION, VAST_REQUEST_TIMEOUT_MS } = require('../config/env');
const { getOutputConfig } = require('../config/runtime-config');
const { isPublicIp, fetchUrl } = require('../security/ssrf');
const { extractListenerContext } = require('../context/listener-context');
const { streamProfiles } = require('../audio/profile');
const { pick, pickAttr, timeToSeconds, cdataText } = require('./xml');
const { buildVastRequestUrl } = require('./macros');
const { selectVastUrlsForOutput } = require('./router');

async function decideAdForListener(req, station, trigger = 'url') {
  const ctx = extractListenerContext(req);
  const outputCfg = getOutputConfig(station);
  const placement = trigger === 'preroll' ? 'pre_roll' : 'mid_roll';
  const forwardParams = outputCfg ? outputCfg.vast_forward_params : null;

  const macroContext = {
    clientIp: ctx.clientIp,
    userAgent: ctx.userAgent,
    stationSlug: station,
    placement,
    city: ctx.city,
    province: ctx.province,
    country: ctx.country,
    latitude: ctx.latitude,
    longitude: ctx.longitude,
    geoSource: ctx.geoSource,
    age: ctx.age,
    gender: ctx.gender,
    interests: ctx.interests,
    custom: ctx.custom,
    listenerId: ctx.listenerId,
    uid: ctx.uid,
    src: ctx.src,
    pageUrl: ctx.pageUrl,
    genre: ctx.genre,
    slot: ctx.slot,
    refererUrl: ctx.refererUrl,
    refererHost: ctx.refererHost,
    sourcePlatform: ctx.sourcePlatform,
    deviceType: ctx.deviceType,
  };

  let duration_sec = undefined;
  let ad_url = undefined;
  let mime_type = undefined;
  let creative_id = undefined;
  let resolved_vast_url = '';
  let no_fill_reason = '';
  const tracking = {};

  function resolveTargetIsAac() {
    if (outputCfg && outputCfg.codec) {
      return String(outputCfg.codec).toLowerCase() === 'aac';
    }
    for (const [k, prof] of Object.entries(streamProfiles)) {
      if (k.includes(`:${station}:`) && prof && prof.codec) {
        return String(prof.codec).toLowerCase() === 'aac';
      }
    }
    return false;
  }

  async function tryFetchVast(urlStr, depth = 0) {
    if (!urlStr || depth > 4) return false;
    const resolvedUrl = buildVastRequestUrl(urlStr, macroContext, depth === 0 ? forwardParams : null);
    if (depth === 0) resolved_vast_url = resolvedUrl;

    try {
      const fetchHeaders = {
        'Accept': 'application/xml, text/xml;q=0.9, */*;q=0.1',
        'User-Agent': macroContext.userAgent || `Mozilla/5.0 (compatible; SpliceCast/${SPLICECAST_VERSION})`,
      };
      if (isPublicIp(macroContext.clientIp)) {
        fetchHeaders['X-Forwarded-For'] = macroContext.clientIp;
        fetchHeaders['X-Real-IP'] = macroContext.clientIp;
      }
      if (macroContext.refererUrl) {
        fetchHeaders['Referer'] = macroContext.refererUrl;
      }

      const vastRes = await fetchUrl(resolvedUrl, {
        timeoutMs: VAST_REQUEST_TIMEOUT_MS,
        maxBytes: 512 * 1024,
        headers: fetchHeaders,
      });
      if (!vastRes.ok) {
        console.warn(`⚠️ VAST tag returned HTTP ${vastRes.status} for ${station}`);
        return false;
      }
      const rawXml = await vastRes.text();
      if (!rawXml || !rawXml.trim()) {
        console.log(`ℹ️ Empty VAST response for station=${station}; bypassing`);
        return false;
      }

      const durationHHMMSS = pick(/<Duration>\s*([^<]+)\s*<\/Duration>/i, rawXml);
      if (durationHHMMSS) {
        duration_sec = timeToSeconds(durationHHMMSS);
      }

      const univId = pick(/<UniversalAdId[^>]*>\s*([^<]+)\s*<\/UniversalAdId>/i, rawXml);
      const creatIdMatch = pickAttr('id', (rawXml.match(/<Creative([^>]*)>/i) || [])[1] || '');
      if (univId || creatIdMatch) {
        creative_id = univId || creatIdMatch;
      }

      const impressionMatches = rawXml.matchAll(/<Impression[^>]*>([\s\S]*?)<\/Impression>/gi);
      for (const m of impressionMatches) {
        const u = cdataText(m[1]).trim();
        if (u.startsWith('http')) {
          if (!tracking.impression) tracking.impression = [];
          tracking.impression.push(u);
        }
      }

      const trackingMatches = rawXml.matchAll(/<Tracking\s+event=["']([^"']+)["'][^>]*>([\s\S]*?)<\/Tracking>/gi);
      for (const m of trackingMatches) {
        const event = m[1].toLowerCase();
        const u = cdataText(m[2]).trim();
        if (u.startsWith('http')) {
          if (!tracking[event]) tracking[event] = [];
          tracking[event].push(u);
        }
      }

      // Check for VAST Wrapper (<VASTAdTagURI>)
      const wrapperMatch = rawXml.match(/<VASTAdTagURI[^>]*>([\s\S]*?)<\/VASTAdTagURI>/i);
      if (wrapperMatch) {
        const wrappedUri = cdataText(wrapperMatch[1]).trim();
        if (wrappedUri.startsWith('http')) {
          console.log(`🔀 Following VAST wrapper (depth ${depth + 1}): ${wrappedUri}`);
          const wrappedOk = await tryFetchVast(wrappedUri, depth + 1);
          if (wrappedOk) return true;
        }
      }

      // Extract MediaFiles (supports both audio and video material)
      const mediaFiles = Array.from(rawXml.matchAll(/<MediaFile\b[^>]*>([\s\S]*?)<\/MediaFile>/gi));
      const candidates = [];

      for (const match of mediaFiles) {
        const inner = match[1];
        const attrsMatch = match[0].match(/<MediaFile([^>]*)>/i);
        const attrs = attrsMatch ? attrsMatch[1] : '';
        const type = (pickAttr('type', attrs) || '').toLowerCase();
        const urlCandidate = cdataText(inner).trim();
        if (urlCandidate.startsWith('http')) {
          candidates.push({
            url: urlCandidate,
            type: type || 'video/mp4',
            bitrate: parseInt(pickAttr('bitrate', attrs) || '0', 10),
          });
        }
      }

      if (candidates.length === 0) {
        const descRaw = pick(/<Description[^>]*>([\s\S]*?)<\/Description>/i, rawXml);
        const desc = descRaw ? cdataText(descRaw) : '';
        if (/no[\s_-]*fill/i.test(rawXml) || desc) {
          no_fill_reason = desc || 'No Fill';
          console.log(`ℹ️ Explicit VAST no-fill for station=${station}: ${no_fill_reason}`);
        }
        return false;
      }

      // 4-tier MediaFile selection:
      // 1. Audio matching target stream codec (AAC / MP3)
      // 2. Any audio format
      // 3. Video formats (FFmpeg extracts audio)
      // 4. First available candidate URL
      const targetIsAac = resolveTargetIsAac();
      let selected = candidates.find((c) => {
        const t = c.type;
        const u = c.url.toLowerCase();
        if (targetIsAac) {
          return t.includes('aac') || t.includes('mp4a') || u.includes('.aac') || u.includes('.m4a');
        }
        return t.includes('mpeg') || t.includes('mp3') || u.includes('.mp3');
      });

      if (!selected) {
        selected = candidates.find((c) => c.type.includes('audio') || /\.(mp3|aac|m4a|ogg|wav)(\?|$)/i.test(c.url));
      }
      if (!selected) {
        selected = candidates.find((c) => c.type.includes('video') || /\.(mp4|webm|m4v|mov|mkv)(\?|$)/i.test(c.url));
      }
      if (!selected) {
        selected = candidates[0];
      }

      ad_url = selected.url;
      mime_type = selected.type;
      console.log(`🎯 Selected VAST media: ${ad_url} (type=${mime_type})`);
      return !!ad_url;
    } catch (e) {
      console.error(`⚠️ Error fetching VAST for ${station}:`, e.message);
      return false;
    }
  }

  const { primaryVastUrl, fallbackVastUrl, cascadeOnNoFill } = selectVastUrlsForOutput(
    outputCfg,
    station,
    trigger
  );

  if (trigger === 'preroll' && !primaryVastUrl) {
    console.log(`ℹ️ Preroll enabled for '${station}' but no preroll VAST URL is configured; bypassing`);
    return { action: 'bypass', reason: 'no_preroll_vast_url' };
  }

  let success = false;
  let winningProvider = 'none';

  if (primaryVastUrl) {
    success = await tryFetchVast(primaryVastUrl);
    if (success) winningProvider = 'primary';
  }
  if (!success && fallbackVastUrl && cascadeOnNoFill) {
    console.log(`🔄 Primary VAST returned no ad_url for '${station}', trying fallback.`);
    success = await tryFetchVast(fallbackVastUrl);
    if (success) winningProvider = 'fallback';
  }

  if (!success || !ad_url) {
    console.log('⚠️ No ad_url found in VAST (after fallbacks)');
    return {
      action: 'bypass',
      resolved_vast_url: resolved_vast_url || undefined,
      reason: no_fill_reason || 'no_fill',
    };
  }

  console.log(`✅ Parsed VAST ad (${winningProvider}): ${ad_url} (${mime_type || 'unknown'}), tracking events: [${Object.keys(tracking).join(', ')}]`);
  return {
    action: 'ad',
    ad_url,
    mime_type,
    duration_sec,
    creative_id,
    provider: winningProvider,
    resolved_vast_url: resolved_vast_url || undefined,
    tracking,
  };
}

module.exports = {
  decideAdForListener,
};
