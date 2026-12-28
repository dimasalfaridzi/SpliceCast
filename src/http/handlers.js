'use strict';

const { URL } = require('url');
const {
  APP_NAME,
  SPLICECAST_VERSION,
  DEFAULT_BREAK_SEC,
  MAX_BREAK_CAP_SEC,
  serverStartedAt,
} = require('../config/env');
const {
  resetRuntimeConfigCache,
  loadRuntimeConfig,
  getPrerollSettings,
  normalizePublicPath,
} = require('../config/runtime-config');
const { sanitizeUrlForDisplay } = require('../security/privacy');
const { extractListenerContext } = require('../context/listener-context');
const { decideAdForListener } = require('../vast/decision');
const { adCache, MAX_RAM_AD_CACHE_ENTRIES, clearAdCache } = require('../audio/ad-cache');
const { validatedSilenceCache } = require('../audio/ffmpeg');
const { ffmpegSemaphore, ffprobeSemaphore } = require('../audio/concurrency');
const { activeBreaks, openBreakWindow } = require('../stream/breaks');
const { aacDiagnostics } = require('../stream/diagnostics');
const { sgaiDecisionCache } = require('../hls/sgai');
const {
  sqliteTelemetry,
  getActiveListenersMap,
  getActiveClientsMap,
  getStatsByOutputMap,
} = require('../telemetry/stats');

function clampInt(s, min, max) {
  if (s === undefined || s === null || s === '') return undefined;
  const n = parseInt(String(s), 10);
  return isNaN(n) ? undefined : Math.max(min, Math.min(max, n));
}

function json(res, obj, statusCode = 200) {
  if (!res.headersSent) {
    res.writeHead(statusCode, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
    });
  }
  res.end(JSON.stringify(obj, null, 2));
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve) => {
    if (!req || typeof req.on !== 'function' || req.readableEnded) {
      return resolve({});
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const timer = setTimeout(() => finish({}), 2000);
    if (timer.unref) timer.unref();
    req.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      total += buf.length;
      if (total > maxBytes) {
        clearTimeout(timer);
        finish({});
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      clearTimeout(timer);
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return finish({});
      try {
        const parsed = JSON.parse(raw);
        finish(parsed && typeof parsed === 'object' ? parsed : {});
      } catch (_) {
        finish({});
      }
    });
    req.on('error', () => {
      clearTimeout(timer);
      finish({});
    });
  });
}

function livenessHandler(_req, res) {
  return json(res, { status: 'ok', service: APP_NAME });
}

function healthHandler(req, res, server) {
  const activeListeners = getActiveListenersMap();
  const totalActiveListeners = Object.values(activeListeners).reduce((acc, n) => acc + n, 0);
  const sqliteStatus = sqliteTelemetry.getStatus();
  // Do not disclose internal absolute filesystem paths via HTTP health responses.
  const sanitizedSqliteStatus = { ...sqliteStatus };
  delete sanitizedSqliteStatus.path;

  return json(res, {
    status: 'ok',
    service: APP_NAME,
    version: SPLICECAST_VERSION,
    started_at: serverStartedAt,
    uptime_sec: Math.round(process.uptime()),
    pid: process.pid,
    memory: process.memoryUsage(),
    active_connections: (server && server._connections) || 0,
    total_active_listeners: totalActiveListeners,
    active_listeners_by_output: activeListeners,
    active_clients_by_output: getActiveClientsMap(),
    stats_by_output: getStatsByOutputMap(),
    cache: {
      ram_entries: adCache.size,
      ram_limit: MAX_RAM_AD_CACHE_ENTRIES,
      sgai_decisions: sgaiDecisionCache.size,
      validated_aac_silence_entries: validatedSilenceCache.size,
    },
    concurrency: {
      ffmpeg: ffmpegSemaphore.getStats(),
      ffprobe: ffprobeSemaphore.getStats(),
    },
    sqlite: sanitizedSqliteStatus,
    aac_diagnostics: aacDiagnostics,
  });
}

function reloadHandler(_req, res) {
  resetRuntimeConfigCache();
  const cfg = loadRuntimeConfig(true);
  return json(res, {
    status: 'ok',
    message: 'SpliceCast outputs configuration reloaded',
    outputs_count: Object.keys(cfg.outputs || {}).length,
  });
}

async function triggerBreakHandler(req, res, url) {
  const body = await readJsonBody(req);
  const station = String(body.station || url.searchParams.get('station') || '').trim().toLowerCase();
  if (!station || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(station)) {
    return json(res, { ok: false, error: 'Missing or invalid station parameter' }, 400);
  }
  const durRaw = body.dur !== undefined ? body.dur : url.searchParams.get('dur');
  const dur = clampInt(durRaw, 1, MAX_BREAK_CAP_SEC) ?? DEFAULT_BREAK_SEC;

  openBreakWindow(station, dur, MAX_BREAK_CAP_SEC);
  console.log(`🔔 Manual break triggered for ${station} (${dur}s)`);

  return json(res, {
    ok: true,
    station,
    break_seconds: dur,
    message: 'Existing listeners: inline midroll soon',
  });
}

function handleDecision(req, res) {
  const u = new URL(req.url, 'http://localhost');
  const output = String(u.searchParams.get('output') || '').trim().toLowerCase();
  if (!output) {
    return json(res, { ok: false, error: 'Missing required query parameter: output' }, 400);
  }
  const requestedTrigger = String(u.searchParams.get('trigger') || 'url').toLowerCase();
  const trigger = ['url', 'meta', 'preroll'].includes(requestedTrigger) ? requestedTrigger : 'url';
  const listenerContext = extractListenerContext(req);

  decideAdForListener(req, output, trigger)
    .then((decision) => {
      const sanitizedDecision = {
        ...decision,
        ...(decision.ad_url ? { ad_url: sanitizeUrlForDisplay(decision.ad_url) } : {}),
        ...(decision.resolved_vast_url ? { resolved_vast_url: sanitizeUrlForDisplay(decision.resolved_vast_url) } : {}),
        // Omit raw tracking URLs that may carry signed tokens from admin debug responses.
        tracking: decision.tracking ? Object.keys(decision.tracking) : [],
      };
      return json(res, {
        output,
        trigger,
        listener_context: {
          age: listenerContext.age || null,
          gender: listenerContext.gender || null,
          city: listenerContext.city || null,
          province: listenerContext.province || null,
          country: listenerContext.country || null,
          geo_source: listenerContext.geoSource,
          interests: listenerContext.interests || null,
          custom: listenerContext.custom || {},
          listenerId: listenerContext.listenerId || null,
          src: listenerContext.src || null,
          PageUrl: listenerContext.pageUrl || null,
          genre: listenerContext.genre || null,
          source_platform: listenerContext.sourcePlatform,
          device_type: listenerContext.deviceType,
        },
        ...sanitizedDecision,
      });
    })
    .catch((err) => {
      console.error('handleDecision error:', err);
      json(res, { error: 'decision error' }, 500);
    });
}

function outputsHandler(_req, res) {
  const cfg = loadRuntimeConfig();
  const activeMap = getActiveListenersMap();
  const outputs = Object.entries(cfg.outputs || {}).map(([key, item]) => {
    const pre = getPrerollSettings(key, item);
    return {
      key,
      name: item.name || key,
      enabled: item.enabled !== false,
      public_url: normalizePublicPath(item.public_path || `/live/${key}`),
      origin_url: sanitizeUrlForDisplay(item.origin_url || ''),
      vast_url: sanitizeUrlForDisplay(item.vast_url || ''),
      fallback_vast_url: sanitizeUrlForDisplay(item.fallback_vast_url || ''),
      vast_routing_mode: String(item.vast_routing_mode || 'cascade').toLowerCase(),
      vast_primary_weight: item.vast_primary_weight !== undefined ? Number(item.vast_primary_weight) : 70,
      vast_cascade_on_no_fill: item.vast_cascade_on_no_fill !== false,
      vast_forward_params: item.vast_forward_params || [],
      break_trigger_cues: item.break_trigger_cues || 'AdBreaks',
      preroll_enabled: pre.enabled,
      preroll_vast_mode: pre.mode,
      preroll_vast_url: sanitizeUrlForDisplay(pre.customVastUrl),
      preroll_cooldown_enabled: pre.cooldownEnabled,
      preroll_cooldown_sec: pre.cooldownSec,
      ga4_enabled: Boolean(item.ga4_measurement_id && item.ga4_api_secret),
      active_listeners: activeMap[key] || 0,
    };
  });
  return json(res, { outputs });
}

function debugHandler(_req, res) {
  const now = Date.now();
  const active = Object.entries(activeBreaks).map(([station, data]) => ({
    station,
    expires_in: Math.max(0, Math.round((data.until - now) / 1000)),
  }));
  return json(res, {
    active_breaks: active,
    cached_ads_count: adCache.size,
    aac_diagnostics: aacDiagnostics,
    concurrency: {
      ffmpeg: ffmpegSemaphore.getStats(),
      ffprobe: ffprobeSemaphore.getStats(),
    },
    timestamp: new Date().toISOString(),
  });
}

function clearCacheHandler(_req, res) {
  const cleared = clearAdCache();
  return json(res, {
    ok: true,
    ...cleared,
    message: 'Ad cache cleared',
  });
}

module.exports = {
  livenessHandler,
  healthHandler,
  reloadHandler,
  triggerBreakHandler,
  handleDecision,
  outputsHandler,
  debugHandler,
  clearCacheHandler,
};
