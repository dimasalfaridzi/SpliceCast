'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { spawn } = require('child_process');
const {
  DEFAULT_BREAK_SEC,
  MAX_BREAK_CAP_SEC,
  HLS_ROOT,
  HLS_SEG_TIME,
  HLS_LIST_SIZE,
  HLS_IDLE_TTL_MS,
  SHADOW_TTL_MS,
  originHttpAgent,
  originHttpsAgent,
} = require('../config/env');
const { getOutputConfig, resolveOriginUrl } = require('../config/runtime-config');
const { isPublicIp, validateOutboundUrl } = require('../security/ssrf');
const { sanitizeUrlForDisplay } = require('../security/privacy');
const { trackChildProcess } = require('../audio/concurrency');
const { openBreakWindow } = require('../stream/breaks');
const { matchMetadataBreakCue, parseNowPlaying } = require('../stream/icy');

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MOUNT_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const MAX_SHADOW_SESSIONS = 1000;

const hlsPipelines = new Map();          // key -> { proc, dir, startedAt, lastAccessMs, station, mount, stopping }
const hlsMonitors = new Map();           // key -> { req, stopping }
const shadowSessions = new Map();        // sid -> { req, lastSeen, key }
const hlsMetadataBreakState = new Map(); // key -> { active: boolean }
const hlsNowPlaying = new Map();         // station -> { raw, title, artist, id, atIso }

function isValidSlug(value) {
  return SLUG_RE.test(String(value || ''));
}

function isValidMount(value) {
  const s = String(value || '');
  return MOUNT_RE.test(s) && !s.includes('..');
}

function resolveSafeChildPath(baseDir, filename) {
  const name = String(filename || '');
  if (!name || name.includes('\0') || name.includes('/') || name.includes('\\') || name.includes('..')) {
    return null;
  }
  const baseResolved = path.resolve(baseDir);
  const fullResolved = path.resolve(baseResolved, name);
  if (!fullResolved.startsWith(baseResolved + path.sep)) {
    return null;
  }
  return fullResolved;
}

function getHlsKey(station, mount) {
  return `${station}:${mount}`;
}

function getHlsDir(key) {
  const safe = key.replace(/[^a-z0-9_-]/gi, '_');
  const dir = path.resolve(HLS_ROOT, safe);
  if (!dir.startsWith(path.resolve(HLS_ROOT) + path.sep)) {
    throw new Error('Invalid HLS directory path');
  }
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function stopHlsPipeline(key) {
  const pipe = hlsPipelines.get(key);
  if (pipe) {
    pipe.stopping = true;
    try { pipe.proc.kill('SIGTERM'); } catch (_) {}
    hlsPipelines.delete(key);
  }
  const mon = hlsMonitors.get(key);
  if (mon) {
    mon.stopping = true;
    try { mon.req.destroy(); } catch (_) {}
    hlsMonitors.delete(key);
  }
  hlsMetadataBreakState.delete(key);
}

function touchHlsPipeline(station, mount) {
  const key = getHlsKey(station, mount);
  const pipe = hlsPipelines.get(key);
  if (pipe) pipe.lastAccessMs = Date.now();
}

async function ensureHlsPipeline(station, mount) {
  if (!isValidSlug(station) || !isValidMount(mount)) return false;
  const key = getHlsKey(station, mount);
  const existing = hlsPipelines.get(key);
  if (existing) {
    existing.lastAccessMs = Date.now();
    return true;
  }

  const originUrl = resolveOriginUrl(station);
  if (!originUrl) return false;

  try {
    await validateOutboundUrl(originUrl);
  } catch (err) {
    console.warn(`⚠️ [HLS] Outbound policy blocked pipeline for ${station} (${sanitizeUrlForDisplay(originUrl)}): ${err.message}`);
    return false;
  }

  if (hlsPipelines.has(key)) return true;

  const dir = getHlsDir(key);
  const args = [
    '-hide_banner',
    '-loglevel', 'error',
    '-protocol_whitelist', 'http,https,tcp,tls,crypto',
    '-rw_timeout', '6000000',
    '-i', originUrl,
    '-map', '0:a:0',
    '-c:a', 'copy',
    '-f', 'hls',
    '-hls_time', String(HLS_SEG_TIME),
    '-hls_list_size', String(HLS_LIST_SIZE),
    '-hls_flags', 'delete_segments+append_list+independent_segments+temp_file+program_date_time',
    '-hls_segment_filename', path.join(dir, 'seg_%05d.ts'),
    path.join(dir, 'index.m3u8'),
  ];

  console.log(`📺 [HLS] starting pipeline ${key} from ${sanitizeUrlForDisplay(originUrl)}`);
  const proc = trackChildProcess(spawn('ffmpeg', args, { stdio: ['ignore', 'ignore', 'pipe'] }));
  const entry = { proc, dir, startedAt: Date.now(), lastAccessMs: Date.now(), station, mount, stopping: false };
  hlsPipelines.set(key, entry);

  proc.stderr.on('data', (d) => {
    const s = d.toString();
    if (s.trim()) console.error(`[HLS ${key}]`, s.trim().slice(0, 512));
  });

  proc.on('close', (code) => {
    if (hlsPipelines.get(key) === entry) hlsPipelines.delete(key);
    if (entry.stopping) return;
    if (!getOutputConfig(station)) return;
    if ((Date.now() - entry.lastAccessMs) > HLS_IDLE_TTL_MS) return;
    console.error(`❌ [HLS] pipeline ${key} exited code=${code}; restarting`);
    setTimeout(() => { ensureHlsPipeline(station, mount).catch(() => {}); }, 1000).unref();
  });

  ensureHlsMetadataMonitor(station, mount).catch(() => {});
  return true;
}

async function ensureHlsMetadataMonitor(station, mount) {
  const key = getHlsKey(station, mount);
  if (hlsMonitors.has(key)) return;

  const resolvedOrigin = resolveOriginUrl(station);
  if (!resolvedOrigin) return;

  let validated;
  try {
    validated = await validateOutboundUrl(resolvedOrigin);
  } catch (err) {
    console.warn(`⚠️ [HLS] Outbound policy blocked metadata monitor for ${station}: ${err.message}`);
    return;
  }

  if (hlsMonitors.has(key)) return;
  const originUrl = validated.url;
  const isHttps = originUrl.protocol === 'https:';
  const lib = isHttps ? https : http;
  const bareHost = originUrl.hostname.replace(/^\[|\]$/g, '');

  const headers = {
    'Icy-MetaData': '1',
    'User-Agent': 'Mozilla/5.0 (compatible; SpliceCast-HLS-MetadataMonitor)',
    'Accept': '*/*',
    'Connection': 'keep-alive',
  };

  const state = { req: null, stopping: false };
  const req = lib.request({
    method: 'GET',
    hostname: bareHost,
    port: originUrl.port || (isHttps ? 443 : 80),
    path: originUrl.pathname + originUrl.search,
    agent: isHttps ? originHttpsAgent : originHttpAgent,
    ...(validated.lookup ? { lookup: validated.lookup } : {}),
    ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
    headers,
  }, (res) => {
    const metaint = parseInt(res.headers['icy-metaint'] || res.headers['Icy-MetaInt'] || '0', 10);
    if (!metaint) {
      console.warn(`⚠️ [HLS] No icy-metaint for ${key}, cannot monitor break cues`);
      res.resume();
      return;
    }

    let audioBytes = 0;
    let metaLen = 0;
    let metaBuf = Buffer.alloc(0);
    let wantMetaLen = false;

    res.on('data', (chunk) => {
      let offset = 0;
      while (offset < chunk.length) {
        if (!wantMetaLen) {
          const need = metaint - audioBytes;
          const take = Math.min(need, chunk.length - offset);
          audioBytes += take;
          offset += take;
          if (audioBytes === metaint) wantMetaLen = true;
        } else if (metaLen === 0) {
          metaLen = chunk[offset] * 16;
          offset += 1;
          metaBuf = Buffer.alloc(0);
          if (metaLen === 0) {
            audioBytes = 0;
            wantMetaLen = false;
          }
        } else {
          const take = Math.min(metaLen - metaBuf.length, chunk.length - offset);
          metaBuf = Buffer.concat([metaBuf, chunk.slice(offset, offset + take)]);
          offset += take;
          if (metaBuf.length === metaLen) {
            const metaStr = metaBuf.toString('utf8').replace(/\0+$/, '');
            if (metaStr) {
              const m = /StreamTitle='([^']*)'/.exec(metaStr);
              if (m && m[1]) {
                const title = m[1];
                const outCfgMeta = getOutputConfig(station);
                const breakCuesMeta = outCfgMeta ? outCfgMeta.break_trigger_cues : undefined;
                const cueMatch = matchMetadataBreakCue(title, breakCuesMeta);

                if (!cueMatch.isAdBreak && !/AdBreaks/i.test(title) && !/ADBREAK_LENGTH_\d+/i.test(title)) {
                  const np = parseNowPlaying(title);
                  if (np) {
                    hlsNowPlaying.set(station, {
                      ...np,
                      id: Date.now(),
                      atIso: new Date().toISOString(),
                    });
                  }
                }

                const metaState = hlsMetadataBreakState.get(key) || { active: false };
                if (cueMatch.isAdBreak) {
                  const dur = cueMatch.durationFromMeta || DEFAULT_BREAK_SEC;
                  if (!metaState.active) {
                    metaState.active = true;
                    hlsMetadataBreakState.set(key, metaState);
                    console.log(`💥 [HLS] metadata break for ${station} cue="${cueMatch.matchedCue}" dur=${dur}s (key=${key})`);
                    openBreakWindow(station, dur, MAX_BREAK_CAP_SEC);
                  }
                } else if (metaState.active) {
                  metaState.active = false;
                  hlsMetadataBreakState.set(key, metaState);
                }
              }
            }
            audioBytes = 0;
            metaLen = 0;
            wantMetaLen = false;
          }
        }
      }
    });

    res.on('end', () => {
      if (hlsMonitors.get(key) === state) hlsMonitors.delete(key);
      if (!state.stopping && hlsPipelines.has(key) && getOutputConfig(station)) {
        setTimeout(() => { ensureHlsMetadataMonitor(station, mount).catch(() => {}); }, 1000).unref();
      }
    });
  });

  req.on('error', () => {
    if (hlsMonitors.get(key) === state) hlsMonitors.delete(key);
    if (!state.stopping && hlsPipelines.has(key) && getOutputConfig(station)) {
      setTimeout(() => { ensureHlsMetadataMonitor(station, mount).catch(() => {}); }, 2000).unref();
    }
  });

  req.end();
  state.req = req;
  hlsMonitors.set(key, state);
}

async function touchShadowSession({ sid, station, mount, clientIp, userAgent }) {
  const key = getHlsKey(station, mount);
  const now = Date.now();
  const existing = shadowSessions.get(sid);

  if (existing && existing.key === key) {
    existing.lastSeen = now;
    return;
  }

  if (existing) {
    try { existing.req.destroy(); } catch (_) {}
    shadowSessions.delete(sid);
  }

  while (shadowSessions.size >= MAX_SHADOW_SESSIONS) {
    const oldestKey = shadowSessions.keys().next().value;
    if (oldestKey === undefined) break;
    const oldest = shadowSessions.get(oldestKey);
    try { if (oldest && oldest.req) oldest.req.destroy(); } catch (_) {}
    shadowSessions.delete(oldestKey);
  }

  const resolvedOrigin = resolveOriginUrl(station);
  if (!resolvedOrigin) return;

  let validated;
  try {
    validated = await validateOutboundUrl(resolvedOrigin);
  } catch (_) {
    return;
  }

  const originUrl = validated.url;
  const isHttps = originUrl.protocol === 'https:';
  const lib = isHttps ? https : http;
  const bareHost = originUrl.hostname.replace(/^\[|\]$/g, '');

  const headers = {
    'User-Agent': userAgent || 'Mozilla/5.0 (compatible; SpliceCast-HLS-Shadow)',
    ...(isPublicIp(clientIp) ? { 'X-Forwarded-For': clientIp, 'X-Real-IP': clientIp } : {}),
    'Icy-MetaData': '0',
    'Accept': '*/*',
    'Connection': 'keep-alive',
  };

  const req = lib.request({
    method: 'GET',
    hostname: bareHost,
    port: originUrl.port || (isHttps ? 443 : 80),
    path: originUrl.pathname + originUrl.search,
    agent: isHttps ? originHttpsAgent : originHttpAgent,
    ...(validated.lookup ? { lookup: validated.lookup } : {}),
    ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
    headers,
  }, (res) => {
    res.on('data', () => {});
    res.on('end', () => { shadowSessions.delete(sid); });
  });

  req.on('error', () => { shadowSessions.delete(sid); });
  req.end();
  shadowSessions.set(sid, { req, lastSeen: now, key });
}

// Reap idle shadow sessions and idle/disabled HLS pipelines.
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of shadowSessions.entries()) {
    if (now - s.lastSeen > SHADOW_TTL_MS) {
      try { s.req.destroy(); } catch (_) {}
      shadowSessions.delete(sid);
    }
  }
  for (const [key, pipe] of hlsPipelines.entries()) {
    if ((now - pipe.lastAccessMs) > HLS_IDLE_TTL_MS || !getOutputConfig(pipe.station)) {
      console.log(`🧹 [HLS] Stopping idle/disabled pipeline ${key}`);
      stopHlsPipeline(key);
    }
  }
}, 15000).unref();

module.exports = {
  hlsPipelines,
  hlsMonitors,
  shadowSessions,
  hlsNowPlaying,
  isValidSlug,
  isValidMount,
  resolveSafeChildPath,
  getHlsKey,
  getHlsDir,
  stopHlsPipeline,
  touchHlsPipeline,
  ensureHlsPipeline,
  ensureHlsMetadataMonitor,
  touchShadowSession,
};
