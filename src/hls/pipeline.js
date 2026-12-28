'use strict';

const http = require('http');
const https = require('https');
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
  SHADOW_TTL_MS,
} = require('../config/env');
const { getOutputConfig, resolveOriginUrl } = require('../config/runtime-config');
const { isPublicIp } = require('../security/ssrf');
const { openBreakWindow } = require('../stream/breaks');
const { matchMetadataBreakCue, parseNowPlaying } = require('../stream/icy');

const hlsPipelines = new Map();          // key -> { proc, dir, startedAt }
const hlsMonitors = new Map();           // key -> { req }
const shadowSessions = new Map();        // sid -> { req, lastSeen, key }
const hlsMetadataBreakState = new Map(); // key -> { active: boolean }
const hlsNowPlaying = new Map();         // station -> { raw, title, artist, id, atIso }

function getHlsKey(station, mount) {
  return `${station}:${mount}`;
}

function getHlsDir(key) {
  const safe = key.replace(/[^a-z0-9:_-]/gi, '_');
  const dir = path.join(HLS_ROOT, safe);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function ensureHlsPipeline(station, mount) {
  const key = getHlsKey(station, mount);
  if (hlsPipelines.has(key)) return true;

  const originUrl = resolveOriginUrl(station);
  if (!originUrl) return false;

  const dir = getHlsDir(key);
  const args = [
    '-hide_banner',
    '-loglevel', 'error',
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

  console.log(`📺 [HLS] starting pipeline ${key} from ${originUrl}`);
  const proc = spawn('ffmpeg', args, { stdio: ['ignore', 'ignore', 'pipe'] });

  proc.stderr.on('data', (d) => {
    const s = d.toString();
    if (s.trim()) console.error(`[HLS ${key}]`, s.trim());
  });

  proc.on('close', (code) => {
    console.error(`❌ [HLS] pipeline ${key} exited code=${code}`);
    hlsPipelines.delete(key);
    setTimeout(() => ensureHlsPipeline(station, mount), 1000);
  });

  hlsPipelines.set(key, { proc, dir, startedAt: Date.now() });
  ensureHlsMetadataMonitor(station, mount);
  return true;
}

function ensureHlsMetadataMonitor(station, mount) {
  const key = getHlsKey(station, mount);
  if (hlsMonitors.has(key)) return;

  const resolvedOrigin = resolveOriginUrl(station);
  if (!resolvedOrigin) return;

  const originUrl = new URL(resolvedOrigin);
  const lib = originUrl.protocol === 'https:' ? https : http;

  const headers = {
    'Icy-MetaData': '1',
    'User-Agent': 'Mozilla/5.0 (compatible; SpliceCast-HLS-MetadataMonitor)',
    'Accept': '*/*',
    'Connection': 'keep-alive',
  };

  const req = lib.request({
    method: 'GET',
    hostname: originUrl.hostname,
    port: originUrl.port || (originUrl.protocol === 'https:' ? 443 : 80),
    path: originUrl.pathname + originUrl.search,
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
          if (audioBytes === metaint) {
            wantMetaLen = true;
          }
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
                  } else {
                    console.log(`⏭️ [HLS] repeated break metadata ignored for ${station} (key=${key})`);
                  }
                } else if (metaState.active) {
                  metaState.active = false;
                  hlsMetadataBreakState.set(key, metaState);
                  console.log(`✅ [HLS] break metadata ended for ${station}; next break re-armed`);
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
      hlsMonitors.delete(key);
      setTimeout(() => ensureHlsMetadataMonitor(station, mount), 1000);
    });
  });

  req.on('error', () => {
    hlsMonitors.delete(key);
    setTimeout(() => ensureHlsMetadataMonitor(station, mount), 2000);
  });

  req.end();
  hlsMonitors.set(key, { req });
}

function touchShadowSession({ sid, station, mount, clientIp, userAgent }) {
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

  const resolvedOrigin = resolveOriginUrl(station);
  if (!resolvedOrigin) return;

  const originUrl = new URL(resolvedOrigin);
  const lib = originUrl.protocol === 'https:' ? https : http;

  const headers = {
    'User-Agent': userAgent || 'Mozilla/5.0 (compatible; SpliceCast-HLS-Shadow)',
    ...(isPublicIp(clientIp) ? { 'X-Forwarded-For': clientIp, 'X-Real-IP': clientIp } : {}),
    'Icy-MetaData': '0',
    'Accept': '*/*',
    'Connection': 'keep-alive',
  };

  const req = lib.request({
    method: 'GET',
    hostname: originUrl.hostname,
    port: originUrl.port || (originUrl.protocol === 'https:' ? 443 : 80),
    path: originUrl.pathname + originUrl.search,
    headers,
  }, (res) => {
    res.on('data', () => {});
    res.on('end', () => {
      shadowSessions.delete(sid);
    });
  });

  req.on('error', () => {
    shadowSessions.delete(sid);
  });

  req.end();
  shadowSessions.set(sid, { req, lastSeen: now, key });
}

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of shadowSessions.entries()) {
    if (now - s.lastSeen > SHADOW_TTL_MS) {
      try { s.req.destroy(); } catch (_) {}
      shadowSessions.delete(sid);
    }
  }
}, 5000).unref();

module.exports = {
  hlsPipelines,
  hlsMonitors,
  shadowSessions,
  hlsNowPlaying,
  getHlsKey,
  getHlsDir,
  ensureHlsPipeline,
  ensureHlsMetadataMonitor,
  touchShadowSession,
};
