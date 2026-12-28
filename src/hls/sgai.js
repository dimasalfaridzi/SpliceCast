'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const {
  DEFAULT_BREAK_SEC,
  HLS_SEG_TIME,
  ADASSET_ROOT,
  CACHE_TTL_MS,
  ffmpegCapabilities,
} = require('../config/env');
const { getOutputConfig } = require('../config/runtime-config');
const { resolvePublicBaseUrl } = require('../security/proxy-trust');
const { getRealClientIp } = require('../context/geo');
const { ffmpegSemaphore, trackChildProcess } = require('../audio/concurrency');
const { downloadMediaToTempFile } = require('../audio/ad-cache');
const { streamProfiles } = require('../audio/profile');
const { decideAdForListener } = require('../vast/decision');
const { activeBreaks } = require('../stream/breaks');
const {
  hlsNowPlaying,
  isValidSlug,
  isValidMount,
  resolveSafeChildPath,
  getHlsKey,
  getHlsDir,
  ensureHlsPipeline,
  touchHlsPipeline,
  touchShadowSession,
} = require('./pipeline');

const ASSET_ID_RE = /^[a-f0-9]{40}$/;
const HLS_FILE_RE = /^(index\.m3u8|seg_\d{5}\.ts)$/;
const BREAK_ID_RE = /^[0-9]{1,20}$/;
const SID_RE = /^[a-f0-9]{32}$/;

const HLS_SID_SECRET = process.env.SPLICECAST_HLS_SID_SECRET || crypto.randomBytes(32).toString('hex');

const adAssetBuilds = new Map();     // assetId -> Promise<void>
const sgaiDecisionCache = new Map(); // station|mount|sid|breakId -> { decision, expiresAt }

function computeHlsSessionId(clientIp, userAgent, station, mount) {
  return crypto
    .createHmac('sha256', HLS_SID_SECRET)
    .update(`${clientIp}|${userAgent}|${station}|${mount}`)
    .digest('hex')
    .slice(0, 32);
}

function timingSafeSidEqual(a, b) {
  if (!SID_RE.test(String(a || '')) || !SID_RE.test(String(b || ''))) return false;
  return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function rewritePlaylistForHlsSsai(playlistText, station, mount, sid, clientReqLike) {
  try {
    if (/#EXT-X-STREAM-INF|#EXT-X-I-FRAME-STREAM-INF/.test(playlistText)) return playlistText;

    const br = activeBreaks[station];
    const hasBreak = !!(br && Date.now() <= br.until);

    const np = hlsNowPlaying.get(station);
    let nowPlayingTag = '';
    if (np && np.atIso) {
      const esc = (s) => String(s || '').replace(/"/g, '\\"');
      nowPlayingTag =
        `#EXT-X-DATERANGE:ID="np-${np.id}",CLASS="com.splicecast.nowplaying",` +
        `START-DATE="${np.atIso}",END-ON-NEXT=YES,` +
        `X-RAW="${esc(np.raw)}",X-TITLE="${esc(np.title)}",X-ARTIST="${esc(np.artist)}"\n`;
    }

    if (!hasBreak && !nowPlayingTag) return playlistText;

    const dur = hasBreak ? (br.dur || DEFAULT_BREAK_SEC) : 0;
    const breakId = hasBreak ? br.id : null;
    const baseUrl = resolvePublicBaseUrl(clientReqLike);
    const assetListUrl =
      `${baseUrl}/sgai_assetlist/${encodeURIComponent(station)}/${encodeURIComponent(mount)}/${encodeURIComponent(String(sid || ''))}/${encodeURIComponent(String(breakId))}.json`;

    let startDate = new Date().toISOString();
    const pdt = playlistText.match(/#EXT-X-PROGRAM-DATE-TIME:([^\r\n]+)/);
    if (pdt && pdt[1]) {
      startDate = pdt[1].trim();
    }

    let interstitial = '';
    if (hasBreak) {
      interstitial = `#EXT-X-DATERANGE:ID="break-${breakId}",CLASS="com.apple.hls.interstitial",` +
        `START-DATE="${startDate}",PLANNED-DURATION=${dur.toFixed(3)},` +
        `X-ASSET-LIST="${assetListUrl}"\n`;
    }

    if (interstitial && playlistText.includes(interstitial)) return playlistText;

    const lines = playlistText.split(/\r?\n/);
    const out = [];
    let inserted = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      out.push(line);

      if (!inserted && line.startsWith('#EXT-X-MEDIA-SEQUENCE:')) {
        if (nowPlayingTag) out.push(nowPlayingTag.trimEnd());
        if (interstitial) out.push(interstitial.trimEnd());
        inserted = true;
      }
    }
    if (!inserted) {
      let insertAt = 1;
      for (let i = 0; i < out.length; i++) {
        if (/^#EXT-X-(VERSION|TARGETDURATION|MEDIA-SEQUENCE|PLAYLIST-TYPE|INDEPENDENT-SEGMENTS)/.test(out[i])) {
          insertAt = i + 1;
        }
      }
      const inject = [];
      if (nowPlayingTag) inject.push(nowPlayingTag.trimEnd());
      if (interstitial) inject.push(interstitial.trimEnd());
      if (inject.length) out.splice(insertAt, 0, ...inject);
    }

    if (hasBreak) {
      console.log(`📌 [HLS][SGAI] Signaling interstitial station=${station} mount=${mount} breakId=${breakId} dur=${dur}s`);
    }
    return out.join('\n');
  } catch (e) {
    console.error('[HLS][SGAI] rewrite error:', e && e.stack ? e.stack : e);
    return playlistText;
  }
}

function computeAdAssetId(adUrl, profile, durationSec) {
  const key = [
    adUrl,
    (profile && profile.codec) || '',
    (profile && profile.sample_rate) || '',
    (profile && profile.channels) || '',
    (profile && profile.aac_profile_id) || '',
    durationSec || '',
  ].join('|');
  return crypto.createHash('sha1').update(key).digest('hex');
}

function pruneAdAssets() {
  try {
    const now = Date.now();
    for (const entry of fs.readdirSync(ADASSET_ROOT, { withFileTypes: true })) {
      if (!entry.isDirectory() || !ASSET_ID_RE.test(entry.name)) continue;
      const dir = path.join(ADASSET_ROOT, entry.name);
      try {
        const st = fs.statSync(dir);
        if ((now - st.mtimeMs) >= CACHE_TTL_MS) {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      } catch (_) {}
    }
  } catch (_) {}
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of sgaiDecisionCache.entries()) {
    if (!v || v.expiresAt <= now) sgaiDecisionCache.delete(k);
  }
  pruneAdAssets();
}, 15 * 60 * 1000).unref();

async function ensureAdAssetHls(assetId, adMediaUrl, profile, durationSec) {
  if (!ASSET_ID_RE.test(assetId)) {
    throw new Error('Invalid ad asset identifier');
  }
  const dir = path.resolve(ADASSET_ROOT, assetId);
  if (!dir.startsWith(path.resolve(ADASSET_ROOT) + path.sep)) {
    throw new Error('Invalid ad asset directory');
  }
  const playlistPath = path.join(dir, 'index.m3u8');
  if (fs.existsSync(playlistPath)) return;

  if (!adAssetBuilds.has(assetId)) {
    const buildPromise = (async () => {
      let tmpInputFile = '';
      try {
        tmpInputFile = await downloadMediaToTempFile(adMediaUrl);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });

        const sr = (profile && profile.sample_rate) || 44100;
        const ch = (profile && profile.channels) || 2;
        const outSeg = path.join(dir, 'seg_%05d.ts');

        function buildArgs(codecName) {
          const codecArgs = codecName === 'libfdk_aac'
            ? ['-c:a', 'libfdk_aac', '-b:a', '64k']
            : ['-c:a', 'aac', '-b:a', '64k'];

          return [
            '-hide_banner', '-loglevel', 'error',
            '-protocol_whitelist', 'file,pipe',
            '-fflags', '+genpts',
            '-i', tmpInputFile,
            '-t', String(durationSec),
            '-vn',
            '-ar', String(sr),
            '-ac', String(ch),
            ...codecArgs,
            '-f', 'hls',
            '-hls_time', String(HLS_SEG_TIME || 4),
            '-hls_playlist_type', 'vod',
            '-hls_list_size', '0',
            '-hls_flags', 'independent_segments+temp_file',
            '-hls_segment_filename', outSeg,
            playlistPath,
          ];
        }

        async function run(codecName) {
          const release = await ffmpegSemaphore.acquire(15000);
          try {
            return await new Promise((resolve, reject) => {
              const p = trackChildProcess(spawn('ffmpeg', buildArgs(codecName), { stdio: ['ignore', 'ignore', 'pipe'] }));
              let errBuf = '';
              let settled = false;
              const timer = setTimeout(() => {
                if (settled) return;
                settled = true;
                try { p.kill('SIGKILL'); } catch (_) {}
                reject(new Error(`ffmpeg(${codecName}) timed out`));
              }, 15000);

              p.stderr.on('data', (d) => {
                if (errBuf.length < 4096) errBuf += d.toString();
              });
              p.on('error', (err) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                reject(err);
              });
              p.on('close', (code) => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                if (code === 0) return resolve();
                reject(new Error(`ffmpeg(${codecName}) exit ${code}: ${errBuf.slice(-1200)}`));
              });
            });
          } finally {
            release();
          }
        }

        if (ffmpegCapabilities.useFdkAac) {
          try {
            await run('libfdk_aac');
          } catch (e1) {
            console.error('[SGAI] libfdk_aac failed, retrying with native aac:', e1 && e1.message);
            await run('aac');
          }
        } else {
          await run('aac');
        }

        if (!fs.existsSync(playlistPath)) {
          throw new Error('adasset build produced no playlist');
        }
        const pl = fs.readFileSync(playlistPath, 'utf8');
        if (!pl.startsWith('#EXTM3U') || !pl.includes('.ts')) {
          throw new Error('adasset playlist invalid/empty');
        }
      } finally {
        if (tmpInputFile) {
          await fs.promises.unlink(tmpInputFile).catch(() => {});
        }
      }
    })();

    adAssetBuilds.set(assetId, buildPromise);
    buildPromise.catch(() => {
      if (adAssetBuilds.get(assetId) === buildPromise) adAssetBuilds.delete(assetId);
    });
  }

  await adAssetBuilds.get(assetId);
}

function handleHls(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 4) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad HLS path');
  }
  const station = String(parts[1] || '').toLowerCase();
  const mount = String(parts[2] || '');
  const file = String(parts[3] || '');

  if (!isValidSlug(station) || !isValidMount(mount) || !HLS_FILE_RE.test(file)) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Invalid HLS identifier');
  }

  if (!getOutputConfig(station)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Output not configured');
  }

  ensureHlsPipeline(station, mount).catch(() => {});
  touchHlsPipeline(station, mount);

  const key = getHlsKey(station, mount);
  const dir = getHlsDir(key);
  const full = resolveSafeChildPath(dir, file);
  if (!full) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }

  const sendText = (text) => {
    res.writeHead(200, {
      'Content-Type': 'application/vnd.apple.mpegurl',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-cache',
    });
    res.end(text);
  };

  if (file.endsWith('.m3u8')) {
    const clientIp = getRealClientIp(req);
    const ua = req.headers['user-agent'] || '';
    const sid = computeHlsSessionId(clientIp, ua, station, mount);

    touchShadowSession({ sid, station, mount, clientIp, userAgent: ua }).catch(() => {});

    const maxTry = 5;
    const tryRead = (n) => {
      fs.readFile(full, 'utf8', (err, data) => {
        if (err) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          return res.end('Not found');
        }
        const looksOk = data.startsWith('#EXTM3U') && data.includes('#EXTINF');
        if (!looksOk && n < maxTry) return setTimeout(() => tryRead(n + 1), 30);

        const rewritten = rewritePlaylistForHlsSsai(data, station, mount, sid, req);
        return sendText(rewritten);
      });
    };
    return tryRead(1);
  }

  fs.readFile(full, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    res.writeHead(200, {
      'Content-Type': 'video/mp2t',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'max-age=1',
    });
    res.end(data);
  });
}

async function handleSgaiAssetList(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 5) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad assetlist path');
  }

  let station;
  let mount;
  let sid;
  let breakId;
  try {
    station = decodeURIComponent(parts[1]).toLowerCase();
    mount = decodeURIComponent(parts[2]);
    sid = decodeURIComponent(parts[3]);
    breakId = decodeURIComponent(parts[4]).replace(/\.json$/i, '');
  } catch (_) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Malformed assetlist path');
  }

  if (!isValidSlug(station) || !isValidMount(mount) || !SID_RE.test(sid) || !BREAK_ID_RE.test(breakId)) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Invalid assetlist identifier');
  }

  if (!getOutputConfig(station)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Output not configured');
  }

  const clientIp = getRealClientIp(req);
  const userAgent = req.headers['user-agent'] || '';
  const expectedSid = computeHlsSessionId(clientIp, userAgent, station, mount);
  if (!timingSafeSidEqual(sid, expectedSid)) {
    res.writeHead(403, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ ok: false, error: 'Session identifier mismatch' }));
  }

  const br = activeBreaks[station];
  const breakDur = br && br.dur ? br.dur : DEFAULT_BREAK_SEC;
  const key = `${station}:${mount}`;
  const profile = streamProfiles[key] || streamProfiles[`managed:${station}:${mount}`] || streamProfiles[station] || null;

  const decisionKey = `${station}|${mount}|${sid}|${breakId}`;
  const cachedDecision = sgaiDecisionCache.get(decisionKey);
  let decision = { action: 'bypass' };
  if (cachedDecision && cachedDecision.expiresAt > Date.now()) {
    decision = cachedDecision.decision;
  } else {
    try {
      decision = await decideAdForListener(req, station, 'url');
    } catch (_) {
      decision = { action: 'bypass' };
    }

    const decisionTtlMs = Math.max(120000, (breakDur + 60) * 1000);
    sgaiDecisionCache.set(decisionKey, {
      decision,
      expiresAt: Date.now() + decisionTtlMs,
    });

    while (sgaiDecisionCache.size > 1000) {
      const oldest = sgaiDecisionCache.keys().next().value;
      if (oldest === undefined) break;
      sgaiDecisionCache.delete(oldest);
    }
  }

  const baseUrl = resolvePublicBaseUrl(req);
  const mediaUrl = decision && decision.action === 'ad' ? decision.ad_url : (decision && decision.mediaUrl);
  const vastDur = decision && typeof decision.duration_sec === 'number' && isFinite(decision.duration_sec)
    ? Math.max(1, Math.round(decision.duration_sec))
    : 0;
  const dur = vastDur || breakDur;

  if (!mediaUrl) {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({ ASSETS: [] }));
  }

  const assetId = computeAdAssetId(mediaUrl, profile, dur);
  try {
    await ensureAdAssetHls(assetId, mediaUrl, profile, dur);
  } catch (e) {
    console.error('[SGAI] build asset failed:', e && e.message);
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({ ASSETS: [] }));
  }

  const payload = {
    ASSETS: [
      { URI: `${baseUrl}/adasset/${assetId}/index.m3u8`, DURATION: Number(dur) },
    ],
  };

  res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(payload));
}

function handleAdAsset(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length !== 3) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad adasset path');
  }
  let assetId;
  let file;
  try {
    assetId = decodeURIComponent(parts[1]);
    file = decodeURIComponent(parts[2]);
  } catch (_) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Malformed adasset path');
  }

  if (!ASSET_ID_RE.test(assetId) || !HLS_FILE_RE.test(file)) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Invalid adasset identifier');
  }

  const dir = path.resolve(ADASSET_ROOT, assetId);
  if (!dir.startsWith(path.resolve(ADASSET_ROOT) + path.sep)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }
  const full = resolveSafeChildPath(dir, file);
  if (!full) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }

  fs.readFile(full, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    const ct = file.endsWith('.m3u8') ? 'application/vnd.apple.mpegurl' : 'video/mp2t';
    res.writeHead(200, {
      'Content-Type': ct,
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': file.endsWith('.m3u8') ? 'no-cache' : 'public, max-age=60',
    });
    res.end(data);
  });
}

module.exports = {
  ASSET_ID_RE,
  HLS_FILE_RE,
  SID_RE,
  sgaiDecisionCache,
  computeHlsSessionId,
  timingSafeSidEqual,
  rewritePlaylistForHlsSsai,
  pruneAdAssets,
  handleHls,
  handleSgaiAssetList,
  handleAdAsset,
};
