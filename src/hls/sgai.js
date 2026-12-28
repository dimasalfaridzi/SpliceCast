'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const {
  DEFAULT_BREAK_SEC,
  HLS_SEG_TIME,
  ADASSET_ROOT,
} = require('../config/env');
const { getOutputConfig } = require('../config/runtime-config');
const { validateOutboundUrl } = require('../security/ssrf');
const { getRealClientIp } = require('../context/geo');
const { streamProfiles } = require('../audio/profile');
const { decideAdForListener } = require('../vast/decision');
const { activeBreaks } = require('../stream/breaks');
const {
  hlsNowPlaying,
  getHlsKey,
  getHlsDir,
  ensureHlsPipeline,
  touchShadowSession,
} = require('./pipeline');

const adAssetBuilds = new Map();     // assetId -> Promise<void>
const sgaiDecisionCache = new Map(); // station|mount|sid|breakId -> { decision, expiresAt }

function absBaseUrlFromReq(req) {
  const headers = (req && req.headers) || {};
  const host = String(headers['x-forwarded-host'] || headers.host || '');
  const fwdProto = String(headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const isHttps = fwdProto === 'https' || Boolean(req && req.socket && req.socket.encrypted);
  const proto = fwdProto === 'http' || fwdProto === 'https' ? fwdProto : (isHttps ? 'https' : 'http');
  return `${proto}://${host}`;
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
    const baseUrl = absBaseUrlFromReq(clientReqLike);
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
      console.log(`📌 [HLS][SGAI] Signaling interstitial station=${station} mount=${mount} sid=${sid} breakId=${breakId} dur=${dur}s`);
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

async function ensureAdAssetHls(assetId, adMediaUrl, profile, durationSec) {
  await validateOutboundUrl(adMediaUrl);
  const dir = path.join(ADASSET_ROOT, assetId);
  const playlistPath = path.join(dir, 'index.m3u8');
  if (fs.existsSync(playlistPath)) return;

  if (!adAssetBuilds.has(assetId)) {
    adAssetBuilds.set(assetId, (async () => {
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
          '-fflags', '+genpts',
          '-i', adMediaUrl,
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
        return new Promise((resolve, reject) => {
          const p = spawn('ffmpeg', buildArgs(codecName), { stdio: ['ignore', 'ignore', 'pipe'] });
          let errBuf = '';
          p.stderr.on('data', (d) => { errBuf += d.toString(); });
          p.on('close', (code) => {
            if (code === 0) return resolve();
            reject(new Error(`ffmpeg(${codecName}) exit ${code}: ${errBuf.slice(-1200)}`));
          });
        });
      }

      try {
        await run('libfdk_aac');
      } catch (e1) {
        console.error('[SGAI] libfdk_aac failed, retrying with native aac:', e1 && e1.message);
        await run('aac');
      }

      if (!fs.existsSync(playlistPath)) {
        throw new Error('adasset build produced no playlist');
      }
      const pl = fs.readFileSync(playlistPath, 'utf8');
      if (!pl.startsWith('#EXTM3U') || !pl.includes('.ts')) {
        throw new Error('adasset playlist invalid/empty');
      }
    })());
  }

  await adAssetBuilds.get(assetId);
}

function handleHls(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 4) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad HLS path');
  }
  const station = String(parts[1] || '').toLowerCase();
  const mount = String(parts[2] || '');
  const file = parts.slice(3).join('/');

  if (!getOutputConfig(station)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Output not configured');
  }

  ensureHlsPipeline(station, mount);

  const key = getHlsKey(station, mount);
  const dir = getHlsDir(key);
  const full = path.join(dir, file);

  if (!full.startsWith(dir)) {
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
    const sid = crypto.createHash('sha1').update(clientIp + '|' + ua).digest('hex');

    touchShadowSession({ sid, station, mount, clientIp, userAgent: ua });

    const maxTry = 5;
    const tryRead = (n) => {
      fs.readFile(full, 'utf8', (err, data) => {
        if (err) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          return res.end('Not found');
        }
        const looksOk = data.startsWith('#EXTM3U') && data.includes('#EXTINF');
        if (!looksOk && n < maxTry) return setTimeout(() => tryRead(n + 1), 30);

        const fakeReq = {
          headers: req.headers,
          socket: { remoteAddress: clientIp, encrypted: Boolean(req.socket && req.socket.encrypted) },
        };
        const rewritten = rewritePlaylistForHlsSsai(data, station, mount, sid, fakeReq);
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
    const ct = file.endsWith('.ts') ? 'video/mp2t' : 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': ct,
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'max-age=1',
    });
    res.end(data);
  });
}

async function handleSgaiAssetList(req, res, url) {
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 5) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad assetlist path');
  }

  const station = decodeURIComponent(parts[1]);
  const mount = decodeURIComponent(parts[2]);
  const sid = decodeURIComponent(parts[3]);
  const breakId = decodeURIComponent(parts[4]).replace(/\.json$/i, '');

  if (!getOutputConfig(station)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Output not configured');
  }

  const br = activeBreaks[station];
  const breakDur = br && br.dur ? br.dur : DEFAULT_BREAK_SEC;

  const clientIpRaw =
    req.headers['cf-connecting-ip'] ||
    req.headers['x-forwarded-for'] ||
    (req.socket && req.socket.remoteAddress) ||
    '';
  const clientIp = String(clientIpRaw).split(',')[0].trim();
  const userAgent = req.headers['user-agent'] || '';

  const key = `${station}:${mount}`;
  const profile = streamProfiles[key] || streamProfiles[`managed:${station}:${mount}`] || streamProfiles[station] || null;

  const decisionKey = `${station}|${mount}|${sid}|${breakId}`;
  const cachedDecision = sgaiDecisionCache.get(decisionKey);
  let decision = { action: 'bypass' };
  if (cachedDecision && cachedDecision.expiresAt > Date.now()) {
    decision = cachedDecision.decision;
    console.log(`♻️ [SGAI] Reusing cached decision for ${decisionKey} action=${decision.action}`);
  } else {
    try {
      decision = await decideAdForListener(
        {
          url: req.url,
          headers: {
            'cf-connecting-ip': clientIp,
            'x-forwarded-for': clientIp,
            'user-agent': userAgent,
            'referer': req.headers['referer'] || '',
            'origin': req.headers['origin'] || '',
          },
          socket: { remoteAddress: clientIp },
        },
        station
      );
    } catch (_) {
      decision = { action: 'bypass' };
    }

    const decisionTtlMs = Math.max(120000, (breakDur + 60) * 1000);
    sgaiDecisionCache.set(decisionKey, {
      decision,
      expiresAt: Date.now() + decisionTtlMs,
    });

    if (sgaiDecisionCache.size > 1000) {
      const now = Date.now();
      for (const [k, v] of sgaiDecisionCache) {
        if (!v || v.expiresAt <= now) sgaiDecisionCache.delete(k);
      }
    }
  }

  const baseUrl = absBaseUrlFromReq(req);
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
  if (parts.length < 3) {
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    return res.end('Bad adasset path');
  }
  const assetId = decodeURIComponent(parts[1]);
  const file = parts.slice(2).join('/');
  const dir = path.join(ADASSET_ROOT, assetId);
  const full = path.join(dir, file);

  if (!full.startsWith(dir)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('Forbidden');
  }

  fs.readFile(full, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    const ct =
      file.endsWith('.m3u8') ? 'application/vnd.apple.mpegurl' :
        file.endsWith('.ts') ? 'video/mp2t' :
          'application/octet-stream';

    res.writeHead(200, {
      'Content-Type': ct,
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': file.endsWith('.m3u8') ? 'no-cache' : 'public, max-age=60',
    });
    res.end(data);
  });
}

module.exports = {
  sgaiDecisionCache,
  rewritePlaylistForHlsSsai,
  handleHls,
  handleSgaiAssetList,
  handleAdAsset,
};
