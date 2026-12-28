'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const { URL } = require('url');
const {
  SPLICECAST_VERSION,
  DEFAULT_BREAK_SEC,
  MAX_BREAK_CAP_SEC,
  BREAK_COOLDOWN_MS,
  PREROLL_COOLDOWN_MS,
  PREROLL_PROBE_WAIT_MS,
  ORIGIN_PREPARE_WINDOW_MS,
  MAX_PREPARED_ORIGIN_MS,
  MAX_PREPARED_ORIGIN_BYTES,
  ORIGIN_RECONNECT_MAX_MS,
  MAX_LISTENERS,
  ENABLE_VALIDATED_AAC_SILENCE,
  originHttpAgent,
  originHttpsAgent,
} = require('../config/env');
const {
  getOutputConfig,
  getPrerollSettings,
  findOutputByPublicPath,
  resolveOriginUrl,
} = require('../config/runtime-config');
const { isPublicIp, validateOutboundUrl } = require('../security/ssrf');
const {
  formatIpForStorage,
  formatUaForStorage,
  sanitizeUrlForDisplay,
} = require('../security/privacy');
const { extractListenerContext } = require('../context/listener-context');
const {
  AdtsParser,
  getAdtsHeaderInfoFromFrame,
  parseAllAdtsFramesDetailed,
} = require('../audio/adts');
const { findMp3SyncOffset } = require('../audio/mp3');
const {
  streamProfiles,
  getCachedStreamProfile,
  buildStreamCodecProfile,
  mergeAdtsIntoProfile,
  computeAacFrameDurationMs,
  detectStreamProfile,
} = require('../audio/profile');
const { generateValidatedEncodedAacSilence } = require('../audio/ffmpeg');
const { fetchAdToBuffer } = require('../audio/ad-cache');
const { decideAdForListener } = require('../vast/decision');
const { fireVastBeacon } = require('../vast/beacons');
const { inBreakWindow } = require('./breaks');
const { decodeLatin1, matchMetadataBreakCue, writeAudioWithMetaOut } = require('./icy');
const { aacDiagnostics, logSpliceDiagnostics } = require('./diagnostics');
const {
  sqliteTelemetry,
  activeListenersByOutput,
  getTotalActiveListeners,
  recordOutputConnect,
  recordOutputAdPlay,
  recordOutputVastNoFill,
  recordOutputDisconnectBytes,
  registerActiveListener,
  unregisterActiveListener,
} = require('../telemetry/stats');
const { makeGaClientId, sendGa4Event } = require('../telemetry/ga4');

// Per-output + listener pre-roll cooldown map: station|ip|ua -> { ts, expiresAt }
const preRollCooldowns = new Map();
const MAX_PREROLL_COOLDOWN_ENTRIES = 50000;

function setPrerollCooldown(key, entry) {
  if (preRollCooldowns.has(key)) preRollCooldowns.delete(key);
  while (preRollCooldowns.size >= MAX_PREROLL_COOLDOWN_ENTRIES) {
    const oldest = preRollCooldowns.keys().next().value;
    if (oldest === undefined) break;
    preRollCooldowns.delete(oldest);
  }
  preRollCooldowns.set(key, entry);
}

setInterval(() => {
  const now = Date.now();
  for (const [key, rec] of preRollCooldowns.entries()) {
    const expiresAt = rec && typeof rec === 'object' ? Number(rec.expiresAt || 0) : (Number(rec) + PREROLL_COOLDOWN_MS);
    if (!expiresAt || now > expiresAt) {
      preRollCooldowns.delete(key);
    }
  }
}, 60000).unref();

function extractStationMapping(url) {
  const managed = findOutputByPublicPath(url.pathname);
  if (managed) {
    return {
      station: managed.key,
      mountPath: managed.publicPath,
    };
  }
  return { station: undefined, mountPath: url.pathname };
}

function handleListenStream(req, res, url) {
  const { station, mountPath } = extractStationMapping(url);
  if (!station) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not found');
  }

  if (MAX_LISTENERS > 0 && getTotalActiveListeners() >= MAX_LISTENERS) {
    res.writeHead(503, { 'Content-Type': 'text/plain' });
    return res.end('Server at listener capacity');
  }

  const profileKey = `managed:${station}:${mountPath}`;
  const cachedProfile = getCachedStreamProfile(profileKey);
  if (cachedProfile) {
    proxyWithBreakDetectionAndInlineAd(req, res, station, mountPath, cachedProfile, profileKey);
    return;
  }

  const immediateProfile = buildStreamCodecProfile(null, null, {
    codec: 'mp3',
    sample_rate: 44100,
    channels: 2,
    bitrate: 128000,
  });
  detectStreamProfile(station, mountPath).catch(() => {});
  proxyWithBreakDetectionAndInlineAd(req, res, station, mountPath, immediateProfile, profileKey);
}

function proxyWithBreakDetectionAndInlineAd(clientReq, clientRes, station, mountPath, profile, profileKey = '') {
  const resolvedOrigin = resolveOriginUrl(station);
  if (!resolvedOrigin) {
    clientRes.writeHead(404, { 'Content-Type': 'text/plain' });
    clientRes.end('Output origin not configured');
    return;
  }
  let originUrl;
  try {
    originUrl = new URL(resolvedOrigin);
  } catch (_) {
    clientRes.writeHead(502, { 'Content-Type': 'text/plain' });
    clientRes.end('Invalid origin URL');
    return;
  }

  let originProfile = profile;
  let isAac = (originProfile.codec || '').toLowerCase() === 'aac';

  let adtsParser = isAac ? new AdtsParser({ requireSyncConfirmation: true }) : null;
  let adtsTemplate = null;
  let originAdtsHeader = null;
  let latestOriginTitle = '';

  let preparedOriginFrames = [];
  let preparedOriginBytes = 0;
  let preparedOriginMs = 0;
  let preparingOriginResume = false;
  let prepareStartedAtMs = 0;
  let reconnectStartedAtMs = 0;
  let reconnectAttempts = 0;
  let cancelDrainWait = null;

  function clearPreparedOriginBuffer() {
    preparedOriginFrames = [];
    preparedOriginBytes = 0;
    preparedOriginMs = 0;
  }

  function pushPreparedOriginFrame(frame, hdr) {
    const durationMs = computeAacFrameDurationMs(originProfile, hdr);
    preparedOriginFrames.push({ buf: frame, header: hdr, durationMs });
    preparedOriginBytes += frame.length;
    preparedOriginMs += durationMs;

    while (preparedOriginFrames.length > 1 && (preparedOriginMs > MAX_PREPARED_ORIGIN_MS || preparedOriginBytes > MAX_PREPARED_ORIGIN_BYTES)) {
      const dropped = preparedOriginFrames.shift();
      preparedOriginBytes -= dropped.buf.length;
      preparedOriginMs -= dropped.durationMs;
    }
  }

  function captureOriginAdtsHeader(hdr) {
    if (!hdr) return;
    const prev = originAdtsHeader;
    originAdtsHeader = hdr;

    if (profileKey && prev && (
      prev.sfi !== hdr.sfi ||
      prev.channelConfig !== hdr.channelConfig ||
      prev.adtsProfile !== hdr.adtsProfile
    )) {
      console.warn(
        `⚠️ [${station}] Origin ADTS config changed (sfi ${prev.sfi}->${hdr.sfi}, ch ${prev.channelConfig}->${hdr.channelConfig}, prof ${prev.adtsProfile}->${hdr.adtsProfile}); invalidating cached profile`
      );
      delete streamProfiles[profileKey];
      detectStreamProfile(station, mountPath).catch(() => {});
    }

    originProfile = mergeAdtsIntoProfile(originProfile, hdr);
    if (profileKey && streamProfiles[profileKey]) {
      streamProfiles[profileKey] = mergeAdtsIntoProfile(streamProfiles[profileKey], hdr);
    }
  }

  const listenerCtx = extractListenerContext(clientReq);
  const clientIp = listenerCtx.clientIp;
  const userAgent = listenerCtx.userAgent;
  const storedIp = formatIpForStorage(clientIp);
  const storedUa = formatUaForStorage(userAgent);
  const referer = listenerCtx.refererUrl || '';
  const clientId = makeGaClientId(clientIp, userAgent);
  const geo = listenerCtx.ipGeo;
  const connectTimeMs = Date.now();
  let gaFinalized = false;
  let totalAdsInjected = 0;

  const baseOriginHeaders = {
    'User-Agent': userAgent || `Mozilla/5.0 (compatible; SpliceCast/${SPLICECAST_VERSION})`,
    'Accept': '*/*',
    'Icy-MetaData': '1',
    'Host': originUrl.host,
    ...(isPublicIp(clientIp) ? { 'X-Forwarded-For': clientIp, 'X-Real-IP': clientIp } : {}),
    'Connection': 'close',
  };

  let originReq = null;
  let ended = false;
  let playingAd = false;
  let decidingAd = false;
  let manualAdPlayed = false;
  let reconnectTimer = null;
  let aacKeepAliveTimer = null;
  let isFirstOriginConnection = true;
  let cancelAdPacing = null;

  function stopAacKeepAlive() {
    if (aacKeepAliveTimer) {
      clearInterval(aacKeepAliveTimer);
      aacKeepAliveTimer = null;
    }
  }

  recordOutputConnect(station);
  console.log(`🎧 Listener connected: ${station} (${storedIp || 'redacted'}) -> ${sanitizeUrlForDisplay(originUrl.toString())}`);
  const connId = registerActiveListener(station, {
    ip: storedIp,
    user_agent: storedUa,
    connected_at: new Date(connectTimeMs).toISOString(),
    connect_time_ms: connectTimeMs,
    city: listenerCtx.city || '',
    province: listenerCtx.province || '',
    country: listenerCtx.country || '',
    geo_source: listenerCtx.geoSource || 'unknown',
    age_group: listenerCtx.age || '',
    gender: listenerCtx.gender || '',
    interests: listenerCtx.interests || '',
    custom_attrs: listenerCtx.custom || {},
    listener_id: listenerCtx.listenerId || '',
    source_platform: listenerCtx.sourcePlatform || 'unknown',
    referer_host: listenerCtx.refererHost || '',
    device_type: listenerCtx.deviceType || 'unknown',
    getBytes: () => icyOutCtx.bytesOut || 0,
    getAds: () => totalAdsInjected || 0,
  });

  let listenerDecremented = false;
  function markListenerDisconnected() {
    if (!listenerDecremented) {
      listenerDecremented = true;
      unregisterActiveListener(station, connId);
      recordOutputDisconnectBytes(station, icyOutCtx.bytesOut || 0);
    }
  }

  function cleanupClientSession(reason) {
    markListenerDisconnected();
    stopAacKeepAlive();
    preparingOriginResume = false;
    clearPreparedOriginBuffer();
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (typeof cancelAdPacing === 'function') {
      cancelAdPacing();
    }
    if (typeof cancelDrainWait === 'function') {
      cancelDrainWait();
    }
    if (!ended) {
      ended = true;
      if (originReq) {
        originReq.destroy();
        originReq = null;
      }
    }
    finalizeStreamAnalytics(reason);
  }

  clientRes.on('close', () => {
    try {
      cleanupClientSession('client_close');
    } catch (err) {
      console.error('Error in client close handler:', err);
    }
  });

  clientRes.on('error', () => {
    try {
      cleanupClientSession('client_error');
    } catch (err) {
      console.error('Error in client error handler:', err);
    }
  });

  let metaBreakArmed = true;
  let hasSeenNormalTitle = false;
  let needsMp3Sync = false;
  let mp3SyncSkippedBytes = 0;
  let lastBreakTriggerTimeMs = 0;
  let currentBreakEndMs = 0;
  let skipUntilPostBreak = false;

  const wantsMetaOut = clientReq.headers['icy-metadata'] === '1';
  let icyOutCtx = {
    wantsMetaOut,
    bytesSinceMetaOut: 0,
    metaIntOut: 16000,
    currentStreamTitle: '',
    currentStreamUrl: '',
    bytesOut: 0,
  };
  let headersSent = false;

  sendGa4Event({
    clientId,
    eventName: 'stream_start',
    timestampMicros: connectTimeMs * 1000,
    userLocation: geo.user_location,
    params: {
      station,
      mount: mountPath,
      user_agent: storedUa,
      ssai_country: listenerCtx.country || geo.country,
      ssai_region: listenerCtx.province || geo.region,
      ssai_city: listenerCtx.city || geo.city,
    },
  });

  function finalizeStreamAnalytics(reason) {
    if (gaFinalized) return;
    gaFinalized = true;

    const endTimeMs = Date.now();
    const durationSec = Math.max(0, Math.round((endTimeMs - connectTimeMs) / 1000));
    const bytesSent = icyOutCtx.bytesOut || 0;

    sqliteTelemetry.recordSession({
      station,
      mount_path: mountPath,
      started_at: connectTimeMs,
      ended_at: endTimeMs,
      duration_sec: durationSec,
      bytes_sent: bytesSent,
      ads_injected: totalAdsInjected,
      ip: storedIp,
      user_agent: storedUa,
      listener_id: listenerCtx.listenerId || '',
      city: listenerCtx.city || geo.city || '',
      province: listenerCtx.province || geo.region || '',
      country: listenerCtx.country || geo.country || '',
      geo_source: listenerCtx.geoSource || 'unknown',
      device_type: listenerCtx.deviceType || 'unknown',
      source_platform: listenerCtx.sourcePlatform || 'unknown',
      referer_host: listenerCtx.refererHost || '',
      age_group: listenerCtx.age || '',
      gender: listenerCtx.gender || '',
      interests: listenerCtx.interests || '',
      custom_attrs: listenerCtx.custom || {},
      end_reason: reason || 'client_close',
    });

    sendGa4Event({
      clientId,
      eventName: 'stream_end',
      timestampMicros: endTimeMs * 1000,
      userLocation: geo.user_location,
      params: {
        station,
        mount: mountPath,
        duration_sec: durationSec,
        bytes_sent: bytesSent,
        end_reason: reason || 'client_close',
        user_agent: storedUa,
        ssai_country: listenerCtx.country || geo.country,
        ssai_region: listenerCtx.province || geo.region,
        ssai_city: listenerCtx.city || geo.city,
        engagement_time_msec: Math.max(1000, durationSec * 1000),
      },
    });
  }

  function scheduleReconnect(reason) {
    if (ended) return;
    if (reconnectTimer) return;

    const now = Date.now();
    if (!reconnectStartedAtMs) reconnectStartedAtMs = now;
    if ((now - reconnectStartedAtMs) >= ORIGIN_RECONNECT_MAX_MS) {
      console.error(`❌ Origin reconnect exceeded ${ORIGIN_RECONNECT_MAX_MS}ms for ${station} (${reason || 'unknown'}); closing listener session`);
      if (!clientRes.writableEnded && !clientRes.destroyed) {
        try { clientRes.end(); } catch (_) {}
      }
      cleanupClientSession('origin_reconnect_timeout');
      return;
    }

    const delayMs = Math.min(2000, 300 * Math.pow(2, Math.min(reconnectAttempts, 3)));
    reconnectAttempts += 1;
    console.log(`🔁 Reconnecting to origin for ${station} in ${delayMs}ms (attempt=${reconnectAttempts}): ${reason || ''}`);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      startOrigin();
    }, delayMs);
  }

  async function startOrigin(currentOriginUrl = originUrl, redirectDepth = 0) {
    if (ended) return;

    let validated;
    try {
      validated = await validateOutboundUrl(currentOriginUrl.toString());
    } catch (policyErr) {
      console.error(`❌ Origin blocked by outbound policy for ${station} (${sanitizeUrlForDisplay(currentOriginUrl.toString())}): ${policyErr.message}`);
      if (!headersSent && !clientRes.writableEnded && !clientRes.destroyed) {
        clientRes.writeHead(502, { 'Content-Type': 'text/plain' });
        clientRes.end('Origin rejected by outbound security policy');
      }
      cleanupClientSession('origin_policy_rejected');
      return;
    }

    if (ended) return;

    const safeUrl = validated.url;
    const isHttps = safeUrl.protocol === 'https:';
    const bareHost = safeUrl.hostname.replace(/^\[|\]$/g, '');
    const reqHeaders = {
      ...baseOriginHeaders,
      Host: safeUrl.host,
    };

    const originOptions = {
      method: 'GET',
      protocol: safeUrl.protocol,
      hostname: bareHost,
      port: safeUrl.port || (isHttps ? 443 : 80),
      path: safeUrl.pathname + safeUrl.search,
      headers: reqHeaders,
      agent: isHttps ? originHttpsAgent : originHttpAgent,
      ...(validated.lookup ? { lookup: validated.lookup } : {}),
      ...(isHttps && !net.isIP(bareHost) ? { servername: bareHost } : {}),
    };

    originReq = (isHttps ? https : http).request(
      originOptions,
      (originRes) => {
        if (originReq) {
          originReq.setTimeout(0);
        }

        if ([301, 302, 303, 307, 308].includes(originRes.statusCode) && originRes.headers.location && redirectDepth < 3) {
          let nextUrl;
          try {
            nextUrl = new URL(originRes.headers.location, safeUrl);
          } catch (_) {
            originRes.resume();
            cleanupClientSession('invalid_origin_redirect');
            return;
          }
          console.log(
            `↪️ Origin redirect (${originRes.statusCode}) for ${station}: ${sanitizeUrlForDisplay(safeUrl.toString())} -> ${sanitizeUrlForDisplay(nextUrl.toString())}`
          );
          originRes.resume();
          startOrigin(nextUrl, redirectDepth + 1);
          return;
        }

        if (originRes.statusCode !== 200) {
          console.error(
            `❌ Origin unavailable for ${station} (${sanitizeUrlForDisplay(safeUrl.toString())}): HTTP ${originRes.statusCode}, content-type=${originRes.headers['content-type'] || 'none'}`
          );
          if (!headersSent) {
            clientRes.writeHead(originRes.statusCode || 502, { 'Content-Type': 'text/plain' });
          }
          clientRes.end('Origin unavailable');
          originRes.resume();
          ended = true;
          return;
        }

        const originCt = String(originRes.headers['content-type'] || '').toLowerCase();
        if (!isAac && (originCt.includes('aac') || originCt.includes('mp4'))) {
          isAac = true;
          originProfile = { ...originProfile, codec: 'aac' };
          if (!adtsParser) adtsParser = new AdtsParser({ requireSyncConfirmation: true });
        }
        const icyBr = parseInt(String(originRes.headers['icy-br'] || '0'), 10);
        if (icyBr > 0 && (!originProfile || !originProfile.bitrate || originProfile.bitrate === 128000)) {
          originProfile = { ...originProfile, codec: isAac ? 'aac' : 'mp3', bitrate: icyBr * 1000 };
        }

        const metaIntIn = parseInt(originRes.headers['icy-metaint'] || '0', 10);
        const hasMetaIn = metaIntIn > 0;
        let bytesUntilMetaIn = hasMetaIn ? metaIntIn : Number.MAX_SAFE_INTEGER;

        let readingMetaIn = false;
        let inMetaLen = 0;
        let inMetaBuf = Buffer.alloc(0);

        if (!headersSent) {
          const headersOut = { ...originRes.headers };
          if (!headersOut['content-type']) {
            headersOut['content-type'] = isAac ? 'audio/aac' : 'audio/mpeg';
          }
          delete headersOut['content-length'];
          headersOut['Access-Control-Allow-Origin'] = '*';

          if (wantsMetaOut) {
            icyOutCtx.metaIntOut = hasMetaIn ? metaIntIn : 16000;
            headersOut['icy-metaint'] = String(icyOutCtx.metaIntOut);
          } else {
            delete headersOut['icy-metaint'];
          }

          clientRes.writeHead(200, headersOut);
          headersSent = true;

          // --- BEGIN PRE-ROLL LOGIC ---
          const isFirstConnect = isFirstOriginConnection;
          isFirstOriginConnection = false;

          if (isFirstConnect && inBreakWindow(station)) {
            manualAdPlayed = true;
          }

          const prerollCfg = getPrerollSettings(station);
          if (isFirstConnect && prerollCfg.enabled) {
            const cooldownKey = `${station}|${clientIp}|${userAgent}`;
            const prevEntry = preRollCooldowns.get(cooldownKey);
            const lastPreroll = prevEntry && typeof prevEntry === 'object' ? Number(prevEntry.ts || 0) : Number(prevEntry || 0);
            const nowMs = Date.now();
            const stationCooldownMs = prerollCfg.cooldownMs;

            if (stationCooldownMs <= 0 || !lastPreroll || (nowMs - lastPreroll >= stationCooldownMs)) {
              console.log(
                `🎬 Pre-roll triggered for ${station} listener (IP=${storedIp || 'redacted'}, vast=${prerollCfg.mode}, cooldown=${prerollCfg.cooldownSec}s)`
              );
              if (stationCooldownMs > 0) {
                setPrerollCooldown(cooldownKey, { ts: nowMs, expiresAt: nowMs + stationCooldownMs });
              }

              playingAd = true;
              decidingAd = false;
              skipUntilPostBreak = false;
              lastBreakTriggerTimeMs = nowMs;

              runAdBreak('preroll', null);
            } else {
              const remainSec = Math.max(1, Math.ceil((stationCooldownMs - (nowMs - lastPreroll)) / 1000));
              console.log(`⏭️ Pre-roll skipped for ${station} (on cooldown, ${remainSec}s remaining)`);
              sqliteTelemetry.recordAdEvent({
                station,
                trigger_type: 'preroll',
                outcome: 'skipped_cooldown',
                listener_ip: storedIp,
                reason: `cooldown_${remainSec}s_remaining`,
              });
              if (lastPreroll > 0) {
                lastBreakTriggerTimeMs = lastPreroll;
              }
            }
          }
          // --- END PRE-ROLL LOGIC ---
        }

        function forwardAudioChunk(audioSlice) {
          if (!audioSlice || audioSlice.length === 0) return;

          if (!isAac) {
            if (playingAd || skipUntilPostBreak) return;
            if (needsMp3Sync) {
              const syncOffset = findMp3SyncOffset(audioSlice);
              if (syncOffset < 0) {
                mp3SyncSkippedBytes += audioSlice.length;
                if (mp3SyncSkippedBytes < 8192) return;
                needsMp3Sync = false;
                mp3SyncSkippedBytes = 0;
              } else {
                needsMp3Sync = false;
                mp3SyncSkippedBytes = 0;
                if (syncOffset > 0) audioSlice = audioSlice.subarray(syncOffset);
                if (!audioSlice.length) return;
              }
            }
            writeAudioWithMetaOut(clientRes, audioSlice, icyOutCtx);
            return;
          }

          if (playingAd) {
            if (preparingOriginResume) {
              const { frames, headers } = adtsParser.feedDetailed(audioSlice);
              for (let idx = 0; idx < frames.length; idx++) {
                const frame = frames[idx];
                const hdr = headers[idx];
                captureOriginAdtsHeader(hdr);
                if (!adtsTemplate) adtsTemplate = getAdtsHeaderInfoFromFrame(frame);
                pushPreparedOriginFrame(frame, hdr);
              }
            } else if (!originAdtsHeader) {
              const { frames, headers } = adtsParser.feedDetailed(audioSlice);
              if (frames.length > 0) {
                captureOriginAdtsHeader(headers[0]);
                if (!adtsTemplate) adtsTemplate = getAdtsHeaderInfoFromFrame(frames[0]);
                adtsParser.reset();
              }
            }
            return;
          }

          if (skipUntilPostBreak) return;

          const { frames, headers } = adtsParser.feedDetailed(audioSlice);
          if (frames.length > 0) {
            stopAacKeepAlive();
          }
          for (let idx = 0; idx < frames.length; idx++) {
            const frame = frames[idx];
            const hdr = headers[idx];
            captureOriginAdtsHeader(hdr);
            if (!adtsTemplate) adtsTemplate = getAdtsHeaderInfoFromFrame(frame);
            writeAudioWithMetaOut(clientRes, frame, icyOutCtx);
          }
        }

        originRes.on('data', (chunk) => {
          if (ended) return;
          if (chunk && chunk.length > 0) {
            reconnectStartedAtMs = 0;
            reconnectAttempts = 0;
          }

          let offset = 0;
          while (offset < chunk.length) {
            const left = chunk.length - offset;

            if (!inBreakWindow(station)) {
              manualAdPlayed = false;
            } else if (!manualAdPlayed && !playingAd && !decidingAd) {
              manualAdPlayed = true;
              decidingAd = true;
              runAdBreak('url', null);
            }

            if (!hasMetaIn) {
              forwardAudioChunk(chunk.subarray(offset));
              offset = chunk.length;
              continue;
            }

            if (bytesUntilMetaIn > 0) {
              const n = Math.min(bytesUntilMetaIn, left);
              forwardAudioChunk(chunk.subarray(offset, offset + n));
              offset += n;
              bytesUntilMetaIn -= n;
            } else {
              if (offset >= chunk.length) break;

              if (!readingMetaIn) {
                const L = chunk[offset];
                offset += 1;
                inMetaLen = L * 16;
                inMetaBuf = Buffer.alloc(0);

                if (inMetaLen === 0) {
                  bytesUntilMetaIn = metaIntIn;
                  continue;
                }
                readingMetaIn = true;
              }

              const take = Math.min(inMetaLen - inMetaBuf.length, chunk.length - offset);
              inMetaBuf = Buffer.concat([inMetaBuf, chunk.subarray(offset, offset + take)]);
              offset += take;

              if (inMetaBuf.length < inMetaLen) break;

              const text = decodeLatin1(inMetaBuf).replace(/\0+$/, '');
              readingMetaIn = false;
              inMetaLen = 0;
              inMetaBuf = Buffer.alloc(0);

              const m = /StreamTitle='([^']*)'/.exec(text);
              if (m) {
                const titleRaw = m[1].trim();
                const metaOutCfg = getOutputConfig(station);
                const breakCuesCfg = metaOutCfg ? metaOutCfg.break_trigger_cues : undefined;
                const cueMatch = matchMetadataBreakCue(titleRaw, breakCuesCfg);

                if (cueMatch.isAdBreak) {
                  const durationFromMeta = cueMatch.durationFromMeta;
                  const breakDurSec = durationFromMeta || DEFAULT_BREAK_SEC;
                  const now = Date.now();
                  const inCooldown = lastBreakTriggerTimeMs && (now - lastBreakTriggerTimeMs < BREAK_COOLDOWN_MS);
                  const inGuardWindow = currentBreakEndMs && now < currentBreakEndMs;

                  if (!hasSeenNormalTitle) {
                    metaBreakArmed = false;
                    console.log(`⏭️ Ignoring sticky break metadata "${titleRaw}" for ${station}`);
                  } else if (!inCooldown && !inGuardWindow && metaBreakArmed && !playingAd && !decidingAd) {
                    console.log(`💥 Inline metadata break for ${station} cue="${cueMatch.matchedCue}" (duration=${breakDurSec}s)`);
                    decidingAd = true;
                    metaBreakArmed = false;
                    lastBreakTriggerTimeMs = now;
                    runAdBreak('meta', durationFromMeta);
                  } else if (inGuardWindow) {
                    console.log(`⏭️ Skipping break cue for ${station} (inside declared break window)`);
                  } else if (inCooldown) {
                    console.log(`⏭️ Skipping break cue for ${station} (within cooldown window)`);
                  }

                  latestOriginTitle = titleRaw;
                  if (!playingAd) icyOutCtx.currentStreamTitle = titleRaw;
                } else {
                  hasSeenNormalTitle = true;
                  latestOriginTitle = titleRaw;
                  if (!playingAd) icyOutCtx.currentStreamTitle = titleRaw;
                  skipUntilPostBreak = false;
                  metaBreakArmed = true;
                  currentBreakEndMs = 0;
                }
              }

              bytesUntilMetaIn = metaIntIn;
            }
          }
        });

        originRes.on('end', () => {
          console.log(`ℹ️ originRes ended for ${station}`);
          if (!ended) {
            originReq = null;
            if (!playingAd) scheduleReconnect('originRes end');
          }
        });

        originRes.on('error', (err) => {
          console.error('originRes error:', err);
          if (!ended) {
            originReq = null;
            if (!playingAd) scheduleReconnect('originRes error');
          }
        });
      }
    );

    originReq.setTimeout(6000, () => {
      console.warn(`⏱️ Origin connect timeout for ${station}`);
      if (originReq) originReq.destroy(new Error('Origin connect timeout'));
    });

    originReq.on('error', (err) => {
      console.error('originReq error:', err);
      if (ended) return;
      if (playingAd) {
        originReq = null;
        return;
      }

      if (!clientRes.headersSent) {
        clientRes.writeHead(502, { 'Content-Type': 'text/plain' });
        clientRes.end('Origin connect error');
        ended = true;
      } else {
        originReq = null;
        scheduleReconnect('originReq error');
      }
    });

    originReq.end();
  }

  async function runAdBreak(trigger, metaDurationSec) {
    function waitPacedMs(ms) {
      if (ms <= 0 || ended || clientRes.writableEnded || clientRes.destroyed) {
        return Promise.resolve();
      }
      return new Promise((resolve) => {
        let timer = null;
        const done = () => {
          if (timer) {
            clearTimeout(timer);
            timer = null;
          }
          if (cancelAdPacing === done) cancelAdPacing = null;
          resolve();
        };
        cancelAdPacing = done;
        timer = setTimeout(done, ms);
      });
    }

    function writeWithBackpressure(chunk) {
      if (ended || clientRes.writableEnded || clientRes.destroyed) {
        return Promise.resolve(false);
      }
      const ok = writeAudioWithMetaOut(clientRes, chunk, icyOutCtx);
      if (ok !== false) return Promise.resolve(true);

      return new Promise((resolve) => {
        let settled = false;
        let timer = null;
        const finish = (canContinue) => {
          if (settled) return;
          settled = true;
          if (timer) {
            clearTimeout(timer);
            timer = null;
          }
          clientRes.removeListener('drain', onDrain);
          if (cancelDrainWait === onAbort) cancelDrainWait = null;
          resolve(canContinue);
        };
        const onDrain = () => finish(!ended && !clientRes.writableEnded && !clientRes.destroyed);
        const onAbort = () => finish(false);
        cancelDrainWait = onAbort;
        clientRes.once('drain', onDrain);
        timer = setTimeout(() => finish(!ended && !clientRes.writableEnded && !clientRes.destroyed), 3000);
      });
    }

    let usedPreparedSync = false;

    try {
      if (ended) return;

      if (trigger !== 'preroll') {
        const stationListeners = activeListenersByOutput.get(station);
        if (stationListeners && stationListeners.size > 5) {
          await waitPacedMs(Math.floor(Math.random() * 400));
          if (ended || clientRes.writableEnded || clientRes.destroyed) return;
        }
      }

      let effectiveProfile = (profileKey && getCachedStreamProfile(profileKey)) || originProfile || profile;
      if (originAdtsHeader) effectiveProfile = mergeAdtsIntoProfile(effectiveProfile, originAdtsHeader);

      if (trigger === 'preroll' && isAac && !effectiveProfile.verified_from_ffprobe && !effectiveProfile.verified_from_adts) {
        await Promise.race([
          detectStreamProfile(station, mountPath).catch(() => null),
          waitPacedMs(PREROLL_PROBE_WAIT_MS),
        ]);
        if (ended || clientRes.writableEnded || clientRes.destroyed) return;
        effectiveProfile = (profileKey && getCachedStreamProfile(profileKey)) || originProfile || profile;
        if (originAdtsHeader) effectiveProfile = mergeAdtsIntoProfile(effectiveProfile, originAdtsHeader);
        if (!effectiveProfile.verified_from_ffprobe && !effectiveProfile.verified_from_adts) {
          aacDiagnostics.skipped_unverified_config++;
          sqliteTelemetry.recordAdEvent({
            station,
            trigger_type: trigger,
            outcome: 'skipped_unverified',
            listener_ip: storedIp,
            reason: 'unverified_aac_config',
          });
          console.warn(`⏭️ [${station}] Skipping pre-roll: origin AAC codec config unverified within ${PREROLL_PROBE_WAIT_MS}ms`);
          return;
        }
      }

      const decision = await decideAdForListener(clientReq, station, trigger);
      effectiveProfile = (profileKey && getCachedStreamProfile(profileKey)) || effectiveProfile;
      if (originAdtsHeader) effectiveProfile = mergeAdtsIntoProfile(effectiveProfile, originAdtsHeader);
      if (effectiveProfile && (effectiveProfile.codec || '').toLowerCase() === 'aac' && !isAac) {
        isAac = true;
        originProfile = effectiveProfile;
        if (!adtsParser) adtsParser = new AdtsParser({ requireSyncConfirmation: true });
      }

      let adBuf = null;
      const beforeIncompatCount = aacDiagnostics.skipped_incompatible_encoder;
      if (decision && decision.action === 'ad' && decision.ad_url) {
        console.log(`🎧 Preparing ${trigger}-triggered ad: ${sanitizeUrlForDisplay(decision.ad_url)}`);
        try {
          adBuf = await fetchAdToBuffer(decision.ad_url, effectiveProfile, station, mountPath, decision.creative_id);
        } catch (mediaErr) {
          console.warn(`⚠️ Ad media preparation failed for ${station} (bypassing safely): ${mediaErr.message}`);
          adBuf = null;
        }
      }

      if (!adBuf || adBuf.length === 0) {
        recordOutputVastNoFill(station);
        const isIncompatSkip = aacDiagnostics.skipped_incompatible_encoder > beforeIncompatCount;
        sqliteTelemetry.recordAdEvent({
          station,
          trigger_type: trigger,
          outcome: isIncompatSkip ? 'skipped_incompatible' : 'no_fill',
          provider: decision && decision.provider ? decision.provider : '',
          creative_id: decision && decision.creative_id ? decision.creative_id : '',
          ad_url: decision && decision.ad_url ? sanitizeUrlForDisplay(decision.ad_url) : '',
          listener_ip: storedIp,
          reason: isIncompatSkip ? 'incompatible_encoder_no_libfdk' : ((decision && decision.reason) || 'empty_or_no_fill'),
        });
        console.log(`ℹ️ No ad decision or playable buffer for ${trigger}-triggered break, bypassing`);
        return;
      }

      if (trigger === 'meta' && metaBreakArmed) {
        console.warn(`⏭️ [${station}] Break cue ended before ad was ready; dropping stale ad decision`);
        return;
      }
      if (trigger === 'url' && !inBreakWindow(station)) {
        console.warn(`⏭️ [${station}] URL break window ended before ad was ready; dropping stale ad decision`);
        return;
      }

      if (ended || clientRes.writableEnded || clientRes.destroyed) return;

      let adFrameItems = [];
      let totalAdDurationMs = 0;
      if (isAac) {
        const parsedAd = parseAllAdtsFramesDetailed(adBuf);
        adFrameItems = parsedAd.frames.map((buf, idx) => {
          const hdr = parsedAd.headers[idx];
          return { buf, header: hdr, durationMs: computeAacFrameDurationMs(effectiveProfile, hdr) };
        });
        if (adFrameItems.length === 0) {
          console.warn(`⚠️ [${station}] Prepared AAC ad contained zero valid ADTS frames; bypassing`);
          return;
        }
        for (const item of adFrameItems) totalAdDurationMs += item.durationMs;
      }

      playingAd = true;
      decidingAd = false;
      preparingOriginResume = false;
      clearPreparedOriginBuffer();

      totalAdsInjected++;
      recordOutputAdPlay(station);
      sqliteTelemetry.recordAdEvent({
        station,
        trigger_type: trigger,
        outcome: 'played',
        provider: decision.provider || 'primary',
        creative_id: decision.creative_id || '',
        duration_sec: decision.duration_sec || (totalAdDurationMs > 0 ? Math.round(totalAdDurationMs / 1000) : 0),
        ad_url: decision.ad_url ? sanitizeUrlForDisplay(decision.ad_url) : '',
        listener_ip: storedIp,
        reason: 'ok',
      });
      const savedTitle = icyOutCtx.currentStreamTitle;
      icyOutCtx.currentStreamTitle = 'Advertisement';

      sendGa4Event({
        clientId,
        eventName: 'ad_play',
        timestampMicros: Date.now() * 1000,
        userLocation: geo.user_location,
        params: {
          station,
          mount: mountPath,
          trigger,
          ad_url: sanitizeUrlForDisplay(decision.ad_url),
          duration_sec: decision.duration_sec || 0,
          campaign_id: decision.campaign_id || undefined,
          user_agent: storedUa,
          referer: referer || undefined,
          ssai_country: listenerCtx.country || geo.country,
          ssai_region: listenerCtx.province || geo.region,
          ssai_city: listenerCtx.city || geo.city,
        },
      });

      const trk = decision.tracking || {};
      const firedBeacons = new Set();

      function emitMilestone(eventKey, beaconList) {
        if (ended || clientRes.writableEnded || clientRes.destroyed) return;
        if (firedBeacons.has(eventKey)) return;
        firedBeacons.add(eventKey);
        if (Array.isArray(beaconList)) {
          for (const bUrl of beaconList) {
            fireVastBeacon(bUrl, eventKey, station, listenerCtx);
          }
        }
      }

      let adBytesWritten = 0;
      const totalAdBytes = adBuf.length;
      const activeBitrate = (effectiveProfile && effectiveProfile.bitrate) || (originProfile && originProfile.bitrate) || 128000;
      const bytesPerSec = Math.max(1000, Math.round(activeBitrate / 8));
      const impressionByteThreshold = Math.min(Math.round(totalAdBytes * 0.10), bytesPerSec * 2);
      const burstBytes = Math.round(bytesPerSec * 1.5);
      const burstMs = 1500;
      const adStreamStartMs = Date.now();
      const adStartNs = process.hrtime.bigint();
      let adMediaDeliveredMs = 0;

      function emitAdProgressMilestones(bytesWritten) {
        if (bytesWritten > 0 && !firedBeacons.has('start')) emitMilestone('start', trk.start);
        if (bytesWritten >= impressionByteThreshold && !firedBeacons.has('impression')) emitMilestone('impression', trk.impression);
        if (bytesWritten >= Math.round(totalAdBytes * 0.25) && !firedBeacons.has('firstQuartile')) emitMilestone('firstQuartile', trk.firstquartile || trk.firstQuartile);
        if (bytesWritten >= Math.round(totalAdBytes * 0.50) && !firedBeacons.has('midpoint')) emitMilestone('midpoint', trk.midpoint);
        if (bytesWritten >= Math.round(totalAdBytes * 0.75) && !firedBeacons.has('thirdQuartile')) emitMilestone('thirdQuartile', trk.thirdquartile || trk.thirdQuartile);
      }

      async function paceAfterWrite(bytesWritten) {
        if (bytesWritten <= burstBytes) return;
        const targetElapsedMs = ((bytesWritten - burstBytes) / bytesPerSec) * 1000;
        const actualElapsedMs = Date.now() - adStreamStartMs;
        const waitMs = Math.round(targetElapsedMs - actualElapsedMs);
        if (waitMs >= 15) await waitPacedMs(waitMs);
      }

      async function paceAacFrameByMediaDuration() {
        if (adMediaDeliveredMs <= burstMs) return;
        const targetElapsedMs = adMediaDeliveredMs - burstMs;
        const actualElapsedMs = Number(process.hrtime.bigint() - adStartNs) / 1e6;
        const waitMs = Math.round(targetElapsedMs - actualElapsedMs);
        if (waitMs >= 15) await waitPacedMs(waitMs);
      }

      const vastDurationSec = decision.duration_sec || 0;
      const metaSec = metaDurationSec || 0;
      if (metaSec > 0 && vastDurationSec > 0 && metaSec > vastDurationSec) {
        currentBreakEndMs = Date.now() + metaSec * 1000;
        console.log(`🛡 Guarding break window for ~${metaSec}s (VAST=${vastDurationSec}s) to prevent repeat SSAI`);
      } else {
        currentBreakEndMs = 0;
      }

      let finishedAll = true;
      if (isAac) {
        for (const item of adFrameItems) {
          if (ended || clientRes.writableEnded || clientRes.destroyed) {
            finishedAll = false;
            break;
          }
          const wrote = await writeWithBackpressure(item.buf);
          if (!wrote) {
            finishedAll = false;
            break;
          }
          adBytesWritten += item.buf.length;
          adMediaDeliveredMs += item.durationMs;
          emitAdProgressMilestones(adBytesWritten);

          if (!preparingOriginResume && (totalAdDurationMs - adMediaDeliveredMs) <= ORIGIN_PREPARE_WINDOW_MS) {
            preparingOriginResume = true;
            prepareStartedAtMs = Date.now();
            clearPreparedOriginBuffer();
            if (adtsParser) adtsParser.reset();
            if (!originReq && !reconnectTimer) startOrigin();
          }

          await paceAacFrameByMediaDuration();
        }
      } else {
        const chunkSize = 4096;
        for (let offset = 0; offset < adBuf.length; offset += chunkSize) {
          if (ended || clientRes.writableEnded || clientRes.destroyed) {
            finishedAll = false;
            break;
          }
          const chunk = adBuf.subarray(offset, Math.min(offset + chunkSize, adBuf.length));
          const wrote = await writeWithBackpressure(chunk);
          if (!wrote) {
            finishedAll = false;
            break;
          }
          adBytesWritten += chunk.length;
          emitAdProgressMilestones(adBytesWritten);
          await paceAfterWrite(adBytesWritten);
        }
      }

      if (finishedAll && adBytesWritten > 0 && !ended && !clientRes.writableEnded && !clientRes.destroyed) {
        emitMilestone('complete', trk.complete);
      }

      if (ENABLE_VALIDATED_AAC_SILENCE && isAac && finishedAll && preparedOriginFrames.length === 0 && !ended && !clientRes.writableEnded && !clientRes.destroyed) {
        const silenceFrames = await generateValidatedEncodedAacSilence(effectiveProfile, 200);
        if (Array.isArray(silenceFrames) && silenceFrames.length > 0) {
          for (const sf of silenceFrames) {
            if (ended || clientRes.writableEnded || clientRes.destroyed) break;
            await writeWithBackpressure(sf);
          }
        }
      }

      icyOutCtx.currentStreamTitle = latestOriginTitle || savedTitle;

      if (isAac && finishedAll && !ended && !clientRes.writableEnded && !clientRes.destroyed) {
        aacDiagnostics.transitions_total++;
        if (trigger === 'preroll') aacDiagnostics.preroll_transitions++;
        else aacDiagnostics.midroll_transitions++;

        const firstOriginFrames = preparedOriginFrames.slice(0, 2);
        const bufferedMs = preparedOriginMs;
        const prepareLatencyMs = prepareStartedAtMs ? (Date.now() - prepareStartedAtMs) : 0;

        if (preparedOriginFrames.length > 0) {
          aacDiagnostics.prepare_hits++;
          for (const pf of preparedOriginFrames) {
            if (ended || clientRes.writableEnded || clientRes.destroyed) break;
            await writeWithBackpressure(pf.buf);
          }
        } else {
          aacDiagnostics.prepare_misses++;
        }

        usedPreparedSync = Boolean(preparingOriginResume && (preparedOriginFrames.length > 0 || (adtsParser && adtsParser.synced)));
        clearPreparedOriginBuffer();

        logSpliceDiagnostics({
          station,
          trigger,
          originProfile: effectiveProfile,
          lastAdFrames: adFrameItems.slice(-2),
          firstOriginFrames,
          prepareLatencyMs,
          bufferedMs,
        });
      }
    } catch (e) {
      console.error('runAdBreak error:', e);
    } finally {
      cancelAdPacing = null;
      cancelDrainWait = null;
      const wasPlayingAd = playingAd;
      playingAd = false;
      decidingAd = false;
      preparingOriginResume = false;
      clearPreparedOriginBuffer();
      skipUntilPostBreak = false;

      if (!ended) {
        if (wasPlayingAd) {
          if (isAac && adtsParser && !usedPreparedSync) {
            adtsParser.reset();
          } else if (!isAac) {
            needsMp3Sync = true;
            mp3SyncSkippedBytes = 0;
          }
        }
        if (!originReq && !reconnectTimer) startOrigin();
      }
    }
  }

  startOrigin();
}

module.exports = {
  preRollCooldowns,
  extractStationMapping,
  handleListenStream,
  proxyWithBreakDetectionAndInlineAd,
};
