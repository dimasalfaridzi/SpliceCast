'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');
const {
  AD_CACHE_SCHEMA_VERSION,
  ALLOW_AAC_PROFILE_MISMATCH,
  CACHE_DIR,
  CACHE_TTL_MS,
  MAX_DISK_CACHE_BYTES,
  MAX_AD_MEDIA_BYTES,
  AD_FETCH_TIMEOUT_MS,
  MAX_OUTBOUND_REDIRECTS,
  ffmpegCapabilities,
} = require('../config/env');
const { fetchUrl } = require('../security/ssrf');
const { sanitizeUrlForDisplay } = require('../security/privacy');
const { aacDiagnostics } = require('../stream/diagnostics');
const { parseAllAdtsFrames, validatePreparedAacFrames } = require('./adts');
const { stripId3v2 } = require('./mp3');
const { runFfmpegToBuffer } = require('./ffmpeg');

const adCache = new Map(); // cacheKey -> { buf: Buffer, expiresAt: number }
const MAX_RAM_AD_CACHE_ENTRIES = 100;
const adTranscodeInFlight = new Map(); // cacheKey -> Promise<Buffer>

function getRamAdCache(cacheKey) {
  const entry = adCache.get(cacheKey);
  if (!entry) return null;
  if (Buffer.isBuffer(entry)) return entry;
  if (entry.expiresAt && entry.expiresAt <= Date.now()) {
    adCache.delete(cacheKey);
    return null;
  }
  adCache.delete(cacheKey);
  adCache.set(cacheKey, entry);
  return entry.buf;
}

function setRamAdCache(cacheKey, buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) return;
  if (adCache.has(cacheKey)) adCache.delete(cacheKey);
  while (adCache.size >= MAX_RAM_AD_CACHE_ENTRIES) {
    const oldestKey = adCache.keys().next().value;
    if (oldestKey === undefined) break;
    adCache.delete(oldestKey);
  }
  adCache.set(cacheKey, { buf, expiresAt: Date.now() + CACHE_TTL_MS });
}

function getAdMaterialCacheIdentity(adUrl, creativeId = null) {
  try {
    const u = new URL(adUrl);

    if (creativeId && /^[a-z0-9_-]{3,64}$/i.test(creativeId)) {
      return `creative:${creativeId}`;
    }

    if (!u.search && /\.(mp3|aac|m4a|ogg|wav)$/i.test(u.pathname)) {
      const hash = crypto.createHash('sha256').update(adUrl).digest('hex').slice(0, 32);
      return `url:${hash}`;
    }

    const hash = crypto.createHash('sha256').update(adUrl).digest('hex').slice(0, 32);
    return `signed:${hash}`;
  } catch (_) {
    const hash = crypto.createHash('sha256').update(String(adUrl)).digest('hex').slice(0, 32);
    return `raw:${hash}`;
  }
}

function cacheKeyToPath(cacheKey) {
  const hash = crypto.createHash('sha1').update(cacheKey).digest('hex');
  return path.join(CACHE_DIR, `${hash}.bin`);
}

function pruneDiskCache() {
  let removedExpired = 0;
  let removedEvicted = 0;
  try {
    const now = Date.now();
    const entries = [];
    let totalBytes = 0;
    for (const file of fs.readdirSync(CACHE_DIR)) {
      if (!file.endsWith('.bin')) continue;
      const full = path.join(CACHE_DIR, file);
      try {
        const st = fs.statSync(full);
        if (!st.isFile()) continue;
        if ((now - st.mtimeMs) >= CACHE_TTL_MS) {
          fs.unlinkSync(full);
          removedExpired++;
          continue;
        }
        totalBytes += st.size;
        entries.push({ full, size: st.size, mtimeMs: st.mtimeMs });
      } catch (_) {}
    }

    if (totalBytes > MAX_DISK_CACHE_BYTES) {
      entries.sort((a, b) => a.mtimeMs - b.mtimeMs);
      for (const entry of entries) {
        if (totalBytes <= MAX_DISK_CACHE_BYTES) break;
        try {
          fs.unlinkSync(entry.full);
          totalBytes -= entry.size;
          removedEvicted++;
        } catch (_) {}
      }
    }
  } catch (e) {
    if (e.code !== 'ENOENT') {
      console.error('Disk cache prune error:', e.message);
    }
  }
  return { removedExpired, removedEvicted };
}

setInterval(() => {
  pruneDiskCache();
}, 15 * 60 * 1000).unref();

function clearAdCache() {
  const memEntries = adCache.size;
  adCache.clear();

  let diskFilesCleared = 0;
  try {
    const files = fs.readdirSync(CACHE_DIR);
    for (const file of files) {
      try {
        fs.unlinkSync(path.join(CACHE_DIR, file));
        diskFilesCleared++;
      } catch (e) {
        console.error('Failed to remove cache file:', file, e);
      }
    }
  } catch (e) {
    if (e.code !== 'ENOENT') {
      console.error('Error clearing disk cache directory:', e);
    }
  }

  return { cleared_memory_entries: memEntries, cleared_disk_files: diskFilesCleared };
}

async function downloadMediaToTempFile(mediaUrl) {
  const res = await fetchUrl(mediaUrl, {
    timeoutMs: AD_FETCH_TIMEOUT_MS,
    maxBytes: MAX_AD_MEDIA_BYTES,
    maxRedirects: MAX_OUTBOUND_REDIRECTS,
  });
  if (!res.ok) {
    throw new Error(`Ad media fetch returned HTTP ${res.status}`);
  }
  const buf = await res.buffer();
  if (!buf || buf.length === 0) {
    throw new Error('Ad media response was empty');
  }
  const tmpFile = path.join(os.tmpdir(), `splicecast-media-${crypto.randomBytes(12).toString('hex')}.tmp`);
  await fs.promises.writeFile(tmpFile, buf, { mode: 0o600 });
  return tmpFile;
}

async function fetchAdToBuffer(adUrl, profile, station, mountPath, creativeId = null) {
  const targetCodec = (profile.codec || 'mp3').toLowerCase();
  const isTargetAac = targetCodec.includes('aac');
  const sr = profile.output_sample_rate || profile.sample_rate || 44100;
  const ch = profile.decoded_channels || profile.channels || 2;
  const br = profile.bitrate || 128000;
  const brK = Math.max(32, Math.round(br / 1000));
  const container = isTargetAac ? 'adts' : 'mp3';

  let aacProfileName = profile.aac_extension_profile || profile.aac_profile_name || '';
  if (isTargetAac && (!aacProfileName || aacProfileName === 'unknown')) {
    if (profile.aac_profile_id === 1) aacProfileName = 'aac_low';
    else if (profile.aac_profile_id === 4) aacProfileName = 'aac_he';
    else if (profile.aac_profile_id === 28) aacProfileName = 'aac_he_v2';
    else aacProfileName = 'aac_low';
  }

  if (isTargetAac && (aacProfileName === 'aac_he' || aacProfileName === 'aac_he_v2') && !ffmpegCapabilities.useFdkAac && !ALLOW_AAC_PROFILE_MISMATCH) {
    aacDiagnostics.skipped_incompatible_encoder++;
    console.warn(
      `⚠️ [${station}] Skipping ad: origin uses ${aacProfileName}, but libfdk_aac is not available to encode a compatible creative`
    );
    return null;
  }

  const encoderName = isTargetAac ? (ffmpegCapabilities.useFdkAac ? 'libfdk_aac' : 'aac') : 'libmp3lame';
  const cacheKey = isTargetAac
    ? [
      AD_CACHE_SCHEMA_VERSION,
      station || 'unknownStation',
      mountPath || '',
      getAdMaterialCacheIdentity(adUrl, creativeId),
      targetCodec,
      container,
      aacProfileName,
      profile.core_sample_rate || '',
      sr,
      profile.adts_channel_config !== null && profile.adts_channel_config !== undefined ? profile.adts_channel_config : '',
      ch,
      brK,
      encoderName,
    ].join('|')
    : [
      AD_CACHE_SCHEMA_VERSION,
      station || 'unknownStation',
      mountPath || '',
      getAdMaterialCacheIdentity(adUrl, creativeId),
      targetCodec,
      container,
      sr,
      ch,
      brK,
    ].join('|');

  const memBuf = getRamAdCache(cacheKey);
  if (memBuf) {
    return memBuf;
  }

  if (adTranscodeInFlight.has(cacheKey)) {
    console.log(`⏳ Waiting for in-flight transcode: ${cacheKey}`);
    return await adTranscodeInFlight.get(cacheKey);
  }

  const diskPath = cacheKeyToPath(cacheKey);

  const workPromise = (async () => {
    try {
      const stat = await fs.promises.stat(diskPath);
      const age = Date.now() - stat.mtimeMs;
      if (age < CACHE_TTL_MS) {
        const fromDisk = await fs.promises.readFile(diskPath);
        if (fromDisk && fromDisk.length > 0) {
          if (isTargetAac) {
            const diskCheck = validatePreparedAacFrames(fromDisk, profile);
            if (!diskCheck.ok) {
              console.warn(`🗑️ Removing incompatible disk cached AAC ad (${diskCheck.reason})`);
              await fs.promises.unlink(diskPath).catch(() => {});
            } else {
              setRamAdCache(cacheKey, fromDisk);
              console.log(`📦 Loaded ad from disk cache: ${(fromDisk.length / 1024).toFixed(1)} KB [${cacheKey}]`);
              return fromDisk;
            }
          } else {
            setRamAdCache(cacheKey, fromDisk);
            console.log(`📦 Loaded ad from disk cache: ${(fromDisk.length / 1024).toFixed(1)} KB [${cacheKey}]`);
            return fromDisk;
          }
        }
      } else {
        await fs.promises.unlink(diskPath).catch(() => {});
      }
    } catch (e) {
      if (e.code !== 'ENOENT') {
        console.error('Disk cache check failed:', e.message);
      }
    }

    // Download via Node's SSRF-pinned, TLS-verified, redirect-validating HTTP client
    // before passing a local temp file to FFmpeg (restricted to file,pipe).
    let tmpInputFile = '';
    try {
      tmpInputFile = await downloadMediaToTempFile(adUrl);

      console.log(
        `🎛️ Transcoding ad → ${targetCodec} ${brK}kbps / ${ch}ch @ ${sr}Hz (ext=${aacProfileName || 'n/a'}, core_sr=${profile.core_sample_rate || 'n/a'}, encoder=${encoderName})`
      );

      const baseArgs = [
        '-hide_banner',
        '-loglevel', 'error',
        '-protocol_whitelist', 'file,pipe',
        '-i', tmpInputFile,
        '-vn',
        '-map', '0:a:0?',
        '-ac', String(ch),
        '-ar', String(sr),
        '-map_metadata', '-1',
      ];

      let formatArgs;
      if (targetCodec === 'mp3') {
        formatArgs = [
          '-codec:a', 'libmp3lame',
          '-b:a', `${brK}k`,
          '-write_xing', '0',
          '-f', 'mp3',
          'pipe:1',
        ];
      } else if (isTargetAac) {
        if (ffmpegCapabilities.useFdkAac) {
          formatArgs = [
            '-codec:a', 'libfdk_aac',
            '-profile:a', aacProfileName,
            '-b:a', `${brK}k`,
            '-afterburner', '1',
            '-f', 'adts',
            'pipe:1',
          ];
        } else {
          formatArgs = [
            '-codec:a', 'aac',
            '-b:a', `${brK}k`,
            '-f', 'adts',
            'pipe:1',
          ];
        }
      } else {
        console.warn(`⚠️ Unknown target codec "${targetCodec}", falling back to MP3 for ad`);
        formatArgs = [
          '-codec:a', 'libmp3lame',
          '-b:a', `${brK}k`,
          '-write_xing', '0',
          '-f', 'mp3',
          'pipe:1',
        ];
      }

      let buf;
      try {
        buf = await runFfmpegToBuffer([...baseArgs, ...formatArgs]);
      } catch (ffmpegErr) {
        if (formatArgs.includes('libfdk_aac')) {
          if ((aacProfileName === 'aac_he' || aacProfileName === 'aac_he_v2') && !ALLOW_AAC_PROFILE_MISMATCH) {
            aacDiagnostics.skipped_incompatible_encoder++;
            console.warn(`⚠️ FFmpeg libfdk_aac failed for ${aacProfileName}; refusing incompatible AAC-LC fallback`);
            return null;
          }
          console.warn('⚠️ FFmpeg libfdk_aac failed, retrying with native aac...');
          ffmpegCapabilities.useFdkAac = false;
          formatArgs = [
            '-codec:a', 'aac',
            '-b:a', `${brK}k`,
            '-f', 'adts',
            'pipe:1',
          ];
          buf = await runFfmpegToBuffer([...baseArgs, ...formatArgs]);
        } else {
          console.error(`❌ FFmpeg transcode error for ad URL (${sanitizeUrlForDisplay(adUrl)}):`, ffmpegErr.message);
          throw ffmpegErr;
        }
      }

      let cleaned = buf;
      if (targetCodec === 'mp3') {
        cleaned = stripId3v2(buf);
      } else if (isTargetAac) {
        const frames = parseAllAdtsFrames(buf);
        if (frames.length === 0) {
          console.warn('⚠️ No valid ADTS frames parsed from transcoded ad buffer; rejecting creative');
          aacDiagnostics.rejected_ad_config_mismatch++;
          return null;
        }

        let start = 0;
        let end = frames.length;
        if (frames.length > 4) {
          start = 2;
          end = frames.length - 1;
        } else if (frames.length > 2) {
          start = 1;
          end = frames.length - 1;
        }

        cleaned = Buffer.concat(frames.slice(start, end));
        console.log(
          `🧼 Trimmed ADTS ad frames: total=${frames.length}, used=${end - start}, dropped_head=${start}, dropped_tail=${frames.length - end}`
        );

        const validation = validatePreparedAacFrames(cleaned, profile);
        if (!validation.ok) {
          aacDiagnostics.rejected_ad_config_mismatch++;
          console.warn(`⚠️ [${station}] Rejecting prepared AAC ad (${validation.reason})`);
          return null;
        }
      }

      console.log(`📦 Transcoded & cached ad: ${(cleaned.length / 1024).toFixed(1)} KB [${cacheKey}]`);
      setRamAdCache(cacheKey, cleaned);

      try {
        await fs.promises.mkdir(path.dirname(diskPath), { recursive: true });
        await fs.promises.writeFile(diskPath, cleaned);
      } catch (writeErr) {
        console.error('Failed to write ad cache to disk:', writeErr.message);
      }

      return cleaned;
    } finally {
      if (tmpInputFile) {
        await fs.promises.unlink(tmpInputFile).catch(() => {});
      }
    }
  })();

  adTranscodeInFlight.set(cacheKey, workPromise);
  try {
    return await workPromise;
  } finally {
    adTranscodeInFlight.delete(cacheKey);
  }
}

module.exports = {
  adCache,
  MAX_RAM_AD_CACHE_ENTRIES,
  adTranscodeInFlight,
  getRamAdCache,
  setRamAdCache,
  getAdMaterialCacheIdentity,
  cacheKeyToPath,
  pruneDiskCache,
  clearAdCache,
  downloadMediaToTempFile,
  fetchAdToBuffer,
};
