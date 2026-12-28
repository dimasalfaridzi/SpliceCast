'use strict';

const { spawn } = require('child_process');
const {
  ENABLE_VALIDATED_AAC_SILENCE,
  ffmpegCapabilities,
} = require('../config/env');
const { validatePreparedAacFrames } = require('./adts');
const { ffmpegSemaphore, trackChildProcess } = require('./concurrency');

const validatedSilenceCache = new Map(); // silenceCacheKey -> Buffer[]
const MAX_VALIDATED_SILENCE_ENTRIES = 32;

async function runFfmpegToBuffer(args, timeoutMs = 15000) {
  const release = await ffmpegSemaphore.acquire(timeoutMs);
  try {
    return await new Promise((resolve, reject) => {
      const proc = trackChildProcess(spawn('ffmpeg', args, { stdio: ['ignore', 'pipe', 'pipe'] }));
      const chunks = [];
      let err = '';
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { proc.kill('SIGKILL'); } catch (_) {}
        reject(new Error(`ffmpeg timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      proc.stdout.on('data', (d) => chunks.push(d));
      proc.stderr.on('data', (d) => {
        if (err.length < 8192) err += d.toString();
      });

      proc.on('error', (e) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(e);
      });

      proc.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (code === 0) {
          resolve(Buffer.concat(chunks));
        } else {
          console.error('ffmpeg failed:', err.trim());
          reject(new Error(`ffmpeg exited with code ${code}`));
        }
      });
    });
  } finally {
    release();
  }
}

async function generateValidatedEncodedAacSilence(profile, targetMs = 200) {
  if (!ENABLE_VALIDATED_AAC_SILENCE) return null;
  if (!profile || String(profile.codec || '').toLowerCase() !== 'aac') return null;

  const useFdk = ffmpegCapabilities.useFdkAac;
  const extProfile = profile.aac_extension_profile || profile.aac_profile_name || 'aac_low';
  if ((extProfile === 'aac_he' || extProfile === 'aac_he_v2') && !useFdk) {
    return null;
  }

  const outputSr = profile.output_sample_rate || profile.sample_rate || 44100;
  const decodedCh = profile.decoded_channels || profile.channels || 2;
  const br = profile.bitrate || 64000;
  const brK = Math.max(32, Math.round(br / 1000));
  const encoderName = useFdk ? 'libfdk_aac' : 'aac';

  const silenceKey = [
    profile.core_aot || 2,
    extProfile,
    profile.core_sample_rate || '',
    outputSr,
    profile.adts_channel_config || '',
    profile.sbr_present,
    profile.ps_present,
    encoderName,
    brK,
    Math.round(targetMs),
    'v2',
  ].join('|');

  if (validatedSilenceCache.has(silenceKey)) {
    return validatedSilenceCache.get(silenceKey);
  }

  const durSec = Math.max(0.05, Math.min(2, targetMs / 1000));
  const args = [
    '-hide_banner', '-loglevel', 'error',
    '-f', 'lavfi',
    '-i', `anullsrc=r=${outputSr}:cl=${decodedCh === 1 ? 'mono' : 'stereo'}`,
    '-t', durSec.toFixed(3),
    '-vn',
    ...(useFdk
      ? ['-codec:a', 'libfdk_aac', '-profile:a', extProfile === 'unknown' ? 'aac_low' : extProfile, '-b:a', `${brK}k`]
      : ['-codec:a', 'aac', '-b:a', `${brK}k`]),
    '-f', 'adts',
    'pipe:1',
  ];

  try {
    const buf = await runFfmpegToBuffer(args, 5000);
    const validation = validatePreparedAacFrames(buf, profile);
    if (!validation.ok || validation.frames.length === 0) {
      return null;
    }
    while (validatedSilenceCache.size >= MAX_VALIDATED_SILENCE_ENTRIES) {
      const oldest = validatedSilenceCache.keys().next().value;
      if (oldest === undefined) break;
      validatedSilenceCache.delete(oldest);
    }
    validatedSilenceCache.set(silenceKey, validation.frames);
    return validation.frames;
  } catch (err) {
    console.warn('⚠️ Validated AAC silence generation failed:', err.message);
    return null;
  }
}

module.exports = {
  validatedSilenceCache,
  runFfmpegToBuffer,
  generateValidatedEncodedAacSilence,
};
