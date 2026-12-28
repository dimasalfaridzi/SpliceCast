'use strict';

const { spawn } = require('child_process');
const { STREAM_PROFILE_TTL_MS } = require('../config/env');
const { resolveOriginUrl } = require('../config/runtime-config');
const { validateOutboundUrl } = require('../security/ssrf');
const { sanitizeUrlForDisplay } = require('../security/privacy');
const { samplingFrequencyIndex } = require('./adts');
const { ffprobeSemaphore, trackChildProcess } = require('./concurrency');

const MAX_STREAM_PROFILES = 500;
const streamProfiles = {};
const profileDetectInFlight = new Map(); // profileKey -> Promise<object>

function setStreamProfile(profileKey, profile) {
  const keys = Object.keys(streamProfiles);
  if (!streamProfiles[profileKey] && keys.length >= MAX_STREAM_PROFILES) {
    delete streamProfiles[keys[0]];
  }
  streamProfiles[profileKey] = profile;
}

function getCachedStreamProfile(profileKey) {
  const entry = streamProfiles[profileKey];
  if (!entry) return null;
  if (entry.detected_at && STREAM_PROFILE_TTL_MS > 0 && (Date.now() - entry.detected_at) >= STREAM_PROFILE_TTL_MS) {
    delete streamProfiles[profileKey];
    return null;
  }
  return entry;
}

function computeAacFrameDurationMs(profile, adtsHeader = null) {
  if (adtsHeader && adtsHeader.coreSampleRate > 0 && adtsHeader.coreSamplesPerFrame > 0) {
    return (adtsHeader.coreSamplesPerFrame * 1000) / adtsHeader.coreSampleRate;
  }
  if (profile && profile.core_sample_rate > 0) {
    const coreSamples = profile.core_samples_per_frame || 1024;
    return (coreSamples * 1000) / profile.core_sample_rate;
  }
  const outSr = (profile && (profile.output_sample_rate || profile.sample_rate)) || 44100;
  const outSamples = (profile && profile.output_samples_per_frame) || (profile && profile.sbr_present === true ? 2048 : 1024);
  return (outSamples * 1000) / outSr;
}

function mergeAdtsIntoProfile(baseProfile, adtsHeader) {
  if (!adtsHeader) return baseProfile;
  const p = { ...(baseProfile || {}) };
  p.codec = 'aac';
  p.core_aot = adtsHeader.coreAot;
  p.adts_profile = adtsHeader.adtsProfile;
  p.core_sample_rate = adtsHeader.coreSampleRate;
  p.adts_sfi = adtsHeader.sfi;
  p.adts_channel_config = adtsHeader.channelConfig;
  p.core_samples_per_frame = adtsHeader.coreSamplesPerFrame;
  p.verified_from_adts = true;

  if (!p.output_sample_rate) {
    p.output_sample_rate = p.sample_rate || null;
  }
  if (!p.decoded_channels) {
    p.decoded_channels = p.channels || (adtsHeader.channelConfig > 0 ? adtsHeader.channelConfig : 2);
  }

  if (p.verified_from_ffprobe && p.output_sample_rate && p.core_sample_rate) {
    if (p.output_sample_rate === p.core_sample_rate * 2) {
      p.sbr_present = true;
      p.output_samples_per_frame = p.core_samples_per_frame * 2;
      if (p.adts_channel_config === 1 && p.decoded_channels === 2) {
        p.ps_present = true;
        p.aac_extension_profile = 'aac_he_v2';
        p.aac_profile_id = 28;
        p.aac_profile_name = 'aac_he_v2';
      } else if (p.ps_present !== true) {
        p.aac_extension_profile = 'aac_he';
        p.aac_profile_id = 4;
        p.aac_profile_name = 'aac_he';
      }
    } else if (p.output_sample_rate === p.core_sample_rate && p.sbr_present === null) {
      p.sbr_present = false;
      p.ps_present = false;
      p.output_samples_per_frame = p.core_samples_per_frame;
      if (p.core_aot === 2) {
        p.aac_extension_profile = 'aac_low';
        p.aac_profile_id = 1;
        p.aac_profile_name = 'aac_low';
      }
    }
  }

  p.frame_duration_ms = computeAacFrameDurationMs(p, adtsHeader);
  return p;
}

function buildStreamCodecProfile(ffprobeStream = null, adtsHeader = null, defaults = {}) {
  const codec = String((ffprobeStream && ffprobeStream.codec_name) || defaults.codec || 'mp3').toLowerCase();
  const bitrate = parseInt(String((ffprobeStream && ffprobeStream.bit_rate) || defaults.bitrate || '128000'), 10) || 128000;
  const decodedChannels = parseInt(String((ffprobeStream && ffprobeStream.channels) || defaults.channels || '2'), 10) || 2;
  const outputSampleRate = parseInt(String((ffprobeStream && ffprobeStream.sample_rate) || defaults.sample_rate || '44100'), 10) || 44100;

  let aacProfileId = defaults.aac_profile_id;
  let aacExtProfile = defaults.aac_extension_profile || defaults.aac_profile_name || (codec === 'aac' ? 'unknown' : '');

  if (codec === 'aac' && ffprobeStream) {
    if (typeof ffprobeStream.profile === 'number') {
      aacProfileId = ffprobeStream.profile;
    } else if (typeof ffprobeStream.profile === 'string') {
      const pRaw = ffprobeStream.profile.trim();
      if (/^\d+$/.test(pRaw)) {
        aacProfileId = parseInt(pRaw, 10);
      } else {
        const p = pRaw.toLowerCase();
        if (p.includes('he') && (p.includes('v2') || p.includes('hev2') || p.includes('he-aacv2') || p.includes('ps'))) {
          aacProfileId = 28;
        } else if (p.includes('he') || p.includes('sbr')) {
          aacProfileId = 4;
        } else if (p.includes('lc') || p.includes('low') || p.includes('aac_low')) {
          aacProfileId = 1;
        }
      }
    }
    if (aacProfileId === 1 || aacProfileId === 2) {
      aacProfileId = 1;
      aacExtProfile = 'aac_low';
    } else if (aacProfileId === 4 || aacProfileId === 5) {
      aacProfileId = 4;
      aacExtProfile = 'aac_he';
    } else if (aacProfileId === 28 || aacProfileId === 29) {
      aacProfileId = 28;
      aacExtProfile = 'aac_he_v2';
    } else {
      aacExtProfile = 'unknown';
    }
  }

  let sbrPresent = null;
  let psPresent = null;
  if (codec === 'aac' && ffprobeStream) {
    if (aacExtProfile === 'aac_he_v2') {
      sbrPresent = true;
      psPresent = true;
    } else if (aacExtProfile === 'aac_he') {
      sbrPresent = true;
      psPresent = false;
    } else if (aacExtProfile === 'aac_low') {
      sbrPresent = false;
      psPresent = false;
    }
  }

  const profile = {
    codec,
    aac_extension_profile: aacExtProfile,
    core_aot: adtsHeader ? adtsHeader.coreAot : (codec === 'aac' ? (aacProfileId === 1 || aacProfileId === 4 || aacProfileId === 28 ? 2 : null) : null),
    adts_profile: adtsHeader ? adtsHeader.adtsProfile : (codec === 'aac' ? (aacProfileId === 1 || aacProfileId === 4 || aacProfileId === 28 ? 1 : null) : null),
    core_sample_rate: adtsHeader ? adtsHeader.coreSampleRate : (codec === 'aac' && ffprobeStream && sbrPresent === false ? outputSampleRate : (codec === 'aac' && ffprobeStream && sbrPresent === true ? Math.round(outputSampleRate / 2) : null)),
    output_sample_rate: outputSampleRate,
    adts_sfi: adtsHeader ? adtsHeader.sfi : null,
    adts_channel_config: adtsHeader ? adtsHeader.channelConfig : null,
    decoded_channels: decodedChannels,
    sbr_present: sbrPresent,
    ps_present: psPresent,
    core_samples_per_frame: adtsHeader ? adtsHeader.coreSamplesPerFrame : (codec === 'aac' ? 1024 : null),
    output_samples_per_frame: codec === 'aac' ? (sbrPresent === true ? 2048 : (sbrPresent === false ? 1024 : null)) : null,
    frame_duration_ms: null,
    bitrate,
    sample_rate: outputSampleRate,
    channels: decodedChannels,
    aac_profile_id: aacProfileId,
    aac_profile_name: aacExtProfile === 'unknown' ? '' : aacExtProfile,
    verified_from_ffprobe: Boolean(ffprobeStream),
    verified_from_adts: Boolean(adtsHeader),
    detected_at: Date.now(),
  };

  if (profile.adts_sfi === null && profile.core_sample_rate) {
    const sfi = samplingFrequencyIndex(profile.core_sample_rate);
    if (sfi >= 0) profile.adts_sfi = sfi;
  }

  if (adtsHeader) {
    return mergeAdtsIntoProfile(profile, adtsHeader);
  }
  profile.frame_duration_ms = codec === 'aac' ? computeAacFrameDurationMs(profile, null) : null;
  return profile;
}

async function runFfprobe(args, timeoutMs = 4000) {
  const release = await ffprobeSemaphore.acquire(timeoutMs);
  try {
    return await new Promise((resolve, reject) => {
      const proc = trackChildProcess(spawn('ffprobe', args, { stdio: ['ignore', 'pipe', 'pipe'] }));
      let out = '';
      let err = '';
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try { proc.kill('SIGKILL'); } catch (_) {}
        reject(new Error(`ffprobe timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      proc.stdout.on('data', (d) => {
        if (out.length < 256 * 1024) out += d.toString();
      });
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
        if (code === 0) return resolve(out);
        console.error('ffprobe failed:', err.trim());
        reject(new Error(`ffprobe exited with code ${code}`));
      });
    });
  } finally {
    release();
  }
}

async function detectStreamProfile(station, mountPath) {
  const profileKey = `managed:${station}:${mountPath}`;
  const cached = getCachedStreamProfile(profileKey);
  if (cached) return cached;
  if (profileDetectInFlight.has(profileKey)) return await profileDetectInFlight.get(profileKey);

  const workPromise = (async () => {
    const url = resolveOriginUrl(station);
    if (!url) {
      return buildStreamCodecProfile(null, null, {
        codec: 'mp3',
        sample_rate: 44100,
        channels: 2,
        bitrate: 128000,
      });
    }

    try {
      // Enforce outbound destination policy before handing URL to ffprobe.
      await validateOutboundUrl(url);
    } catch (policyErr) {
      console.warn(`⚠️ Outbound policy blocked ffprobe for ${station} (${sanitizeUrlForDisplay(url)}): ${policyErr.message}`);
      return buildStreamCodecProfile(null, null, {
        codec: 'mp3',
        sample_rate: 44100,
        channels: 2,
        bitrate: 128000,
      });
    }

    console.log(`🔍 Detecting stream profile for ${station} from ${sanitizeUrlForDisplay(url)}`);

    const args = [
      '-v', 'quiet',
      '-protocol_whitelist', 'http,https,tcp,tls,crypto',
      '-rw_timeout', '4000000',
      '-print_format', 'json',
      '-show_streams',
      '-select_streams', 'a:0',
      url,
    ];

    try {
      const data = await runFfprobe(args, 4000);
      const json = JSON.parse(data);
      const s = json.streams && json.streams[0];
      if (!s) throw new Error('No audio stream from ffprobe');

      const profile = buildStreamCodecProfile(s, null);
      console.log(`🎛️ Stream profile for ${station} (${mountPath}):`, {
        codec: profile.codec,
        ext: profile.aac_extension_profile || 'n/a',
        core_sr: profile.core_sample_rate,
        output_sr: profile.output_sample_rate,
        ch: profile.decoded_channels,
        br: profile.bitrate,
      });
      setStreamProfile(profileKey, profile);
      return profile;
    } catch (e) {
      console.error('ffprobe failed/timed out, using header/default profile:', e && e.message ? e.message : e);
      return buildStreamCodecProfile(null, null, {
        codec: 'mp3',
        sample_rate: 44100,
        channels: 2,
        bitrate: 128000,
      });
    }
  })();

  profileDetectInFlight.set(profileKey, workPromise);
  try {
    return await workPromise;
  } finally {
    profileDetectInFlight.delete(profileKey);
  }
}

module.exports = {
  streamProfiles,
  setStreamProfile,
  getCachedStreamProfile,
  buildStreamCodecProfile,
  mergeAdtsIntoProfile,
  computeAacFrameDurationMs,
  runFfprobe,
  detectStreamProfile,
};
