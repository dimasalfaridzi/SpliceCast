'use strict';

const { SPLICE_DEBUG, SPLICE_HEX_DUMP } = require('../config/env');

const aacDiagnostics = {
  transitions_total: 0,
  preroll_transitions: 0,
  midroll_transitions: 0,
  prepare_hits: 0,
  prepare_misses: 0,
  skipped_unverified_config: 0,
  skipped_incompatible_encoder: 0,
  rejected_ad_config_mismatch: 0,
  adts_rejected_candidates: 0,
  adts_resync_bytes: 0,
  adts_buffer_overflows: 0,
};

function summarizeFrameForDiagnostics(item) {
  if (!item || !item.header) return null;
  const h = item.header;
  return {
    adts_profile: h.adtsProfile,
    core_aot: h.coreAot,
    sfi: h.sfi,
    core_sr: h.coreSampleRate,
    ch_cfg: h.channelConfig,
    len: h.frameLength,
    rdb: h.rawDataBlocks,
    dur_ms: Number(h.frameDurationMs.toFixed(2)),
    ...(SPLICE_HEX_DUMP && item.buf ? { hex_head: item.buf.subarray(0, 32).toString('hex') } : {}),
  };
}

function logSpliceDiagnostics({ station, trigger, originProfile, lastAdFrames, firstOriginFrames, prepareLatencyMs, bufferedMs }) {
  if (!SPLICE_DEBUG) return;
  console.log('🔬 [SPLICE_DEBUG]', JSON.stringify({
    station,
    trigger,
    origin_profile: {
      ext: originProfile && originProfile.aac_extension_profile,
      core_sr: originProfile && originProfile.core_sample_rate,
      output_sr: originProfile && originProfile.output_sample_rate,
      adts_sfi: originProfile && originProfile.adts_sfi,
      adts_ch: originProfile && originProfile.adts_channel_config,
      sbr: originProfile && originProfile.sbr_present,
      ps: originProfile && originProfile.ps_present,
    },
    prepare_latency_ms: prepareLatencyMs,
    buffered_origin_ms: Number((bufferedMs || 0).toFixed(2)),
    last_ad_frames: (lastAdFrames || []).map(summarizeFrameForDiagnostics),
    first_origin_frames: (firstOriginFrames || []).map(summarizeFrameForDiagnostics),
  }));
}

module.exports = {
  aacDiagnostics,
  summarizeFrameForDiagnostics,
  logSpliceDiagnostics,
};
