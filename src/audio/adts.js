'use strict';

const { ALLOW_AAC_PROFILE_MISMATCH } = require('../config/env');
const { aacDiagnostics } = require('../stream/diagnostics');

const ADTS_SAMPLE_RATES = [
  96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

function aacCodecStringFromProfileId(aacProfileId) {
  if (aacProfileId === 1 || aacProfileId === 2) return 'mp4a.40.2';   // AAC-LC
  if (aacProfileId === 4 || aacProfileId === 5) return 'mp4a.40.5';   // HE-AAC
  if (aacProfileId === 28 || aacProfileId === 29) return 'mp4a.40.29'; // HE-AACv2
  return undefined;
}

function samplingFrequencyIndex(sampleRate) {
  const sr = Number(sampleRate);
  return ADTS_SAMPLE_RATES.indexOf(sr);
}

function audioObjectTypeFromCodec(codec) {
  if (codec === 'mp4a.40.5') return 5;
  if (codec === 'mp4a.40.29') return 29;
  return 2;
}

function parseAdtsHeader(buf, offset = 0) {
  if (!Buffer.isBuffer(buf) || offset < 0 || offset + 7 > buf.length) return null;
  if (buf[offset] !== 0xFF || (buf[offset + 1] & 0xF0) !== 0xF0) return null;
  if ((buf[offset + 1] & 0x06) !== 0) return null; // ADTS layer must be 00

  const mpegVersion = (buf[offset + 1] >> 3) & 0x01;
  const protectionAbsent = (buf[offset + 1] & 0x01) === 1;
  const headerLen = protectionAbsent ? 7 : 9;
  if (offset + headerLen > buf.length) return null;

  const adtsProfile = (buf[offset + 2] >> 6) & 0x03;
  const coreAot = adtsProfile + 1;
  const sfi = (buf[offset + 2] >> 2) & 0x0F;
  if (sfi > 12) return null;

  const coreSampleRate = ADTS_SAMPLE_RATES[sfi];
  const channelConfig = ((buf[offset + 2] & 0x01) << 2) | ((buf[offset + 3] >> 6) & 0x03);
  const frameLength =
    ((buf[offset + 3] & 0x03) << 11) |
    (buf[offset + 4] << 3) |
    ((buf[offset + 5] & 0xE0) >> 5);

  if (frameLength < headerLen || frameLength > 8191) return null;

  const bufferFullness = ((buf[offset + 5] & 0x1F) << 6) | ((buf[offset + 6] >> 2) & 0x3F);
  const numberOfRawDataBlocks = buf[offset + 6] & 0x03;
  const rawDataBlocks = numberOfRawDataBlocks + 1;
  const coreSamplesPerFrame = 1024 * rawDataBlocks;
  const frameDurationMs = (coreSamplesPerFrame * 1000) / coreSampleRate;

  return {
    offset,
    mpegVersion,
    layer: 0,
    protectionAbsent,
    headerLen,
    adtsProfile,
    coreAot,
    sfi,
    coreSampleRate,
    channelConfig,
    frameLength,
    bufferFullness,
    numberOfRawDataBlocks,
    rawDataBlocks,
    coreSamplesPerFrame,
    frameDurationMs,
  };
}

function getAdtsHeaderInfoFromFrame(adtsFrame) {
  const hdr = parseAdtsHeader(adtsFrame, 0);
  if (!hdr) return null;
  const header = Buffer.from(adtsFrame.subarray(0, hdr.headerLen));
  return { header, headerLen: hdr.headerLen, parsed: hdr };
}

function patchAdtsFrameLengthInHeader(headerBuf, frameLen) {
  const b3 = headerBuf[3];
  headerBuf[3] = (b3 & 0xFC) | ((frameLen >> 11) & 0x03);
  headerBuf[4] = (frameLen >> 3) & 0xFF;
  const b5 = headerBuf[5];
  headerBuf[5] = (b5 & 0x1F) | ((frameLen & 0x07) << 5);
}

function buildAdtsHeader(config = {}) {
  const coreAot = Number(config.coreAot);
  // Only valid MPEG-2/4 ADTS core AOTs (1=Main, 2=LC, 3=SSR, 4=LTP).
  // Never clamp extension AOTs (5=SBR, 29=PS) into the 2-bit profile field.
  if (!Number.isInteger(coreAot) || coreAot < 1 || coreAot > 4) return null;
  const profile = coreAot - 1;

  let sfi = config.adtsSfi !== undefined && config.adtsSfi !== null
    ? Number(config.adtsSfi)
    : samplingFrequencyIndex(config.coreSampleRate);
  if (!Number.isInteger(sfi) || sfi < 0 || sfi > 12) return null;

  const chCfg = Number(config.adtsChannelConfig);
  if (!Number.isInteger(chCfg) || chCfg < 0 || chCfg > 7) return null;

  const numRdb = config.numberOfRawDataBlocks !== undefined ? Number(config.numberOfRawDataBlocks) : 0;
  if (!Number.isInteger(numRdb) || numRdb < 0 || numRdb > 3) return null;

  const protectionAbsent = config.protectionAbsent !== false;
  const headerLen = protectionAbsent ? 7 : 9;
  if (!protectionAbsent && (!Buffer.isBuffer(config.crcBytes) || config.crcBytes.length < 2)) {
    return null;
  }

  const frameLen = Number(config.frameLength);
  if (!Number.isInteger(frameLen) || frameLen < headerLen || frameLen > 8191) return null;

  const mpegVersion = config.mpegVersion === 1 ? 1 : 0;
  const fullness = config.bufferFullness !== undefined && Number.isInteger(Number(config.bufferFullness))
    ? (Number(config.bufferFullness) & 0x7FF)
    : 0x7FF;

  const hdr = Buffer.alloc(headerLen);
  hdr[0] = 0xFF;
  hdr[1] = 0xF0 | ((mpegVersion & 0x01) << 3) | (protectionAbsent ? 0x01 : 0x00);
  hdr[2] = ((profile & 0x03) << 6) | ((sfi & 0x0F) << 2) | ((chCfg >> 2) & 0x01);
  hdr[3] = ((chCfg & 0x03) << 6) | ((frameLen >> 11) & 0x03);
  hdr[4] = (frameLen >> 3) & 0xFF;
  hdr[5] = ((frameLen & 0x07) << 5) | ((fullness >> 6) & 0x1F);
  hdr[6] = ((fullness & 0x3F) << 2) | (numRdb & 0x03);
  if (!protectionAbsent) {
    hdr[7] = config.crcBytes[0];
    hdr[8] = config.crcBytes[1];
  }
  return hdr;
}

class AdtsParser {
  constructor(options = {}) {
    this.requireSyncConfirmation = options.requireSyncConfirmation !== false;
    this.maxPendingBytes = options.maxPendingBytes || 32768;
    this.retainPendingBytes = options.retainPendingBytes || 8192;
    this.pending = Buffer.alloc(0);
    this.synced = false;
    this.lastHeader = null;
    this.stats = {
      framesEmitted: 0,
      rejectedCandidates: 0,
      resyncBytesSkipped: 0,
      configChanges: 0,
      bufferOverflows: 0,
    };
  }

  reset() {
    this.pending = Buffer.alloc(0);
    this.synced = false;
    this.lastHeader = null;
  }

  feedDetailed(chunk, { flushFinal = false } = {}) {
    if (chunk && chunk.length > 0) {
      this.pending = this.pending.length > 0 ? Buffer.concat([this.pending, chunk]) : Buffer.from(chunk);
    }

    const frames = [];
    const headers = [];
    const buf = this.pending;
    const len = buf.length;
    let i = 0;

    while (i + 7 <= len) {
      const hdr = parseAdtsHeader(buf, i);
      if (!hdr) {
        if (buf[i] === 0xFF && (buf[i + 1] & 0xF0) === 0xF0) {
          this.stats.rejectedCandidates++;
          aacDiagnostics.adts_rejected_candidates++;
        }
        this.stats.resyncBytesSkipped++;
        aacDiagnostics.adts_resync_bytes++;
        this.synced = false;
        i += 1;
        continue;
      }

      if (i + hdr.frameLength > len) {
        break;
      }

      if (this.requireSyncConfirmation && !this.synced && !flushFinal) {
        const nextPos = i + hdr.frameLength;
        if (nextPos === len || nextPos + 7 > len) {
          if (len - i < this.maxPendingBytes) {
            break;
          }
        } else {
          const nextHdr = parseAdtsHeader(buf, nextPos);
          if (!nextHdr || nextHdr.sfi !== hdr.sfi || nextHdr.adtsProfile !== hdr.adtsProfile) {
            this.stats.rejectedCandidates++;
            this.stats.resyncBytesSkipped++;
            aacDiagnostics.adts_rejected_candidates++;
            aacDiagnostics.adts_resync_bytes++;
            i += 1;
            continue;
          }
        }
        this.synced = true;
      }

      if (this.lastHeader && (
        this.lastHeader.sfi !== hdr.sfi ||
        this.lastHeader.channelConfig !== hdr.channelConfig ||
        this.lastHeader.adtsProfile !== hdr.adtsProfile
      )) {
        this.stats.configChanges++;
      }

      this.lastHeader = hdr;
      this.stats.framesEmitted++;
      frames.push(Buffer.from(buf.subarray(i, i + hdr.frameLength)));
      headers.push(hdr);
      i += hdr.frameLength;
    }

    if (flushFinal || i >= len) {
      this.pending = Buffer.alloc(0);
    } else {
      const remaining = len - i;
      if (remaining > this.maxPendingBytes) {
        const keep = Math.min(this.retainPendingBytes, remaining);
        this.pending = Buffer.from(buf.subarray(len - keep));
        this.synced = false;
        this.stats.bufferOverflows++;
        aacDiagnostics.adts_buffer_overflows++;
      } else {
        this.pending = Buffer.from(buf.subarray(i));
      }
    }

    return { frames, headers };
  }

  feed(chunk, opts = {}) {
    return this.feedDetailed(chunk, opts).frames;
  }
}

function parseAllAdtsFrames(buffer) {
  const parser = new AdtsParser({ requireSyncConfirmation: true });
  return parser.feed(buffer, { flushFinal: true });
}

function parseAllAdtsFramesDetailed(buffer) {
  const parser = new AdtsParser({ requireSyncConfirmation: true });
  return parser.feedDetailed(buffer, { flushFinal: true });
}

function validatePreparedAacFrames(adBuf, originProfile = null) {
  const { frames, headers } = parseAllAdtsFramesDetailed(adBuf);
  if (!frames || frames.length === 0) {
    return { ok: false, reason: 'no_valid_adts_frames', frames: [], headers: [] };
  }

  const first = headers[0];
  for (let idx = 1; idx < headers.length; idx++) {
    const h = headers[idx];
    if (h.sfi !== first.sfi || h.channelConfig !== first.channelConfig || h.adtsProfile !== first.adtsProfile) {
      return {
        ok: false,
        reason: `inconsistent_prepared_ad_frames_at_${idx}`,
        frames,
        headers,
      };
    }
  }

  if (originProfile && originProfile.verified_from_adts && !ALLOW_AAC_PROFILE_MISMATCH) {
    const expProf = originProfile.adts_profile;
    const expSfi = originProfile.adts_sfi;
    const expCh = originProfile.adts_channel_config;

    if (
      (expProf !== null && expProf !== undefined && first.adtsProfile !== expProf) ||
      (expSfi !== null && expSfi !== undefined && first.sfi !== expSfi) ||
      (expCh !== null && expCh !== undefined && first.channelConfig !== expCh)
    ) {
      return {
        ok: false,
        reason: `adts_config_mismatch(expected prof=${expProf},sfi=${expSfi},ch=${expCh}; got prof=${first.adtsProfile},sfi=${first.sfi},ch=${first.channelConfig})`,
        frames,
        headers,
      };
    }
  }

  return { ok: true, reason: 'ok', frames, headers };
}

module.exports = {
  ADTS_SAMPLE_RATES,
  aacCodecStringFromProfileId,
  getAdtsHeaderInfoFromFrame,
  patchAdtsFrameLengthInHeader,
  samplingFrequencyIndex,
  audioObjectTypeFromCodec,
  parseAdtsHeader,
  buildAdtsHeader,
  AdtsParser,
  parseAllAdtsFrames,
  parseAllAdtsFramesDetailed,
  validatePreparedAacFrames,
};
