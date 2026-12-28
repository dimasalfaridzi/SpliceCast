'use strict';

const { METADATA_BREAK_KEY, DEFAULT_BREAK_SEC } = require('../config/env');

function decodeLatin1(buf) {
  return Buffer.from(buf).toString('latin1');
}

function parseAdBreakDurationFromTitle(title) {
  if (!title) return null;

  const lenMatch = /ADBREAK_LENGTH_(\d+)/i.exec(title);
  if (lenMatch) {
    const ms = parseInt(lenMatch[1], 10);
    const durationSec = Math.max(1, Math.round(ms / 1000));
    return { durationSec };
  }

  if (!/AdBreaks/i.test(title)) return null;
  const m = /duration\s*=\s*(\d+)/i.exec(title);
  const durationSec = m ? Math.max(1, parseInt(m[1], 10)) : DEFAULT_BREAK_SEC;
  return { durationSec };
}

function matchMetadataBreakCue(titleRaw, breakTriggerCues) {
  const cleanTitle = typeof titleRaw === 'string' ? titleRaw.trim() : '';
  if (!cleanTitle) {
    return { isAdBreak: false, durationFromMeta: undefined, matchedCue: null };
  }

  // 1) Explicit duration cue: ADBREAK_LENGTH_<ms>
  const adbreakLenMatch = /ADBREAK_LENGTH_(\d+)/i.exec(cleanTitle);
  if (adbreakLenMatch) {
    const ms = parseInt(adbreakLenMatch[1], 10);
    const durationFromMeta = (!isNaN(ms) && ms > 0) ? Math.max(1, Math.round(ms / 1000)) : undefined;
    return { isAdBreak: true, durationFromMeta, matchedCue: 'ADBREAK_LENGTH' };
  }

  // 2) Configured cues (comma-separated string or array), falling back to METADATA_BREAK_KEY
  const defaultCue = (typeof METADATA_BREAK_KEY === 'string' && METADATA_BREAK_KEY.trim())
    ? METADATA_BREAK_KEY.trim()
    : 'AdBreaks';
  let cues = [];
  if (Array.isArray(breakTriggerCues)) {
    cues = breakTriggerCues.map((c) => String(c || '').trim()).filter(Boolean);
  } else if (typeof breakTriggerCues === 'string' && breakTriggerCues.trim()) {
    cues = breakTriggerCues.split(',').map((c) => c.trim()).filter(Boolean);
  }
  if (cues.length === 0) {
    cues = [defaultCue];
  }

  const lowerTitle = cleanTitle.toLowerCase();
  for (const cue of cues) {
    if (lowerTitle.includes(cue.toLowerCase())) {
      let durationFromMeta = undefined;
      const durMatch = /duration\s*=\s*(\d+)/i.exec(cleanTitle);
      if (durMatch) {
        const parsed = parseInt(durMatch[1], 10);
        if (!isNaN(parsed) && parsed > 0) {
          durationFromMeta = parsed;
        }
      }
      return { isAdBreak: true, durationFromMeta, matchedCue: cue };
    }
  }

  return { isAdBreak: false, durationFromMeta: undefined, matchedCue: null };
}

function parseNowPlaying(rawTitle) {
  const raw = String(rawTitle || '').trim();
  if (!raw) return null;

  const parts = raw.split(' - ').map((s) => s.trim()).filter(Boolean);
  if (parts.length >= 2) {
    return { title: parts[0], artist: parts.slice(1).join(' - '), raw };
  }
  return { title: raw, artist: '', raw };
}

function writeAudioWithMetaOut(res, audioChunk, ctx) {
  if (!audioChunk || audioChunk.length === 0) return true;
  if (!ctx) ctx = {};
  let canWriteMore = true;

  if (!ctx.wantsMetaOut) {
    if (!res.writableEnded) {
      const ok = res.write(audioChunk);
      if (ok === false) canWriteMore = false;
      ctx.bytesOut = (ctx.bytesOut || 0) + audioChunk.length;
    }
    return canWriteMore;
  }

  let offset = 0;
  const len = audioChunk.length;
  const metaIntOut = ctx.metaIntOut;

  while (offset < len && !res.writableEnded) {
    const remainingBeforeMeta = metaIntOut - ctx.bytesSinceMetaOut;
    const remainingChunk = len - offset;

    if (remainingBeforeMeta <= 0) {
      if (writeMetadataBlock(res, ctx) === false) canWriteMore = false;
      ctx.bytesSinceMetaOut = 0;
      continue;
    }

    const n = Math.min(remainingBeforeMeta, remainingChunk);
    const slice = audioChunk.subarray(offset, offset + n);

    const ok = res.write(slice);
    if (ok === false) canWriteMore = false;
    offset += n;
    ctx.bytesSinceMetaOut += n;
    ctx.bytesOut = (ctx.bytesOut || 0) + slice.length;

    if (ctx.bytesSinceMetaOut >= metaIntOut) {
      if (writeMetadataBlock(res, ctx) === false) canWriteMore = false;
      ctx.bytesSinceMetaOut = 0;
    }
  }
  return canWriteMore;
}

// ICY metadata boundaries are byte-count-based and must never inject zero-byte padding
// into an encoded AAC or MP3 audio stream. writeAudioWithMetaOut handles exact byte splitting.
function flushIcyMetadataIfNeeded() {
  // Intentionally a no-op: do not pad encoded audio streams with arbitrary zero-bytes.
}

function writeMetadataBlock(res, ctx) {
  if (res.writableEnded) return;

  const rawTitle = ctx.currentStreamTitle || '';
  const rawUrl = ctx.currentStreamUrl || '';

  let metaStr = `StreamTitle='${rawTitle.replace(/'/g, "\\'")}';`;
  if (rawUrl) {
    metaStr += `StreamUrl='${rawUrl.replace(/'/g, "\\'")}';`;
  }

  const metaBytes = Buffer.from(metaStr, 'utf8');
  const remainder = metaBytes.length % 16;
  const paddedLen = remainder === 0 ? metaBytes.length : metaBytes.length + (16 - remainder);

  let padded = metaBytes;
  if (paddedLen !== metaBytes.length) {
    padded = Buffer.concat([metaBytes, Buffer.alloc(paddedLen - metaBytes.length)]);
  }

  let L = padded.length / 16;
  if (L > 255) {
    L = 255;
    padded = padded.subarray(0, 255 * 16);
  }

  let writeOk = true;
  if (res.write(Buffer.from([L])) === false) writeOk = false;
  if (L > 0) {
    if (res.write(padded) === false) writeOk = false;
  }
  return writeOk;
}

module.exports = {
  decodeLatin1,
  parseAdBreakDurationFromTitle,
  matchMetadataBreakCue,
  parseNowPlaying,
  writeAudioWithMetaOut,
  writeMetadataBlock,
  flushIcyMetadataIfNeeded,
};
