'use strict';

function findMp3SyncOffset(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return -1;
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] !== 0xFF) continue;
    const b1 = buf[i + 1];
    if ((b1 & 0xE0) !== 0xE0) continue;         // 11-bit syncword
    if (((b1 >> 3) & 0x03) === 0x01) continue; // reserved MPEG version
    if (((b1 >> 1) & 0x03) === 0x00) continue; // reserved Layer
    const b2 = buf[i + 2];
    const bitrateIdx = (b2 >> 4) & 0x0F;
    if (bitrateIdx === 0x00 || bitrateIdx === 0x0F) continue; // free or bad bitrate
    const sampleRateIdx = (b2 >> 2) & 0x03;
    if (sampleRateIdx === 0x03) continue;       // reserved sample rate
    return i;
  }
  return -1;
}

function stripId3v2(buf) {
  if (!buf || buf.length < 10) return buf;
  if (buf[0] !== 0x49 || buf[1] !== 0x44 || buf[2] !== 0x33) return buf;

  try {
    const b3 = buf[6];
    const b2 = buf[7];
    const b1 = buf[8];
    const b0 = buf[9];

    const size =
      ((b3 & 0x7f) << 21) |
      ((b2 & 0x7f) << 14) |
      ((b1 & 0x7f) << 7) |
      (b0 & 0x7f);

    const tagLen = 10 + size;
    if (tagLen >= buf.length) return buf;

    console.log(`🧼 Stripping ID3v2 tag: ${tagLen} bytes`);
    return buf.subarray(tagLen);
  } catch (e) {
    console.log('ID3v2 strip failed, using original buffer:', e);
    return buf;
  }
}

module.exports = {
  findMp3SyncOffset,
  stripId3v2,
};
