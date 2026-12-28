/**
 * SpliceCast — AAC Compatibility, ADTS Integrity, ICY & Strict FFmpeg Decode Test Suite
 */

'use strict';

const assert = require('assert');
const { EventEmitter } = require('events');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssai-aac-test-'));
const testCfgFile = path.join(tmpDir, 'outputs.json');
const testCacheDir = path.join(tmpDir, 'ad_cache');
fs.mkdirSync(testCacheDir, { recursive: true });
fs.writeFileSync(testCfgFile, JSON.stringify({ outputs: {} }));

process.env.SSAI_TEST_EXPORT = '1';
process.env.SSAI_ALLOW_PRIVATE = '1';
process.env.SSAI_CONFIG_FILE = testCfgFile;
process.env.SSAI_CACHE_DIR = testCacheDir;
process.env.SSAI_PREROLL_COOLDOWN_SEC = '0';
process.env.SSAI_BREAK_COOLDOWN_MS = '0';
process.env.SSAI_PREROLL_PROBE_WAIT_MS = '250';
process.env.SSAI_ORIGIN_RECONNECT_MAX_MS = '700';
const ssai = require('../index.js');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`[PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`[FAIL] ${name} ->`, err && err.stack ? err.stack : err);
    failed++;
  }
}

async function testAsync(name, fn) {
  try {
    await fn();
    console.log(`[PASS] ${name}`);
    passed++;
  } catch (err) {
    console.error(`[FAIL] ${name} ->`, err && err.stack ? err.stack : err);
    failed++;
  }
}

function runFfmpegStrictDecode(filePath, format, strict = true) {
  const args = [
    '-hide_banner',
    '-loglevel', 'error',
    ...(strict ? ['-xerror', '-err_detect', 'explode'] : []),
    '-f', format,
    '-i', filePath,
    '-f', 'null',
    '-',
  ];
  const res = spawnSync('ffmpeg', args, { encoding: 'utf8' });
  if (!strict && res.status === 0) {
    const probe = spawnSync(
      'ffprobe',
      ['-v', 'quiet', '-print_format', 'json', '-show_streams', '-select_streams', 'a:0', filePath],
      { encoding: 'utf8' }
    );
    if (probe.status !== 0) {
      return { status: probe.status, stderr: `ffprobe failed: ${probe.stderr}` };
    }
    const stream = (JSON.parse(probe.stdout).streams || [])[0];
    if (!stream || stream.codec_name !== format) {
      return { status: 1, stderr: `Unexpected ffprobe stream for ${format}: ${probe.stdout}` };
    }
  }
  return res;
}

function demuxIcyStream(rawBuf, metaInt) {
  const audioParts = [];
  const titles = [];
  let offset = 0;
  let untilMeta = metaInt;

  while (offset < rawBuf.length) {
    if (untilMeta > 0) {
      const take = Math.min(untilMeta, rawBuf.length - offset);
      audioParts.push(rawBuf.subarray(offset, offset + take));
      offset += take;
      untilMeta -= take;
    } else {
      const lenByte = rawBuf[offset];
      offset += 1;
      const metaLen = lenByte * 16;
      if (metaLen > 0) {
        const metaStr = rawBuf.subarray(offset, offset + metaLen).toString('utf8').replace(/\0+$/, '');
        const m = /StreamTitle='([^']*)'/.exec(metaStr);
        if (m) titles.push(m[1]);
        offset += metaLen;
      }
      untilMeta = metaInt;
    }
  }
  return { audio: Buffer.concat(audioParts), titles };
}

(async () => {
  console.log('=== SSAI AAC Compatibility & Splice Integrity Test Suite ===\n');

  try {
    // ---------------------------------------------------------------------
    // 1. Regression check for exact failing 71-byte synthetic HE-AAC silence
    // ---------------------------------------------------------------------
    console.log('--- 1. Hardcoded Synthetic Silence Regression Check ---');

    test('Modular audio/ICY files have removed all hardcoded synthetic AAC silence generators and zero-byte ICY padding', () => {
      const src =
        fs.readFileSync(path.join(__dirname, '..', 'src', 'audio', 'adts.js'), 'utf8') + '\n' +
        fs.readFileSync(path.join(__dirname, '..', 'src', 'stream', 'icy.js'), 'utf8');
      assert(!src.includes('getSilentAacRawFrame'), 'getSilentAacRawFrame must not exist');
      assert(!src.includes('buildSilentAdtsFrame'), 'buildSilentAdtsFrame must not exist');
      assert(!src.includes('buildAdtsHeaderFallback'), 'buildAdtsHeaderFallback must not exist');
      // Ensure flushIcyMetadataIfNeeded no longer writes zero padding
      const flushMatch = src.match(/function flushIcyMetadataIfNeeded[\s\S]*?\n\}/);
      assert(flushMatch && !flushMatch[0].includes('Buffer.alloc('), 'flushIcyMetadataIfNeeded must not allocate/write zero padding');
    });

    test('Exact 71-byte failing HE-AAC silence specimen reproduces strict FFmpeg decode failure', () => {
      const payload64 = Buffer.concat([
        Buffer.from([
          0x01, 0x40, 0x22, 0x80, 0xa3, 0x5e, 0xe6, 0x80,
          0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x95, 0x00,
          0x06, 0xf1, 0xa1, 0x0a,
        ]),
        Buffer.alloc(43, 0x5a),
        Buffer.from([0x5e]),
      ]);
      assert.strictEqual(payload64.length, 64);

      const hdr1 = Buffer.from([0xFF, 0xF1, 0xD0, 0x80, 0x08, 0xFF, 0xFC]);
      const hdr2 = Buffer.from([0xFF, 0xF1, 0x5C, 0x80, 0x08, 0xE1, 0x74]);
      const frame1 = Buffer.concat([hdr1, payload64]);
      const frame2 = Buffer.concat([hdr2, payload64]);
      assert.strictEqual(frame1.length, 71);
      assert.strictEqual(frame2.length, 71);

      const badSpecPath = path.join(tmpDir, 'bad_silence_specimen.aac');
      fs.writeFileSync(badSpecPath, Buffer.concat([...Array(9).fill(frame1), ...Array(9).fill(frame2)]));
      const res = runFfmpegStrictDecode(badSpecPath, 'aac');
      assert.notStrictEqual(res.status, 0, 'Failing specimen should fail strict FFmpeg decoding');
    });

    // ---------------------------------------------------------------------
    // 2. ADTS Header Parsing & Builder Tests
    // ---------------------------------------------------------------------
    console.log('\n--- 2. ADTS Header Parsing & Builder ---');

    test('parseAdtsHeader decodes AAC-LC, HE-AAC dual-rate, HE-AACv2, CRC, and multi-RDB frames', () => {
      // AAC-LC 44.1kHz stereo (SFI=4, profile=1 => coreAot=2), len=200
      const lcHdr = ssai.buildAdtsHeader({
        coreAot: 2,
        coreSampleRate: 44100,
        adtsChannelConfig: 2,
        frameLength: 200,
      });
      assert(Buffer.isBuffer(lcHdr) && lcHdr.length === 7);
      const parsedLc = ssai.parseAdtsHeader(lcHdr, 0);
      assert.strictEqual(parsedLc.coreAot, 2);
      assert.strictEqual(parsedLc.adtsProfile, 1);
      assert.strictEqual(parsedLc.sfi, 4);
      assert.strictEqual(parsedLc.coreSampleRate, 44100);
      assert.strictEqual(parsedLc.channelConfig, 2);
      assert.strictEqual(parsedLc.frameLength, 200);
      assert.strictEqual(parsedLc.rawDataBlocks, 1);
      assert(Math.abs(parsedLc.frameDurationMs - 23.21995) < 0.01);

      // HE-AAC / HE-AACv2 core 22.05kHz (SFI=7, chCfg=1, coreAot=2), len=71
      const heHdr = ssai.buildAdtsHeader({
        coreAot: 2,
        coreSampleRate: 22050,
        adtsChannelConfig: 1,
        frameLength: 71,
      });
      const parsedHe = ssai.parseAdtsHeader(heHdr, 0);
      assert.strictEqual(parsedHe.coreSampleRate, 22050);
      assert.strictEqual(parsedHe.sfi, 7);
      assert.strictEqual(parsedHe.channelConfig, 1);
      assert(Math.abs(parsedHe.frameDurationMs - 46.4399) < 0.01);

      // CRC-protected + 2 raw data blocks
      const crcHdr = ssai.buildAdtsHeader({
        coreAot: 2,
        coreSampleRate: 48000,
        adtsChannelConfig: 1,
        frameLength: 150,
        protectionAbsent: false,
        crcBytes: Buffer.from([0xAB, 0xCD]),
        numberOfRawDataBlocks: 1,
      });
      assert.strictEqual(crcHdr.length, 9);
      const parsedCrc = ssai.parseAdtsHeader(crcHdr, 0);
      assert.strictEqual(parsedCrc.protectionAbsent, false);
      assert.strictEqual(parsedCrc.headerLen, 9);
      assert.strictEqual(parsedCrc.rawDataBlocks, 2);
      assert.strictEqual(parsedCrc.coreSamplesPerFrame, 2048);
    });

    test('parseAdtsHeader and buildAdtsHeader reject invalid/extension-AOT configs safely', () => {
      // Never clamp AOT 5 (SBR) or 29 (PS) into 2-bit ADTS profile field
      assert.strictEqual(ssai.buildAdtsHeader({ coreAot: 5, coreSampleRate: 44100, adtsChannelConfig: 2, frameLength: 100 }), null);
      assert.strictEqual(ssai.buildAdtsHeader({ coreAot: 29, coreSampleRate: 44100, adtsChannelConfig: 2, frameLength: 100 }), null);
      // Unknown sample rate -> null
      assert.strictEqual(ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 12345, adtsChannelConfig: 2, frameLength: 100 }), null);
      // Missing CRC bytes when protectionAbsent=false -> null
      assert.strictEqual(ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 44100, adtsChannelConfig: 2, frameLength: 100, protectionAbsent: false }), null);

      // Bad syncword
      assert.strictEqual(ssai.parseAdtsHeader(Buffer.from([0x00, 0xF1, 0x50, 0x80, 0x00, 0x1F, 0xFC])), null);
      // Non-zero layer bits (0xF3 -> layer=01)
      assert.strictEqual(ssai.parseAdtsHeader(Buffer.from([0xFF, 0xF3, 0x50, 0x80, 0x10, 0x1F, 0xFC])), null);
      // Reserved SFI=15
      assert.strictEqual(ssai.parseAdtsHeader(Buffer.from([0xFF, 0xF1, 0x7C, 0x80, 0x10, 0x1F, 0xFC])), null);
      // Frame length < headerLen (len=4)
      assert.strictEqual(ssai.parseAdtsHeader(Buffer.from([0xFF, 0xF1, 0x50, 0x80, 0x00, 0x9F, 0xFC])), null);
    });

    // ---------------------------------------------------------------------
    // 3. AAC Core vs Output Config & Frame Duration
    // ---------------------------------------------------------------------
    console.log('\n--- 3. Core vs Output Profile & Frame Duration ---');

    test('buildStreamCodecProfile & mergeAdtsIntoProfile distinguish core vs output rates accurately', () => {
      const heAdts = ssai.parseAdtsHeader(ssai.buildAdtsHeader({
        coreAot: 2,
        coreSampleRate: 22050,
        adtsChannelConfig: 2,
        frameLength: 180,
      }));

      // ADTS alone must NOT infer SBR/PS
      const adtsOnly = ssai.mergeAdtsIntoProfile(
        ssai.buildStreamCodecProfile(null, null, { codec: 'aac', sample_rate: 44100, channels: 2 }),
        heAdts
      );
      assert.strictEqual(adtsOnly.core_sample_rate, 22050);
      assert.strictEqual(adtsOnly.sbr_present, null);
      assert.strictEqual(adtsOnly.ps_present, null);
      assert(Math.abs(ssai.computeAacFrameDurationMs(adtsOnly, heAdts) - 46.4399) < 0.01);

      // FFprobe + ADTS cross-confirmation for HE-AAC
      const heFull = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'HE-AAC', sample_rate: '44100', channels: 2, bit_rate: '64000' },
        heAdts
      );
      assert.strictEqual(heFull.aac_extension_profile, 'aac_he');
      assert.strictEqual(heFull.core_sample_rate, 22050);
      assert.strictEqual(heFull.output_sample_rate, 44100);
      assert.strictEqual(heFull.adts_sfi, 7);
      assert.strictEqual(heFull.sbr_present, true);
      assert.strictEqual(heFull.ps_present, false);
      assert.strictEqual(heFull.output_samples_per_frame, 2048);

      // FFprobe + ADTS cross-confirmation for HE-AACv2 (chCfg=1, decoded=2)
      const psAdts = ssai.parseAdtsHeader(ssai.buildAdtsHeader({
        coreAot: 2,
        coreSampleRate: 22050,
        adtsChannelConfig: 1,
        frameLength: 120,
      }));
      const psFull = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'HE-AACv2', sample_rate: '44100', channels: 2, bit_rate: '48000' },
        psAdts
      );
      assert.strictEqual(psFull.aac_extension_profile, 'aac_he_v2');
      assert.strictEqual(psFull.sbr_present, true);
      assert.strictEqual(psFull.ps_present, true);
      assert.strictEqual(psFull.adts_channel_config, 1);
      assert.strictEqual(psFull.decoded_channels, 2);

      // Profile TTL expiration
      ssai.streamProfiles['test:ttl'] = { ...heFull, detected_at: Date.now() - (20 * 60 * 1000) };
      assert.strictEqual(ssai.getCachedStreamProfile('test:ttl'), null);
    });

    // ---------------------------------------------------------------------
    // 4. Strengthened AdtsParser Tests
    // ---------------------------------------------------------------------
    console.log('\n--- 4. Strengthened AdtsParser ---');

    test('AdtsParser handles chunk splits, false sync candidates, CRC headers, and bounded overflow', () => {
      const makeFrame = (len, fillByte, protectionAbsent = true) => {
        const hdr = ssai.buildAdtsHeader({
          coreAot: 2,
          coreSampleRate: 44100,
          adtsChannelConfig: 2,
          frameLength: len,
          protectionAbsent,
          crcBytes: protectionAbsent ? null : Buffer.from([0x12, 0x34]),
        });
        const payload = Buffer.alloc(len - hdr.length, fillByte);
        return Buffer.concat([hdr, payload]);
      };

      const f1 = makeFrame(40, 0x11);
      const f2 = makeFrame(52, 0x22);
      const f3 = makeFrame(48, 0x33, false); // CRC-protected
      const f4 = makeFrame(44, 0x44);

      // Leading garbage with a false 0xFFF sync candidate (0xFF 0xF1 + valid looking header whose length points to non-sync)
      const falseSync = Buffer.from([0xFF, 0xF1, 0x50, 0x80, 0x02, 0x1F, 0xFC, 0xAA, 0xBB]);
      const combined = Buffer.concat([Buffer.from([0x01, 0x02]), falseSync, f1, f2, f3, f4]);

      // Feed in erratic 1..7 byte chunks
      const parser = new ssai.AdtsParser({ requireSyncConfirmation: true });
      const out = [];
      let pos = 0;
      const stepSizes = [1, 3, 2, 5, 1, 7, 4, 2, 3, 6];
      let stepIdx = 0;
      while (pos < combined.length) {
        const step = stepSizes[stepIdx % stepSizes.length];
        stepIdx++;
        const slice = combined.subarray(pos, Math.min(pos + step, combined.length));
        out.push(...parser.feed(slice));
        pos += slice.length;
      }
      out.push(...parser.feed(Buffer.alloc(0), { flushFinal: true }));

      assert.strictEqual(out.length, 4);
      assert(out[0].equals(f1));
      assert(out[1].equals(f2));
      assert(out[2].equals(f3));
      assert(out[3].equals(f4));
      assert(parser.stats.rejectedCandidates >= 1);
      assert(parser.stats.resyncBytesSkipped >= 2);

      // Overflow bound test: feed an incomplete valid ADTS header claiming frameLength=1024 + 200 bytes (> maxPendingBytes=128)
      const bounded = new ssai.AdtsParser({ maxPendingBytes: 128, retainPendingBytes: 32 });
      const incompleteHdr = ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 44100, adtsChannelConfig: 2, frameLength: 1024 });
      bounded.feed(Buffer.concat([incompleteHdr, Buffer.alloc(200, 0x22)]));
      assert(bounded.pending.length <= 32);
      assert.strictEqual(bounded.stats.bufferOverflows, 1);

      // Reset drops incomplete trailing bytes before next source
      const srcSwitch = new ssai.AdtsParser();
      srcSwitch.feed(f1.subarray(0, 15));
      assert(srcSwitch.pending.length === 15);
      srcSwitch.reset();
      assert.strictEqual(srcSwitch.pending.length, 0);
      assert.strictEqual(srcSwitch.synced, false);
    });

    // ---------------------------------------------------------------------
    // 5. ICY Demux/Mux Integrity (Zero Padding Removal)
    // ---------------------------------------------------------------------
    console.log('\n--- 5. ICY Demux/Mux Integrity ---');

    test('writeAudioWithMetaOut preserves exact ADTS byte stream with zero injected padding across transitions', () => {
      const frames = [];
      for (let i = 0; i < 15; i++) {
        const len = 100 + (i * 7);
        const hdr = ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 44100, adtsChannelConfig: 2, frameLength: len });
        frames.push(Buffer.concat([hdr, Buffer.alloc(len - 7, i + 1)]));
      }

      const chunksOut = [];
      const mockRes = {
        writableEnded: false,
        write(b) { chunksOut.push(Buffer.from(b)); return true; },
      };
      const ctx = {
        wantsMetaOut: true,
        bytesSinceMetaOut: 0,
        metaIntOut: 512,
        currentStreamTitle: 'Live Show',
        currentStreamUrl: '',
        bytesOut: 0,
      };

      for (let i = 0; i < 5; i++) ssai.writeAudioWithMetaOut(mockRes, frames[i], ctx);
      ctx.currentStreamTitle = 'Advertisement';
      for (let i = 5; i < 10; i++) ssai.writeAudioWithMetaOut(mockRes, frames[i], ctx);
      ctx.currentStreamTitle = 'Live Show Resumed';
      for (let i = 10; i < 15; i++) ssai.writeAudioWithMetaOut(mockRes, frames[i], ctx);

      const rawMuxed = Buffer.concat(chunksOut);
      const expectedAudio = Buffer.concat(frames);
      assert.strictEqual(ctx.bytesOut, expectedAudio.length, 'bytesOut must count audio bytes only');

      const demuxed = demuxIcyStream(rawMuxed, 512);
      assert(demuxed.audio.equals(expectedAudio), 'Demuxed audio must be byte-for-byte identical with zero padding');
      assert(demuxed.titles.includes('Live Show'));
      assert(demuxed.titles.includes('Advertisement'));
      assert(demuxed.titles.includes('Live Show Resumed'));
    });

    // ---------------------------------------------------------------------
    // 6. Real FFmpeg Fixture Generation + E2E Stream Transitions + Strict Decode
    // ---------------------------------------------------------------------
    console.log('\n--- 6. End-to-End AAC & MP3 Transitions + Strict FFmpeg Decode ---');

    function genAudioFixture(filename, args) {
      const outPath = path.join(tmpDir, filename);
      const r = spawnSync('ffmpeg', ['-y', '-hide_banner', '-loglevel', 'error', ...args, outPath], { encoding: 'utf8' });
      if (r.status !== 0) {
        throw new Error(`Fixture generation failed (${filename}): ${r.stderr}`);
      }
      return outPath;
    }

    const liveAac44Path = genAudioFixture('live_44k_stereo.aac', [
      '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=44100',
      '-ac', '2', '-t', '4.5', '-c:a', 'aac', '-b:a', '96k', '-f', 'adts',
    ]);
    const adSrc44Path = genAudioFixture('ad_src_44k.mp3', [
      '-f', 'lavfi', '-i', 'sine=frequency=880:sample_rate=44100',
      '-ac', '2', '-t', '0.6', '-c:a', 'libmp3lame', '-b:a', '128k',
    ]);
    const liveAac48MonoPath = genAudioFixture('live_48k_mono.aac', [
      '-f', 'lavfi', '-i', 'sine=frequency=523:sample_rate=48000',
      '-ac', '1', '-t', '3.0', '-c:a', 'aac', '-b:a', '64k', '-f', 'adts',
    ]);
    const liveMp3Path = genAudioFixture('live_128k.mp3', [
      '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=44100',
      '-ac', '2', '-t', '4.0', '-c:a', 'libmp3lame', '-b:a', '128k', '-map_metadata', '-1', '-id3v2_version', '0', '-write_xing', '0',
    ]);

    function buildIcyBody(audioBuf, metaInt, initialTitle, midBreaks = []) {
      const out = [];
      let pos = 0;
      let blockIdx = 0;
      const fired = new Set();
      while (pos < audioBuf.length) {
        const take = Math.min(metaInt, audioBuf.length - pos);
        out.push(audioBuf.subarray(pos, pos + take));
        pos += take;
        if (pos % metaInt === 0 && pos < audioBuf.length) {
          let title = initialTitle;
          for (let i = 0; i < midBreaks.length; i++) {
            const mb = midBreaks[i];
            if (!fired.has(i) && pos >= mb.afterBytes) {
              fired.add(i);
              title = mb.title;
              break;
            }
          }
          const str = `StreamTitle='${title}';`;
          const b = Buffer.from(str, 'utf8');
          const padLen = Math.ceil(b.length / 16) * 16;
          const padded = Buffer.concat([b, Buffer.alloc(padLen - b.length)]);
          out.push(Buffer.from([padLen / 16]), padded);
          blockIdx++;
        }
      }
      return Buffer.concat(out);
    }

    const preTranscodedAac44 = spawnSync('ffmpeg', [
      '-y', '-hide_banner', '-loglevel', 'error',
      '-i', adSrc44Path, '-vn', '-ac', '2', '-ar', '44100', '-c:a', 'aac', '-b:a', '96k', '-f', 'adts', 'pipe:1',
    ]);
    assert.strictEqual(preTranscodedAac44.status, 0);

    const preTranscodedAac48Mono = spawnSync('ffmpeg', [
      '-y', '-hide_banner', '-loglevel', 'error',
      '-i', adSrc44Path, '-vn', '-ac', '1', '-ar', '48000', '-c:a', 'aac', '-b:a', '64k', '-f', 'adts', 'pipe:1',
    ]);
    assert.strictEqual(preTranscodedAac48Mono.status, 0);

    const preTranscodedMp3 = spawnSync('ffmpeg', [
      '-y', '-hide_banner', '-loglevel', 'error',
      '-i', adSrc44Path, '-vn', '-ac', '2', '-ar', '44100', '-c:a', 'libmp3lame', '-b:a', '128k', '-map_metadata', '-1', '-id3v2_version', '0', '-write_xing', '0', '-f', 'mp3', 'pipe:1',
    ]);
    assert.strictEqual(preTranscodedMp3.status, 0);

    // Helper to seed disk cache with real FFmpeg-transcoded bytes and exercise full proxy pipeline
    async function runFullProxyTransitionTest({
      name,
      station,
      publicPath,
      profile,
      liveAudioBuf,
      adEncodedBuf,
      format,
      wantsIcy,
      midBreaks = [],
      expectedMinAds = 1,
      prerollEnabled = true,
      dripChunkLen = 1024,
      dripIntervalMs = 35,
      sessionDurationMs = 2400,
    }) {
      const adIdentityUrl = `https://1.1.1.3/ads/${name}.${format === 'aac' ? 'aac' : 'mp3'}`;
      fs.writeFileSync(testCfgFile, JSON.stringify({
        outputs: {
          [station]: {
            name: station,
            enabled: true,
            public_path: publicPath,
            origin_url: `https://1.1.1.2/${station}`,
            vast_url: `https://1.1.1.1/vast/${station}`,
            fallback_vast_url: '',
            preroll_enabled: prerollEnabled,
            preroll_vast_mode: 'main',
            break_trigger_cues: 'AdBreaks',
          },
        },
      }));
      ssai.loadRuntimeConfig(true);

      const profileKey = `managed:${station}:${publicPath}`;
      if (profile) {
        ssai.streamProfiles[profileKey] = { ...profile, detected_at: Date.now() };
      } else {
        delete ssai.streamProfiles[profileKey];
      }

      const crypto = require('crypto');
      const effProf = profile || { output_sample_rate: 44100, decoded_channels: 2, bitrate: 96000, aac_extension_profile: 'aac_low' };
      const sr = effProf.output_sample_rate || effProf.sample_rate;
      const ch = effProf.decoded_channels || effProf.channels;
      const brK = Math.max(32, Math.round((effProf.bitrate || 128000) / 1000));
      const cacheKey = format === 'aac'
        ? ['v2', station, publicPath, ssai.getAdMaterialCacheIdentity(adIdentityUrl, `cr_${name}`), 'aac', 'adts', effProf.aac_extension_profile, effProf.core_sample_rate || '', sr, effProf.adts_channel_config || '', ch, brK, 'aac'].join('|')
        : ['v2', station, publicPath, ssai.getAdMaterialCacheIdentity(adIdentityUrl, `cr_${name}`), 'mp3', 'mp3', sr, ch, brK].join('|');
      const diskPath = path.join(testCacheDir, `${crypto.createHash('sha1').update(cacheKey).digest('hex')}.bin`);
      fs.writeFileSync(diskPath, adEncodedBuf);

      const origHttpsReq = https.request;
      const origHttpGet = http.get;
      const origHttpsGet = https.get;

      const metaInt = 2048;
      const originStreamPayload = buildIcyBody(liveAudioBuf, metaInt, 'Live Song 1', midBreaks);
      const activeIntervals = new Set();

      https.get = (u, opts, cb) => {
        const callback = typeof opts === 'function' ? opts : cb;
        const r = new EventEmitter();
        r.end = () => process.nextTick(() => {
          const res = new EventEmitter();
          res.statusCode = 200;
          res.resume = () => {};
          if (callback) callback(res);
        });
        return r;
      };
      http.get = https.get;

      https.request = (opts, cb) => {
        if (opts && opts.hostname === 'www.google-analytics.com') {
          const r = new EventEmitter();
          r.write = () => {};
          r.end = () => {};
          return r;
        }
        const reqObj = new EventEmitter();
        let originIv = null;
        reqObj.setTimeout = () => {};
        reqObj.destroy = () => {
          if (originIv) {
            clearInterval(originIv);
            activeIntervals.delete(originIv);
            originIv = null;
          }
        };
        reqObj.end = () => {
          process.nextTick(() => {
            const resObj = new EventEmitter();
            resObj.statusCode = 200;
            resObj.resume = () => {};
            resObj.setTimeout = () => {};

            if (opts && opts.hostname === '1.1.1.1') {
              resObj.headers = { 'content-type': 'application/xml' };
              cb(resObj);
              const xml = Buffer.from(`<VAST version="4.0"><Ad><InLine><Creatives><Creative id="cr_${name}"><UniversalAdId idRegistry="test">cr_${name}</UniversalAdId><Linear><Duration>00:00:01</Duration><MediaFiles><MediaFile type="${format === 'aac' ? 'audio/aac' : 'audio/mpeg'}">${adIdentityUrl}</MediaFile></MediaFiles></Linear></Creative></Creatives><Impression><![CDATA[https://1.1.1.4/imp]]></Impression><Tracking event="start"><![CDATA[https://1.1.1.4/start]]></Tracking><Tracking event="complete"><![CDATA[https://1.1.1.4/complete]]></Tracking></InLine></Ad></VAST>`);
              setTimeout(() => {
                resObj.emit('data', xml);
                resObj.emit('end');
              }, 5);
              return;
            }

            // Origin stream
            resObj.headers = {
              'content-type': format === 'aac' ? 'audio/aac' : 'audio/mpeg',
              'icy-metaint': String(metaInt),
              'icy-br': String(brK),
            };
            cb(resObj);

            let off = 0;
            originIv = setInterval(() => {
              if (off >= originStreamPayload.length) {
                clearInterval(originIv);
                activeIntervals.delete(originIv);
                originIv = null;
                return;
              }
              const slice = originStreamPayload.subarray(off, Math.min(off + dripChunkLen, originStreamPayload.length));
              off += slice.length;
              resObj.emit('data', slice);
            }, dripIntervalMs);
            activeIntervals.add(originIv);
          });
        };
        return reqObj;
      };

      const startStats = ssai.getStatsByOutputMap()[station]
        ? ssai.getStatsByOutputMap()[station].total_ads_injected
        : 0;

      try {
        const captured = await new Promise((resolve, reject) => {
          const clientReq = new EventEmitter();
          clientReq.url = publicPath;
          clientReq.method = 'GET';
          clientReq.headers = {
            host: 'localhost:9000',
            'user-agent': `Mozilla/5.0-${name}-${Date.now()}`,
            ...(wantsIcy ? { 'icy-metadata': '1' } : {}),
          };
          clientReq.socket = { remoteAddress: '103.84.142.50' };

          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          const outChunks = [];
          let status = 0;
          let headersOut = {};

          clientRes.setHeader = (k, v) => { headersOut[k.toLowerCase()] = v; };
          clientRes.writeHead = (code, hdrs = {}) => {
            status = code;
            for (const [k, v] of Object.entries(hdrs)) headersOut[k.toLowerCase()] = v;
            clientRes.headersSent = true;
          };
          clientRes.write = (chunk) => {
            outChunks.push(Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(String(chunk)));
            return true;
          };
          clientRes.end = (chunk) => {
            if (chunk) outChunks.push(Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(String(chunk)));
            clientRes.writableEnded = true;
          };

          ssai.server.emit('request', clientReq, clientRes);

          setTimeout(() => {
            try {
              assert.strictEqual(status, 200);
              clientRes.emit('close');
              assert.strictEqual(ssai.getActiveListenersMap()[station], undefined);
              resolve({ raw: Buffer.concat(outChunks), headersOut });
            } catch (err) {
              reject(err);
            }
          }, sessionDurationMs);
        });

        const endStats = ssai.getStatsByOutputMap()[station].total_ads_injected;
        assert(
          (endStats - startStats) >= expectedMinAds,
          `Expected >= ${expectedMinAds} ad(s) injected for ${name}, got ${endStats - startStats}`
        );

        let audioOnly = captured.raw;
        if (wantsIcy) {
          const outMetaInt = parseInt(captured.headersOut['icy-metaint'], 10);
          const demuxed = demuxIcyStream(captured.raw, outMetaInt);
          audioOnly = demuxed.audio;
          if (expectedMinAds > 0) {
            assert(demuxed.titles.includes('Advertisement'), 'Expected Advertisement ICY metadata title');
          }
        }
        if (expectedMinAds > 0) {
          assert(audioOnly.length > adEncodedBuf.length, 'Expected both ad and live audio bytes in capture');
        } else {
          assert(audioOnly.length > 0, 'Expected live audio bytes in capture');
        }

        const capturePath = path.join(tmpDir, `capture_${name}.${format}`);
        fs.writeFileSync(capturePath, audioOnly);
        const decRes = runFfmpegStrictDecode(capturePath, format, format === 'aac');
        assert.strictEqual(decRes.status, 0, `FFmpeg decode failed for ${name}: ${decRes.stderr}`);
      } finally {
        for (const iv of activeIntervals) clearInterval(iv);
        https.request = origHttpsReq;
        http.get = origHttpGet;
        https.get = origHttpsGet;
        if (fs.existsSync(diskPath)) fs.unlinkSync(diskPath);
      }
    }

    await testAsync('AAC-LC 44.1kHz stereo pre-roll + mid-roll + ICY passes strict FFmpeg decode', async () => {
      const liveBuf = fs.readFileSync(liveAac44Path);
      const adtsHdr = ssai.parseAdtsHeader(liveBuf, 0);
      const prof = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'LC', sample_rate: '44100', channels: 2, bit_rate: '96000' },
        adtsHdr
      );
      await runFullProxyTransitionTest({
        name: 'aac44_icy',
        station: 'testaac44',
        publicPath: '/live/testaac44',
        profile: prof,
        liveAudioBuf: liveBuf,
        adEncodedBuf: preTranscodedAac44.stdout,
        format: 'aac',
        wantsIcy: true,
        midBreaks: [{ afterBytes: Math.floor(liveBuf.length * 0.55), title: 'AdBreaks duration=1' }],
        expectedMinAds: 2,
        sessionDurationMs: 2500,
      });
    });

    await testAsync('AAC-LC 48kHz mono pre-roll (non-ICY) passes strict FFmpeg decode', async () => {
      const liveBuf = fs.readFileSync(liveAac48MonoPath);
      const adtsHdr = ssai.parseAdtsHeader(liveBuf, 0);
      const prof = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'LC', sample_rate: '48000', channels: 1, bit_rate: '64000' },
        adtsHdr
      );
      await runFullProxyTransitionTest({
        name: 'aac48_mono',
        station: 'testaac48',
        publicPath: '/live/testaac48',
        profile: prof,
        liveAudioBuf: liveBuf,
        adEncodedBuf: preTranscodedAac48Mono.stdout,
        format: 'aac',
        wantsIcy: false,
        midBreaks: [],
        expectedMinAds: 1,
        sessionDurationMs: 1400,
      });
    });

    await testAsync('MP3 128k pre-roll + mid-roll + ICY decodes cleanly (legacy MP3 continuity)', async () => {
      const liveBuf = fs.readFileSync(liveMp3Path);
      const prof = ssai.buildStreamCodecProfile(
        { codec_name: 'mp3', sample_rate: '44100', channels: 2, bit_rate: '128000' },
        null
      );
      await runFullProxyTransitionTest({
        name: 'mp3_128',
        station: 'testmp3',
        publicPath: '/live/testmp3',
        profile: prof,
        liveAudioBuf: liveBuf,
        adEncodedBuf: preTranscodedMp3.stdout,
        format: 'mp3',
        wantsIcy: true,
        midBreaks: [{ afterBytes: Math.floor(liveBuf.length * 0.55), title: 'AdBreaks duration=1' }],
        expectedMinAds: 2,
        dripChunkLen: 2048,
        dripIntervalMs: 35,
        sessionDurationMs: 2300,
      });
    });

    await testAsync('Consecutive mid-roll AAC breaks re-arm cleanly and pass strict FFmpeg decode', async () => {
      const liveBuf = fs.readFileSync(liveAac44Path);
      const adtsHdr = ssai.parseAdtsHeader(liveBuf, 0);
      const prof = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'LC', sample_rate: '44100', channels: 2, bit_rate: '96000' },
        adtsHdr
      );
      await runFullProxyTransitionTest({
        name: 'aac44_consecutive',
        station: 'testaac_consec',
        publicPath: '/live/testaac-consec',
        profile: prof,
        liveAudioBuf: liveBuf,
        adEncodedBuf: preTranscodedAac44.stdout,
        format: 'aac',
        wantsIcy: true,
        prerollEnabled: false,
        midBreaks: [
          { afterBytes: Math.floor(liveBuf.length * 0.25), title: 'AdBreaks duration=1' },
          { afterBytes: Math.floor(liveBuf.length * 0.65), title: 'AdBreaks duration=1' },
        ],
        expectedMinAds: 2,
        dripChunkLen: 1024,
        dripIntervalMs: 35,
        sessionDurationMs: 2600,
      });
    });

    test('Randomized chunk boundary splitting reassembles real FFmpeg ADTS stream losslessly', () => {
      const liveBuf = fs.readFileSync(liveAac44Path);
      const parser = new ssai.AdtsParser({ requireSyncConfirmation: true });
      const emitted = [];
      let pos = 0;
      let seed = 1337;
      while (pos < liveBuf.length) {
        seed = (seed * 1664525 + 1013904223) >>> 0;
        const size = 1 + (seed % 19);
        const slice = liveBuf.subarray(pos, Math.min(pos + size, liveBuf.length));
        emitted.push(...parser.feed(slice));
        pos += slice.length;
      }
      emitted.push(...parser.feed(Buffer.alloc(0), { flushFinal: true }));
      const reassembled = Buffer.concat(emitted);
      assert(reassembled.equals(liveBuf), 'Randomized chunk split ADTS reassembly must match original bytes');
    });

    await testAsync('validatePreparedAacFrames rejects incompatible ADTS creative when origin ADTS differs', async () => {
      const heOriginProfile = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'HE-AAC', sample_rate: '44100', channels: 2, bit_rate: '64000' },
        ssai.parseAdtsHeader(ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 22050, adtsChannelConfig: 2, frameLength: 120 }))
      );
      const check = ssai.validatePreparedAacFrames(preTranscodedAac44.stdout, heOriginProfile);
      assert.strictEqual(check.ok, false);
      assert(check.reason.includes('adts_config_mismatch'));
    });

    await testAsync('fetchAdToBuffer refuses incompatible HE-AAC / HE-AACv2 transcode without libfdk_aac', async () => {
      const before = ssai.aacDiagnostics.skipped_incompatible_encoder;
      const heProf = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'HE-AAC', sample_rate: '44100', channels: 2, bit_rate: '64000' },
        ssai.parseAdtsHeader(ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 22050, adtsChannelConfig: 2, frameLength: 120 }))
      );
      const heV2Prof = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'HE-AACv2', sample_rate: '44100', channels: 2, bit_rate: '48000' },
        ssai.parseAdtsHeader(ssai.buildAdtsHeader({ coreAot: 2, coreSampleRate: 22050, adtsChannelConfig: 1, frameLength: 120 }))
      );
      const res1 = await ssai.fetchAdToBuffer('https://1.1.1.3/ads/he_test.mp3', heProf, 'he_station', '/live/he', 'cr_he1');
      const res2 = await ssai.fetchAdToBuffer('https://1.1.1.3/ads/hev2_test.mp3', heV2Prof, 'he_station', '/live/he', 'cr_he2');
      assert.strictEqual(res1, null);
      assert.strictEqual(res2, null);
      assert.strictEqual(ssai.aacDiagnostics.skipped_incompatible_encoder, before + 2);
    });

    await testAsync('Unverified AAC pre-roll config times out safely, skips pre-roll, and delivers live audio', async () => {
      const station = 'unverified_aac';
      const publicPath = '/live/unverified-aac';
      fs.writeFileSync(testCfgFile, JSON.stringify({
        outputs: {
          [station]: {
            name: 'Unverified AAC',
            enabled: true,
            public_path: publicPath,
            origin_url: 'https://1.1.1.2/unverified',
            vast_url: 'https://1.1.1.1/vast/unverified',
            preroll_enabled: true,
            preroll_vast_mode: 'main',
          },
        },
      }));
      ssai.loadRuntimeConfig(true);
      delete ssai.streamProfiles[`managed:${station}:${publicPath}`];

      const beforeSkip = ssai.aacDiagnostics.skipped_unverified_config;
      const liveBuf = fs.readFileSync(liveAac44Path);
      const origHttpsReq = https.request;
      let delayedTimer = null;

      https.request = (opts, cb) => {
        const reqObj = new EventEmitter();
        reqObj.setTimeout = () => {};
        reqObj.destroy = () => {
          if (delayedTimer) clearTimeout(delayedTimer);
        };
        reqObj.end = () => {
          process.nextTick(() => {
            const resObj = new EventEmitter();
            resObj.statusCode = 200;
            resObj.headers = { 'content-type': 'audio/aac' };
            resObj.resume = () => {};
            resObj.setTimeout = () => {};
            cb(resObj);
            // Delay first ADTS frame beyond PREROLL_PROBE_WAIT_MS (250ms) so pre-roll skips safely, then stream live
            delayedTimer = setTimeout(() => {
              resObj.emit('data', liveBuf.subarray(0, 8192));
            }, 400);
          });
        };
        return reqObj;
      };

      try {
        const chunks = [];
        await new Promise((resolve) => {
          const clientReq = new EventEmitter();
          clientReq.url = publicPath;
          clientReq.method = 'GET';
          clientReq.headers = { host: 'localhost:9000', 'user-agent': 'UnverifiedTest/1.0' };
          clientReq.socket = { remoteAddress: '103.84.142.50' };
          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          clientRes.setHeader = () => {};
          clientRes.writeHead = () => { clientRes.headersSent = true; };
          clientRes.write = (c) => { chunks.push(Buffer.from(c)); return true; };
          clientRes.end = () => { clientRes.writableEnded = true; };
          ssai.server.emit('request', clientReq, clientRes);
          setTimeout(() => {
            clientRes.emit('close');
            resolve();
          }, 700);
        });
        assert(ssai.aacDiagnostics.skipped_unverified_config >= beforeSkip + 1, 'Expected skipped_unverified_config increment');
        assert(Buffer.concat(chunks).length > 0, 'Expected live audio delivered after skipping unverified pre-roll');
      } finally {
        if (delayedTimer) clearTimeout(delayedTimer);
        https.request = origHttpsReq;
      }
    });

    await testAsync('Listener disconnect during pre-roll and bounded origin reconnect timeout clean up properly', async () => {
      const station = 'reconnect_bound';
      const publicPath = '/live/reconnect-bound';
      fs.writeFileSync(testCfgFile, JSON.stringify({
        outputs: {
          [station]: {
            name: 'Reconnect Bound',
            enabled: true,
            public_path: publicPath,
            origin_url: 'https://1.1.1.2/reconnect-bound',
            vast_url: 'https://1.1.1.1/vast/reconnect',
            preroll_enabled: false,
          },
        },
      }));
      ssai.loadRuntimeConfig(true);
      ssai.streamProfiles[`managed:${station}:${publicPath}`] = {
        ...ssai.buildStreamCodecProfile({ codec_name: 'aac', profile: 'LC', sample_rate: '44100', channels: 2, bit_rate: '96000' }, null),
        detected_at: Date.now(),
      };

      const origHttpsReq = https.request;
      let originAttempt = 0;
      https.request = (opts, cb) => {
        const reqObj = new EventEmitter();
        reqObj.setTimeout = () => {};
        reqObj.destroy = () => {};
        reqObj.end = () => {
          originAttempt++;
          process.nextTick(() => {
            if (originAttempt === 1) {
              const resObj = new EventEmitter();
              resObj.statusCode = 200;
              resObj.headers = { 'content-type': 'audio/aac' };
              resObj.resume = () => {};
              resObj.setTimeout = () => {};
              cb(resObj);
              setTimeout(() => resObj.emit('end'), 10);
            } else {
              reqObj.emit('error', new Error('ECONNREFUSED simulated'));
            }
          });
        };
        return reqObj;
      };

      try {
        const result = await new Promise((resolve) => {
          const clientReq = new EventEmitter();
          clientReq.url = publicPath;
          clientReq.method = 'GET';
          clientReq.headers = { host: 'localhost:9000', 'user-agent': 'ReconnectTest/1.0' };
          clientReq.socket = { remoteAddress: '103.84.142.50' };
          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          clientRes.setHeader = () => {};
          clientRes.writeHead = () => { clientRes.headersSent = true; };
          clientRes.write = () => true;
          clientRes.end = () => {
            clientRes.writableEnded = true;
            process.nextTick(() => {
              resolve({ ended: true, activeAfterEnd: ssai.getActiveListenersMap()[station] });
            });
          };
          ssai.server.emit('request', clientReq, clientRes);
          setTimeout(() => resolve({ ended: clientRes.writableEnded, activeAfterEnd: ssai.getActiveListenersMap()[station] }), 2200);
        });
        assert.strictEqual(result.ended, true, 'Expected client response to close after ORIGIN_RECONNECT_MAX_MS');
        assert.strictEqual(result.activeAfterEnd, undefined, 'Expected active listener cleanup after reconnect timeout');
      } finally {
        https.request = origHttpsReq;
      }
    });

    await testAsync('Mid-ad listener disconnect cleans up active listener state and timers cleanly', async () => {
      const station = 'midad_disc';
      const publicPath = '/live/midad-disc';
      const adIdentityUrl = 'https://1.1.1.3/ads/midad_disc.aac';
      const liveBuf = fs.readFileSync(liveAac44Path);
      const adtsHdr = ssai.parseAdtsHeader(liveBuf, 0);
      const prof = ssai.buildStreamCodecProfile(
        { codec_name: 'aac', profile: 'LC', sample_rate: '44100', channels: 2, bit_rate: '96000' },
        adtsHdr
      );
      fs.writeFileSync(testCfgFile, JSON.stringify({
        outputs: {
          [station]: {
            name: 'Mid-Ad Disconnect',
            enabled: true,
            public_path: publicPath,
            origin_url: 'https://1.1.1.2/midad-disc',
            vast_url: 'https://1.1.1.1/vast/midad-disc',
            preroll_enabled: true,
            preroll_vast_mode: 'main',
          },
        },
      }));
      ssai.loadRuntimeConfig(true);
      ssai.streamProfiles[`managed:${station}:${publicPath}`] = { ...prof, detected_at: Date.now() };

      const crypto = require('crypto');
      const cacheKey = ['v2', station, publicPath, ssai.getAdMaterialCacheIdentity(adIdentityUrl, 'cr_midad_disc'), 'aac', 'adts', prof.aac_extension_profile, prof.core_sample_rate || '', prof.output_sample_rate, prof.adts_channel_config, prof.decoded_channels, 96, 'aac'].join('|');
      const diskPath = path.join(testCacheDir, `${crypto.createHash('sha1').update(cacheKey).digest('hex')}.bin`);
      fs.writeFileSync(diskPath, preTranscodedAac44.stdout);

      const origHttpsReq = https.request;
      const origHttpsGet = https.get;
      https.get = (u, opts, cb) => {
        const callback = typeof opts === 'function' ? opts : cb;
        const r = new EventEmitter();
        r.end = () => process.nextTick(() => {
          const res = new EventEmitter();
          res.statusCode = 200;
          res.resume = () => {};
          if (callback) callback(res);
        });
        return r;
      };
      https.request = (opts, cb) => {
        if (opts && opts.hostname === 'www.google-analytics.com') {
          const r = new EventEmitter();
          r.write = () => {};
          r.end = () => {};
          return r;
        }
        const reqObj = new EventEmitter();
        reqObj.setTimeout = () => {};
        reqObj.destroy = () => {};
        reqObj.end = () => {
          process.nextTick(() => {
            const resObj = new EventEmitter();
            resObj.statusCode = 200;
            resObj.resume = () => {};
            resObj.setTimeout = () => {};
            if (opts && opts.hostname === '1.1.1.1') {
              resObj.headers = { 'content-type': 'application/xml' };
              cb(resObj);
              const xml = Buffer.from(`<VAST version="4.0"><Ad><InLine><Creatives><Creative id="cr_midad_disc"><UniversalAdId idRegistry="test">cr_midad_disc</UniversalAdId><Linear><Duration>00:00:01</Duration><MediaFiles><MediaFile type="audio/aac">${adIdentityUrl}</MediaFile></MediaFiles></Linear></Creative></Creatives><Impression><![CDATA[https://1.1.1.4/imp]]></Impression></InLine></Ad></VAST>`);
              setTimeout(() => { resObj.emit('data', xml); resObj.emit('end'); }, 5);
            } else {
              resObj.headers = { 'content-type': 'audio/aac', 'icy-br': '96' };
              cb(resObj);
            }
          });
        };
        return reqObj;
      };

      try {
        await new Promise((resolve) => {
          const clientReq = new EventEmitter();
          clientReq.url = publicPath;
          clientReq.method = 'GET';
          clientReq.headers = { host: 'localhost:9000', 'user-agent': 'MidAdDisconnect/1.0' };
          clientReq.socket = { remoteAddress: '103.84.142.50' };
          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          clientRes.setHeader = () => {};
          clientRes.writeHead = () => { clientRes.headersSent = true; };
          clientRes.write = () => true;
          clientRes.end = () => { clientRes.writableEnded = true; };
          ssai.server.emit('request', clientReq, clientRes);
          setTimeout(() => {
            assert(ssai.getActiveListenersMap()[station] >= 1, 'Expected active listener before disconnect');
            clientRes.destroyed = true;
            clientRes.emit('close');
            assert.strictEqual(ssai.getActiveListenersMap()[station], undefined, 'Expected immediate listener cleanup on mid-ad disconnect');
            resolve();
          }, 150);
        });
      } finally {
        https.request = origHttpsReq;
        https.get = origHttpsGet;
        if (fs.existsSync(diskPath)) fs.unlinkSync(diskPath);
      }
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\n=== AAC Splice Test Results: ${passed} Passed, ${failed} Failed ===`);
  if (failed > 0) process.exit(1);
})();
