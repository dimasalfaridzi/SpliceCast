/**
 * SpliceCast — Per-Station Pre-Roll Cooldown & SQLite Telemetry Tests
 */

'use strict';

const assert = require('assert');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
let DatabaseSync = null;
try {
  ({ DatabaseSync } = require('node:sqlite'));
} catch (err) {
  console.log('[SKIP] node:sqlite is unavailable in this Node.js build (requires Node >= 22.5.0). Skipping SQLite feature tests.');
  process.exit(0);
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'splicecast-feat-test-'));
const testCfgFile = path.join(tmpDir, 'outputs.json');
const testCacheDir = path.join(tmpDir, 'ad_cache');
const testSqliteFile = path.join(tmpDir, 'ssai.sqlite');
fs.mkdirSync(testCacheDir, { recursive: true });
fs.writeFileSync(testCfgFile, JSON.stringify({ outputs: {} }));

const TEST_ADMIN_TOKEN = 'test-admin-secret-token-feat';
process.env.SSAI_TEST_EXPORT = '1';
process.env.SSAI_ALLOW_PRIVATE = '1';
process.env.SSAI_CONFIG_FILE = testCfgFile;
process.env.SSAI_CACHE_DIR = testCacheDir;
process.env.SSAI_SQLITE_ENABLED = '1';
process.env.SSAI_SQLITE_FILE = testSqliteFile;
process.env.SSAI_TELEMETRY_RETENTION_DAYS = '30';
process.env.SSAI_PREROLL_COOLDOWN_SEC = '900';
process.env.SPLICECAST_ADMIN_TOKEN = TEST_ADMIN_TOKEN;
process.env.SPLICECAST_PRIVACY_IP_MODE = 'full';

const engine = require('../index.js');
const { createSqliteTelemetry, toBucketHour } = require('../src/telemetry/sqlite-telemetry.js');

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

function callServer(method, reqPath) {
  return new Promise((resolve) => {
    const req = new EventEmitter();
    req.url = reqPath;
    req.method = method;
    req.headers = {
      host: 'localhost:9000',
      authorization: `Bearer ${TEST_ADMIN_TOKEN}`,
    };
    req.socket = { remoteAddress: '127.0.0.1' };

    const chunks = [];
    let statusCode = 200;
    const headers = {};
    const res = new EventEmitter();
    res.headersSent = false;
    res.writableEnded = false;
    res.setHeader = (k, v) => { headers[k.toLowerCase()] = v; };
    res.writeHead = (code, hdrs = {}) => {
      statusCode = code;
      for (const [k, v] of Object.entries(hdrs)) headers[k.toLowerCase()] = v;
      res.headersSent = true;
    };
    res.write = (c) => { chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c))); return true; };
    res.end = (c) => {
      if (c) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c)));
      res.writableEnded = true;
      resolve({ statusCode, headers, body: Buffer.concat(chunks).toString('utf8') });
    };

    engine.server.emit('request', req, res);
  });
}

(async () => {
  console.log('=== SpliceCast Cooldown & SQLite Telemetry Test Suite ===\n');

  try {
    // ---------------------------------------------------------------------
    // 1. Per-Station Pre-Roll Cooldown Configuration
    // ---------------------------------------------------------------------
    console.log('--- 1. Pre-Roll Cooldown Settings ---');

    test('getPrerollSettings handles default, disabled, zero, custom, and 7-day cap', () => {
      const def = engine.getPrerollSettings('s1', { preroll_enabled: true });
      assert.strictEqual(def.cooldownEnabled, true);
      assert.strictEqual(def.cooldownSec, 900);
      assert.strictEqual(def.cooldownMs, 900000);

      const noCdFlag = engine.getPrerollSettings('s2', {
        preroll_enabled: true,
        preroll_cooldown_enabled: false,
        preroll_cooldown_sec: 900,
      });
      assert.strictEqual(noCdFlag.cooldownEnabled, false);
      assert.strictEqual(noCdFlag.cooldownSec, 0);
      assert.strictEqual(noCdFlag.cooldownMs, 0);

      const zeroSec = engine.getPrerollSettings('s3', {
        preroll_enabled: true,
        preroll_cooldown_sec: 0,
      });
      assert.strictEqual(zeroSec.cooldownEnabled, false);
      assert.strictEqual(zeroSec.cooldownSec, 0);
      assert.strictEqual(zeroSec.cooldownMs, 0);

      const custom = engine.getPrerollSettings('s4', {
        preroll_enabled: true,
        preroll_cooldown_enabled: true,
        preroll_cooldown_sec: 120,
      });
      assert.strictEqual(custom.cooldownEnabled, true);
      assert.strictEqual(custom.cooldownSec, 120);
      assert.strictEqual(custom.cooldownMs, 120000);

      const capped = engine.getPrerollSettings('s5', {
        preroll_enabled: true,
        preroll_cooldown_enabled: true,
        preroll_cooldown_sec: 9999999,
      });
      assert.strictEqual(capped.cooldownSec, 604800);
      assert.strictEqual(capped.cooldownMs, 604800000);
    });

    await testAsync('/outputs and /health expose cooldown fields and sqlite status', async () => {
      fs.writeFileSync(testCfgFile, JSON.stringify({
        outputs: {
          station_nocd: {
            name: 'No Cooldown FM',
            enabled: true,
            public_path: '/live/nocd',
            origin_url: 'https://1.1.1.2/nocd',
            vast_url: 'https://1.1.1.1/vast/nocd',
            preroll_enabled: true,
            preroll_vast_mode: 'main',
            preroll_cooldown_enabled: false,
            preroll_cooldown_sec: 0,
          },
          station_cd60: {
            name: 'Cooldown 60 FM',
            enabled: true,
            public_path: '/live/cd60',
            origin_url: 'https://1.1.1.2/cd60',
            vast_url: 'https://1.1.1.1/vast/cd60',
            preroll_enabled: true,
            preroll_vast_mode: 'main',
            preroll_cooldown_enabled: true,
            preroll_cooldown_sec: 60,
          },
        },
      }));
      engine.loadRuntimeConfig(true);

      const outRes = await callServer('GET', '/outputs');
      assert.strictEqual(outRes.statusCode, 200);
      const outJson = JSON.parse(outRes.body);
      const nocd = outJson.outputs.find((o) => o.key === 'station_nocd');
      const cd60 = outJson.outputs.find((o) => o.key === 'station_cd60');
      assert.strictEqual(nocd.preroll_cooldown_enabled, false);
      assert.strictEqual(nocd.preroll_cooldown_sec, 0);
      assert.strictEqual(cd60.preroll_cooldown_enabled, true);
      assert.strictEqual(cd60.preroll_cooldown_sec, 60);

      const healthRes = await callServer('GET', '/health');
      assert.strictEqual(healthRes.statusCode, 200);
      const healthJson = JSON.parse(healthRes.body);
      assert.strictEqual(healthJson.sqlite.enabled, true);
      assert.strictEqual(healthJson.sqlite.retention_days, 30);
    });

    // ---------------------------------------------------------------------
    // 2. Unit & Retention Tests for src/telemetry/sqlite-telemetry.js
    // ---------------------------------------------------------------------
    console.log('\n--- 2. SQLite Telemetry Unit, Rollups, Custom Attrs & 30-Day Retention ---');

    test('createSqliteTelemetry gracefully degrades when disabled', () => {
      const disabled = createSqliteTelemetry({ dbPath: '', enabled: false });
      assert.strictEqual(disabled.getStatus().enabled, false);
      assert.strictEqual(disabled.recordSession({ station: 'a' }), false);
      assert.strictEqual(disabled.recordAdEvent({ station: 'a', outcome: 'played' }), false);
      assert.deepStrictEqual(disabled.flush(), { flushedSessions: 0, flushedAdEvents: 0 });
      disabled.close();
    });

    test('createSqliteTelemetry stores full IP/UA, custom_attrs_json, hourly_stats, and prunes >30d raw logs', () => {
      const unitDbPath = path.join(tmpDir, 'unit_telemetry.sqlite');
      const tel = createSqliteTelemetry({
        dbPath: unitDbPath,
        enabled: true,
        retentionDays: 30,
        auditRetentionDays: 90,
        flushIntervalMs: 60000,
      });
      assert.strictEqual(tel.getStatus().enabled, true);

      const nowMs = Date.UTC(2026, 11, 5, 10, 0, 0);
      const oldMs = nowMs - (31 * 86400 * 1000);
      const recentMs = nowMs - (5 * 86400 * 1000);

      tel.recordSession({
        station: 'example-station',
        mount_path: '/live/example-station',
        started_at: oldMs - 120000,
        ended_at: oldMs,
        duration_sec: 120,
        bytes_sent: 192000,
        ads_injected: 1,
        ip: '203.0.113.45',
        user_agent: 'CustomPlayer/3.1 (Linux; Android 14)',
        city: 'New York',
        country: 'US',
        device_type: 'mobile',
        source_platform: 'app',
        custom_attrs: { tier: 'free' },
      });
      tel.recordSession({
        station: 'example-station',
        mount_path: '/live/example-station',
        started_at: recentMs - 60000,
        ended_at: recentMs,
        duration_sec: 60,
        bytes_sent: 96000,
        ads_injected: 1,
        ip: '198.51.100.77',
        user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0',
        city: 'Boston',
        country: 'US',
        device_type: 'desktop',
        source_platform: 'web',
        custom_attrs: { segment: 'A+,B', tier: 'premium' },
      });

      tel.recordAdEvent({ created_at: oldMs, station: 'example-station', trigger_type: 'preroll', outcome: 'played', provider: 'primary', listener_ip: '203.0.113.45' });
      tel.recordAdEvent({ created_at: recentMs, station: 'example-station', trigger_type: 'preroll', outcome: 'skipped_cooldown', listener_ip: '198.51.100.77', reason: 'cooldown_10s_remaining' });
      tel.recordAdEvent({ created_at: recentMs, station: 'example-station', trigger_type: 'meta', outcome: 'no_fill', listener_ip: '198.51.100.77' });
      tel.recordAdEvent({ created_at: recentMs, station: 'example-station', trigger_type: 'preroll', outcome: 'skipped_incompatible', listener_ip: '198.51.100.77' });

      const fl = tel.flush();
      assert.strictEqual(fl.flushedSessions, 2);
      assert.strictEqual(fl.flushedAdEvents, 4);

      const rawDb = tel.getDb();
      const modeRow = rawDb.prepare('PRAGMA journal_mode').get();
      assert.strictEqual(String(modeRow.journal_mode).toLowerCase(), 'wal');

      const oldAuditIso = new Date(nowMs - (95 * 86400 * 1000)).toISOString();
      const recentAuditIso = new Date(nowMs - (10 * 86400 * 1000)).toISOString();
      rawDb.prepare('INSERT INTO audit_logs (created_at, username, action, target_output, summary, ip) VALUES (?, ?, ?, ?, ?, ?)').run(oldAuditIso, 'admin', 'old_act', 'a', 'old', '1.2.3.4');
      rawDb.prepare('INSERT INTO audit_logs (created_at, username, action, target_output, summary, ip) VALUES (?, ?, ?, ?, ?, ?)').run(recentAuditIso, 'admin', 'recent_act', 'a', 'new', '1.2.3.4');

      const recentRow = rawDb.prepare('SELECT ip, user_agent, custom_attrs_json FROM listener_sessions WHERE ip = ?').get('198.51.100.77');
      assert.strictEqual(recentRow.ip, '198.51.100.77');
      assert.strictEqual(recentRow.user_agent, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0');
      assert.deepStrictEqual(JSON.parse(recentRow.custom_attrs_json), { segment: 'A+,B', tier: 'premium' });

      const pruned = tel.pruneOldLogs(nowMs);
      assert.strictEqual(pruned.deletedSessions, 1);
      assert.strictEqual(pruned.deletedAdEvents, 1);
      assert.strictEqual(pruned.deletedAuditLogs, 1);

      assert.strictEqual(rawDb.prepare('SELECT COUNT(*) AS c FROM listener_sessions').get().c, 1);
      assert.strictEqual(rawDb.prepare('SELECT COUNT(*) AS c FROM ad_events').get().c, 3);
      assert.strictEqual(rawDb.prepare('SELECT COUNT(*) AS c FROM audit_logs').get().c, 1);

      const oldHour = toBucketHour(new Date(oldMs).toISOString());
      const recentHour = toBucketHour(new Date(recentMs).toISOString());
      const oldRollup = rawDb.prepare('SELECT sessions, ads_played FROM hourly_stats WHERE bucket_hour = ? AND station = ?').get(oldHour, 'example-station');
      const recRollup = rawDb.prepare('SELECT sessions, ads_no_fill, ads_skipped_cooldown, ads_skipped_other FROM hourly_stats WHERE bucket_hour = ? AND station = ?').get(recentHour, 'example-station');
      assert.strictEqual(oldRollup.sessions, 1);
      assert.strictEqual(oldRollup.ads_played, 1);
      assert.strictEqual(recRollup.sessions, 1);
      assert.strictEqual(recRollup.ads_no_fill, 1);
      assert.strictEqual(recRollup.ads_skipped_cooldown, 1);
      assert.strictEqual(recRollup.ads_skipped_other, 1);

      tel.close();
    });

    // ---------------------------------------------------------------------
    // 3. End-to-End Runtime Cooldown + SQLite Persistence Verification
    // ---------------------------------------------------------------------
    console.log('\n--- 3. E2E Pre-Roll Cooldown Behavior & SQLite Logging ---');

    const adMp3 = spawnSync('ffmpeg', [
      '-y', '-hide_banner', '-loglevel', 'error',
      '-f', 'lavfi', '-i', 'sine=frequency=880:sample_rate=44100',
      '-ac', '2', '-t', '0.4', '-c:a', 'libmp3lame', '-b:a', '128k',
      '-map_metadata', '-1', '-id3v2_version', '0', '-write_xing', '0',
      '-f', 'mp3', 'pipe:1',
    ]);
    assert.strictEqual(adMp3.status, 0);

    const liveMp3 = spawnSync('ffmpeg', [
      '-y', '-hide_banner', '-loglevel', 'error',
      '-f', 'lavfi', '-i', 'sine=frequency=440:sample_rate=44100',
      '-ac', '2', '-t', '1.5', '-c:a', 'libmp3lame', '-b:a', '128k',
      '-map_metadata', '-1', '-id3v2_version', '0', '-write_xing', '0',
      '-f', 'mp3', 'pipe:1',
    ]);
    assert.strictEqual(liveMp3.status, 0);

    async function runShortListenerSession({ station, publicPath, adUrl, creativeId, ip, ua }) {
      const mp3Prof = engine.buildStreamCodecProfile(
        { codec_name: 'mp3', sample_rate: '44100', channels: 2, bit_rate: '128000' },
        null
      );
      engine.streamProfiles[`managed:${station}:${publicPath}`] = { ...mp3Prof, detected_at: Date.now() };

      const cacheKey = ['v2', station, publicPath, engine.getAdMaterialCacheIdentity(adUrl, creativeId), 'mp3', 'mp3', 44100, 2, 128].join('|');
      const diskPath = path.join(testCacheDir, `${crypto.createHash('sha1').update(cacheKey).digest('hex')}.bin`);
      fs.writeFileSync(diskPath, adMp3.stdout);

      const origHttpsReq = https.request;
      const origHttpGet = http.get;
      const origHttpsGet = https.get;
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
        let iv = null;
        reqObj.setTimeout = () => {};
        reqObj.destroy = () => {
          if (iv) {
            clearInterval(iv);
            activeIntervals.delete(iv);
            iv = null;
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
              const xml = Buffer.from(`<VAST version="4.0"><Ad><InLine><Creatives><Creative id="${creativeId}"><UniversalAdId idRegistry="test">${creativeId}</UniversalAdId><Linear><Duration>00:00:01</Duration><MediaFiles><MediaFile type="audio/mpeg">${adUrl}</MediaFile></MediaFiles></Linear></Creative></Creatives><Impression><![CDATA[https://1.1.1.4/imp]]></Impression></InLine></Ad></VAST>`);
              setTimeout(() => { resObj.emit('data', xml); resObj.emit('end'); }, 5);
              return;
            }
            resObj.headers = { 'content-type': 'audio/mpeg', 'icy-br': '128' };
            cb(resObj);
            let off = 0;
            iv = setInterval(() => {
              if (off >= liveMp3.stdout.length) {
                clearInterval(iv);
                activeIntervals.delete(iv);
                iv = null;
                return;
              }
              const slice = liveMp3.stdout.subarray(off, Math.min(off + 2048, liveMp3.stdout.length));
              off += slice.length;
              resObj.emit('data', slice);
            }, 30);
            activeIntervals.add(iv);
          });
        };
        return reqObj;
      };

      try {
        await new Promise((resolve) => {
          const clientReq = new EventEmitter();
          clientReq.url = publicPath;
          clientReq.method = 'GET';
          clientReq.headers = { host: 'localhost:9000', 'user-agent': ua };
          clientReq.socket = { remoteAddress: ip };

          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          clientRes.setHeader = () => {};
          clientRes.writeHead = () => { clientRes.headersSent = true; };
          clientRes.write = () => true;
          clientRes.end = () => { clientRes.writableEnded = true; };

          engine.server.emit('request', clientReq, clientRes);
          setTimeout(() => {
            clientRes.destroyed = true;
            clientRes.emit('close');
            resolve();
          }, 700);
        });
      } finally {
        for (const t of activeIntervals) clearInterval(t);
        https.request = origHttpsReq;
        http.get = origHttpGet;
        https.get = origHttpsGet;
        if (fs.existsSync(diskPath)) fs.unlinkSync(diskPath);
      }
    }

    await testAsync('Station with no cooldown runs pre-roll twice; station with 60s cooldown skips second pre-roll and logs to SQLite', async () => {
      const testIp = '198.51.100.88';
      const testUa = 'FeatureTestPlayer/2.0 (Android)';

      engine.preRollCooldowns.clear();

      await runShortListenerSession({
        station: 'station_nocd',
        publicPath: '/live/nocd',
        adUrl: 'https://1.1.1.3/ads/nocd.mp3',
        creativeId: 'cr_nocd',
        ip: testIp,
        ua: testUa,
      });
      await runShortListenerSession({
        station: 'station_nocd',
        publicPath: '/live/nocd',
        adUrl: 'https://1.1.1.3/ads/nocd.mp3',
        creativeId: 'cr_nocd',
        ip: testIp,
        ua: testUa,
      });

      const nocdStats = engine.getStatsByOutputMap().station_nocd;
      assert.strictEqual(nocdStats.total_connections, 2);
      assert.strictEqual(nocdStats.total_ads_injected, 2);

      await runShortListenerSession({
        station: 'station_cd60',
        publicPath: '/live/cd60',
        adUrl: 'https://1.1.1.3/ads/cd60.mp3',
        creativeId: 'cr_cd60',
        ip: testIp,
        ua: testUa,
      });
      await runShortListenerSession({
        station: 'station_cd60',
        publicPath: '/live/cd60',
        adUrl: 'https://1.1.1.3/ads/cd60.mp3',
        creativeId: 'cr_cd60',
        ip: testIp,
        ua: testUa,
      });

      const cd60Stats = engine.getStatsByOutputMap().station_cd60;
      assert.strictEqual(cd60Stats.total_connections, 2);
      assert.strictEqual(cd60Stats.total_ads_injected, 1);

      const flushed = engine.sqliteTelemetry.flush();
      assert(flushed.flushedSessions >= 4 || engine.sqliteTelemetry.getStatus().flushed_sessions >= 4);

      const db = engine.sqliteTelemetry.getDb();
      const nocdPlayed = db.prepare("SELECT COUNT(*) AS c FROM ad_events WHERE station = 'station_nocd' AND outcome = 'played'").get().c;
      const cd60Played = db.prepare("SELECT COUNT(*) AS c FROM ad_events WHERE station = 'station_cd60' AND outcome = 'played'").get().c;
      const cd60Skipped = db.prepare("SELECT COUNT(*) AS c FROM ad_events WHERE station = 'station_cd60' AND outcome = 'skipped_cooldown'").get().c;
      assert.strictEqual(nocdPlayed, 2);
      assert.strictEqual(cd60Played, 1);
      assert.strictEqual(cd60Skipped, 1);

      const loggedSess = db.prepare("SELECT ip, user_agent FROM listener_sessions WHERE station = 'station_cd60' ORDER BY id DESC LIMIT 1").get();
      assert.strictEqual(loggedSess.ip, testIp);
      assert.strictEqual(loggedSess.user_agent, testUa);
    });

    engine.sqliteTelemetry.close();

    test('Persisted SQLite DB is readable by another client with all tables present', () => {
      const ro = new DatabaseSync(testSqliteFile);
      const cnt = ro.prepare('SELECT COUNT(*) AS c FROM listener_sessions').get().c;
      assert.strictEqual(cnt, 4);
      ro.close();
    });
  } finally {
    try { engine.sqliteTelemetry.close(); } catch (_) {}
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\n=== Cooldown & SQLite Feature Test Results: ${passed} Passed, ${failed} Failed ===`);
  if (failed > 0) process.exit(1);
})();
