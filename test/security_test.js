/**
 * SpliceCast v1.0.1 — Security Hardening Regression Test Suite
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

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'splicecast-sec-test-'));
const testCfgFile = path.join(tmpDir, 'outputs.json');
const testCacheDir = path.join(tmpDir, 'ad_cache');
const testHlsDir = path.join(tmpDir, 'hls_out');
const testAssetDir = path.join(tmpDir, 'adasset_cache');
fs.mkdirSync(testCacheDir, { recursive: true });
fs.mkdirSync(testHlsDir, { recursive: true });
fs.mkdirSync(testAssetDir, { recursive: true });

fs.writeFileSync(testCfgFile, JSON.stringify({
  outputs: {
    'sec-station': {
      name: 'Security Station',
      enabled: true,
      public_path: '/live/sec-station',
      origin_url: 'https://user:secretpass@origin.example.com/live?token=topsecret123',
      vast_url: 'https://ads.example.com/vast?api_key=mysecretkey&city=[CITY]',
      fallback_vast_url: 'https://fb.example.com/vast?auth=anothersecret',
      preroll_enabled: false,
      preroll_vast_mode: 'custom',
      preroll_vast_url: 'https://pre.example.com/vast?sig=mysig',
      ga4_measurement_id: 'G-TEST1234',
      ga4_api_secret: 'ga4-ultra-secret',
    },
  },
}));

const ADMIN_TOKEN = 'super-strong-test-token-abcdef123456';

process.env.SSAI_TEST_EXPORT = '1';
process.env.SSAI_CONFIG_FILE = testCfgFile;
process.env.SSAI_CACHE_DIR = testCacheDir;
process.env.HLS_ROOT = testHlsDir;
process.env.ADASSET_ROOT = testAssetDir;
process.env.SPLICECAST_ADMIN_TOKEN = ADMIN_TOKEN;
process.env.SPLICECAST_ALLOW_PRIVATE = '0';
process.env.SPLICECAST_INSECURE_TLS = '0';
process.env.SPLICECAST_TRUSTED_PROXIES = 'loopback';
process.env.SPLICECAST_PRIVACY_IP_MODE = 'masked';
process.env.SPLICECAST_MAX_DISK_CACHE_MB = '10';

const engine = require('../index.js');

let passed = 0;
let failed = 0;
let skipped = 0;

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

function invoke(urlPath, opts = {}) {
  return new Promise((resolve) => {
    const req = new EventEmitter();
    req.url = urlPath;
    req.method = opts.method || 'GET';
    req.headers = { host: 'localhost:9000', ...(opts.headers || {}) };
    req.socket = { remoteAddress: opts.remoteAddress || '127.0.0.1', encrypted: Boolean(opts.encrypted) };
    req.readableEnded = true;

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
      if (c !== undefined && c !== null) res.write(c);
      res.writableEnded = true;
      resolve({ statusCode, headers, body: Buffer.concat(chunks).toString('utf8') });
    };

    engine.server.emit('request', req, res);
  });
}

(async () => {
  console.log('=== SpliceCast v1.0.1 Security Regression Test Suite ===\n');

  try {
    // 1. Administrative Endpoint Auth & HTTP Methods
    console.log('--- 1. Admin Auth, Methods & Secret Redaction ---');

    await testAsync('Admin endpoints reject unauthenticated and wrong-token requests with 401', async () => {
      for (const ep of ['/health', '/outputs', '/debug', '/decision?output=sec-station']) {
        const noAuth = await invoke(ep);
        assert.strictEqual(noAuth.statusCode, 401, `Expected 401 for ${ep} without token`);
        assert(noAuth.headers['www-authenticate'], 'Expected WWW-Authenticate header');

        const badAuth = await invoke(ep, { headers: { authorization: 'Bearer wrong-token' } });
        assert.strictEqual(badAuth.statusCode, 401, `Expected 401 for ${ep} with wrong token`);
      }
    });

    await testAsync('Admin API fails closed (503) when token is unset and insecure local override is off', async () => {
      const saved = process.env.SPLICECAST_ADMIN_TOKEN;
      delete process.env.SPLICECAST_ADMIN_TOKEN;
      delete process.env.SPLICECAST_ALLOW_INSECURE_LOCAL_ADMIN;
      try {
        const r = await invoke('/health');
        assert.strictEqual(r.statusCode, 503);
      } finally {
        process.env.SPLICECAST_ADMIN_TOKEN = saved;
      }
    });

    await testAsync('State-changing admin routes reject GET with 405 Method Not Allowed', async () => {
      const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
      for (const ep of ['/reload', '/admin/reload', '/trigger_break?station=sec-station', '/clear_cache']) {
        const r = await invoke(ep, { method: 'GET', headers: auth });
        assert.strictEqual(r.statusCode, 405, `Expected 405 on GET ${ep}`);
        assert.strictEqual(r.headers.allow, 'POST');
      }
      const okReload = await invoke('/reload', { method: 'POST', headers: auth });
      assert.strictEqual(okReload.statusCode, 200);
    });

    await testAsync('/outputs and /health redact credentials, query tokens, GA4 secrets, and sqlite paths', async () => {
      const auth = { authorization: `Bearer ${ADMIN_TOKEN}` };
      const outRes = await invoke('/outputs', { headers: auth });
      assert.strictEqual(outRes.statusCode, 200);
      assert(!outRes.body.includes('secretpass'), 'origin password leaked');
      assert(!outRes.body.includes('topsecret123'), 'origin token leaked');
      assert(!outRes.body.includes('mysecretkey'), 'vast api_key leaked');
      assert(!outRes.body.includes('anothersecret'), 'fallback auth leaked');
      assert(!outRes.body.includes('mysig'), 'preroll sig leaked');
      assert(!outRes.body.includes('ga4-ultra-secret'), 'GA4 API secret leaked');

      const healthRes = await invoke('/health', { headers: auth });
      const healthJson = JSON.parse(healthRes.body);
      assert.strictEqual(healthJson.version, '1.0.1');
      assert.strictEqual(healthJson.sqlite.path, undefined, 'sqlite absolute path must not leak in /health');
    });

    // 2. TLS Verification Defaults
    console.log('\n--- 2. TLS Defaults ---');

    test('getTlsOptions enforces rejectUnauthorized=true and TLSv1.2+ by default', () => {
      const opts = engine.getTlsOptions();
      assert.strictEqual(opts.rejectUnauthorized, true);
      assert.strictEqual(opts.minVersion, 'TLSv1.2');
    });

    // 3. Robust SSRF (IPv4, IPv6, IPv4-mapped IPv6, Redirects, Allowlist)
    console.log('\n--- 3. SSRF, IPv6 & Redirect Enforcement ---');

    test('isPublicIp blocks IPv4 private/reserved, IPv6 ULA/link-local, and IPv4-mapped IPv6', () => {
      const blocked = [
        '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254',
        '172.16.0.1', '192.0.0.1', '192.0.2.1', '192.168.1.1', '198.18.0.1',
        '224.0.0.1', '240.0.0.1', '255.255.255.255',
        '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254',
        'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1', 'ff02::1', '64:ff9b::127.0.0.1',
      ];
      for (const ip of blocked) {
        assert.strictEqual(engine.isPublicIp(ip), false, `Expected ${ip} to be non-public`);
      }
      assert.strictEqual(engine.isPublicIp('1.1.1.1'), true);
      assert.strictEqual(engine.isPublicIp('::ffff:1.1.1.1'), true);
      assert.strictEqual(engine.isPublicIp('2606:4700:4700::1111'), true);
    });

    await testAsync('validateOutboundUrl blocks private IPv6 and supports explicit host allowlist', async () => {
      await assert.rejects(() => engine.validateOutboundUrl('http://[::ffff:127.0.0.1]:8080/x'), /private|reserved/i);
      await assert.rejects(() => engine.validateOutboundUrl('http://[fd00::1]/x'), /private|reserved/i);
      await assert.rejects(() => engine.validateOutboundUrl('http://127.0.0.1:9000/internal'), /private|reserved/i);

      process.env.SPLICECAST_ALLOWED_PRIVATE_HOSTS = '127.0.0.1';
      try {
        const ok = await engine.validateOutboundUrl('http://127.0.0.1:9000/internal');
        assert.strictEqual(ok.ip, '127.0.0.1');
      } finally {
        delete process.env.SPLICECAST_ALLOWED_PRIVATE_HOSTS;
      }
    });

    await testAsync('fetchUrl blocks SSRF redirect to loopback metadata target', async () => {
      const origHttpsReq = https.request;
      https.request = (_opts, cb) => {
        const r = new EventEmitter();
        r.setTimeout = () => {};
        r.destroy = () => {};
        r.end = () => process.nextTick(() => {
          const res = new EventEmitter();
          res.statusCode = 302;
          res.headers = { location: 'http://169.254.169.254/latest/meta-data/' };
          res.resume = () => {};
          res.setTimeout = () => {};
          cb(res);
        });
        return r;
      };
      try {
        await assert.rejects(() => engine.fetchUrl('https://1.1.1.1/redirect'), /private|reserved/i);
      } finally {
        https.request = origHttpsReq;
      }
    });

    // 4. Trusted Reverse Proxy & Public Base URL
    console.log('\n--- 4. Trusted Reverse Proxy & Host Validation ---');

    test('resolveClientIp ignores spoofed forwarding headers from untrusted peers', () => {
      const spoofed = engine.resolveClientIp({
        headers: {
          'cf-connecting-ip': '203.0.113.99',
          'x-forwarded-for': '203.0.113.88',
          'x-real-ip': '203.0.113.77',
        },
        socket: { remoteAddress: '198.51.100.5' },
      });
      assert.strictEqual(spoofed, '198.51.100.5');

      const trusted = engine.resolveClientIp({
        headers: {
          'x-forwarded-for': '198.51.100.99, 203.0.113.42, 127.0.0.1',
        },
        socket: { remoteAddress: '127.0.0.1' },
      });
      assert.strictEqual(trusted, '203.0.113.42');
    });

    test('resolvePublicBaseUrl rejects untrusted forwarded host and malformed Host headers', () => {
      const bad = engine.resolvePublicBaseUrl({
        headers: {
          host: 'evil.com/../../',
          'x-forwarded-host': 'attacker.example',
          'x-forwarded-proto': 'https',
        },
        socket: { remoteAddress: '198.51.100.10' },
      });
      assert.strictEqual(bad, 'http://127.0.0.1:9000');

      const good = engine.resolvePublicBaseUrl({
        headers: {
          host: '127.0.0.1:9000',
          'x-forwarded-host': 'stream.example.com',
          'x-forwarded-proto': 'https',
        },
        socket: { remoteAddress: '127.0.0.1' },
      });
      assert.strictEqual(good, 'https://stream.example.com');
    });

    // 5. HLS & SGAI Security (Path Containment & Session Isolation)
    console.log('\n--- 5. HLS Containment & SGAI Session Isolation ---');

    test('resolveSafeChildPath blocks traversal, separators, and prefix escapes', () => {
      const base = path.join(tmpDir, 'hls_base');
      fs.mkdirSync(base, { recursive: true });
      assert.strictEqual(engine.resolveSafeChildPath(base, '../secret.txt'), null);
      assert.strictEqual(engine.resolveSafeChildPath(base, 'sub/index.m3u8'), null);
      assert.strictEqual(engine.resolveSafeChildPath(base, 'sub\\index.m3u8'), null);
      assert.strictEqual(engine.resolveSafeChildPath(base, 'seg_00001.ts\0.png'), null);
      assert(engine.resolveSafeChildPath(base, 'index.m3u8').startsWith(path.resolve(base) + path.sep));
    });

    await testAsync('handleSgaiAssetList rejects forged/other-listener session IDs with 403', async () => {
      const forgedSid = 'a'.repeat(32);
      const r = await invoke(`/sgai_assetlist/sec-station/stream/${forgedSid}/123456.json`, {
        remoteAddress: '198.51.100.20',
        headers: { 'user-agent': 'PlayerA/1.0' },
      });
      assert.strictEqual(r.statusCode, 403);
    });

    await testAsync('HLS & adasset endpoints reject invalid identifiers and traversal attempts', async () => {
      const badHls = await invoke('/hls/sec-station/stream/..%2Fsecret.m3u8');
      assert.strictEqual(badHls.statusCode, 400);

      const badAsset = await invoke('/adasset/not-a-sha1/index.m3u8');
      assert.strictEqual(badAsset.statusCode, 400);
    });

    // 6. Privacy Controls & Concurrency Semaphore
    console.log('\n--- 6. Privacy Controls & Concurrency Semaphore ---');

    test('formatIpForStorage supports masked, hashed, full, and none modes', () => {
      assert.strictEqual(engine.formatIpForStorage('198.51.100.42', 'masked'), '198.51.100.0');
      assert.strictEqual(engine.formatIpForStorage('2001:db8:abcd:0012::1', 'masked'), '2001:db8:abcd::');
      assert.strictEqual(engine.formatIpForStorage('198.51.100.42', 'none'), '');
      assert.strictEqual(engine.formatIpForStorage('198.51.100.42', 'full'), '198.51.100.42');
      const h1 = engine.formatIpForStorage('198.51.100.42', 'hashed');
      const h2 = engine.formatIpForStorage('198.51.100.42', 'hashed');
      assert(h1.startsWith('ip_') && h1 === h2 && !h1.includes('198.51.100.42'));
    });

    test('sanitizeUrlForDisplay redacts userinfo and sensitive query keys', () => {
      const cleaned = engine.sanitizeUrlForDisplay('https://alice:hunter2@example.com/v?token=abc&city=NYC&api_key=xyz');
      assert(!cleaned.includes('alice') && !cleaned.includes('hunter2'));
      assert(!cleaned.includes('abc') && !cleaned.includes('xyz'));
      assert(cleaned.includes('city=NYC'));
      assert(cleaned.includes('REDACTED'));
    });

    await testAsync('createSemaphore bounds concurrent work strictly', async () => {
      const sem = engine.createSemaphore(2, 'test');
      let running = 0;
      let peak = 0;
      const tasks = Array.from({ length: 6 }, async () => {
        const release = await sem.acquire(2000);
        try {
          running++;
          if (running > peak) peak = running;
          await new Promise((r) => setTimeout(r, 25));
        } finally {
          running--;
          release();
        }
      });
      await Promise.all(tasks);
      assert.strictEqual(peak, 2);
    });

    // 7. PHP Control Panel Checks
    console.log('\n--- 7. PHP Control Panel Syntax ---');
    const phpCheck = spawnSync('php', ['-v'], { encoding: 'utf8' });
    if (phpCheck.error || phpCheck.status !== 0) {
      console.log('[SKIP] php binary not found in this environment; run `php -l control/index.php control/setup.php` separately.');
      skipped++;
    } else {
      test('php -l passes for control/index.php and control/setup.php', () => {
        for (const rel of ['control/index.php', 'control/setup.php', 'control/control-config.php.example']) {
          const r = spawnSync('php', ['-l', path.join(__dirname, '..', rel)], { encoding: 'utf8' });
          assert.strictEqual(r.status, 0, `php -l failed for ${rel}: ${r.stderr || r.stdout}`);
        }
      });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\n=== Security Test Results: ${passed} Passed, ${failed} Failed, ${skipped} Skipped ===`);
  if (failed > 0) process.exit(1);
})();
