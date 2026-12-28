/**
 * SpliceCast — Unit & Integration Test Suite
 *
 * Verifies:
 *  1. SSRF and outbound IP/URL safety filter
 *  2. Real client IP extraction & header priority
 *  3. Generic & configurable audience context normalizers
 *  4. Opt-in VAST query forwarding (vast_forward_params) & encoding rules
 *  5. Universal IAB and custom [CUSTOM:key] macro substitution
 *  6. Multi-VAST selection (cascade, primary_only, weighted) & pre-roll isolation
 *  7. Cache identity normalization (creative ID, static URL, signed URL)
 *  8. Custom metadata break cue matching & MP3 frame syncword alignment
 *  9. XML entity decoding
 * 10. Real-time concurrent listener registration & stats serialization
 * 11. HTTP endpoints integration (including removed legacy routes -> 404)
 * 12. Stream proxy & redirect regression test (mocked origin)
 */

'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'splicecast-engine-test-'));
const testCfgFile = path.join(tmpDir, 'outputs.json');
fs.writeFileSync(testCfgFile, JSON.stringify({
  audience: {
    gender_aliases: {
      male: ['m', 'male'],
      female: ['f', 'female'],
      non_binary: ['nb', 'non-binary'],
    },
    source_domains: {
      my_app: ['myapp.example'],
    },
    source_aliases: {
      my_app: ['my_app', 'myapp'],
    },
    custom_fields: {
      segment: {
        aliases: ['seg'],
        multi: true,
        uppercase: true,
        allowed: ['A+', 'A', 'B', 'C'],
      },
      tier: {
        multi: false,
        lowercase: true,
        allowed: ['free', 'plus', 'premium'],
      },
    },
  },
  outputs: {
    'example-station': {
      name: 'Example Station',
      enabled: true,
      public_path: '/live/example-station',
      origin_url: 'https://origin.example.com/stream.mp3',
      vast_url: 'https://ads.example.com/vast?ip=[IP]&cb=[CB]',
      fallback_vast_url: 'https://fallback.example.com/vast',
      vast_routing_mode: 'cascade',
      vast_primary_weight: 70,
      vast_cascade_on_no_fill: true,
      vast_forward_params: ['age', 'gender', 'city', 'listenerId', 'seg=custom.segment'],
      break_trigger_cues: 'AdBreaks',
      preroll_enabled: true,
      preroll_vast_mode: 'main',
      preroll_vast_url: '',
      preroll_cooldown_enabled: true,
      preroll_cooldown_sec: 900,
    },
  },
}));

const TEST_ADMIN_TOKEN = 'test-admin-secret-token-12345';
process.env.SSAI_TEST_EXPORT = '1';
process.env.SSAI_CONFIG_FILE = testCfgFile;
process.env.SPLICECAST_ADMIN_TOKEN = TEST_ADMIN_TOKEN;
process.env.SPLICECAST_PRIVACY_IP_MODE = 'full';
const engine = require('../index.js');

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

(async () => {
  console.log('=== SpliceCast Engine Test Suite ===\n');

  try {
    // -----------------------------------------------------------------------
    // 1. SSRF & Outbound URL Validation
    // -----------------------------------------------------------------------
    console.log('--- 1. SSRF & Network Security Filter ---');

    test('isPublicIp blocks loopback, RFC1918, metadata, CGNAT, and IPv6 local', () => {
      assert.strictEqual(engine.isPublicIp('127.0.0.1'), false);
      assert.strictEqual(engine.isPublicIp('10.0.0.1'), false);
      assert.strictEqual(engine.isPublicIp('172.16.0.1'), false);
      assert.strictEqual(engine.isPublicIp('172.31.255.255'), false);
      assert.strictEqual(engine.isPublicIp('192.168.1.10'), false);
      assert.strictEqual(engine.isPublicIp('169.254.169.254'), false);
      assert.strictEqual(engine.isPublicIp('100.64.0.1'), false);
      assert.strictEqual(engine.isPublicIp('::1'), false);
      assert.strictEqual(engine.isPublicIp('fe80::1'), false);
      assert.strictEqual(engine.isPublicIp('fc00::1'), false);
      assert.strictEqual(engine.isPublicIp('1.1.1.1'), true);
      assert.strictEqual(engine.isPublicIp('198.51.100.32'), true);
    });

    await testAsync('validateOutboundUrl rejects unsafe URLs and allows public IP URLs', async () => {
      await assert.rejects(() => engine.validateOutboundUrl('http://127.0.0.1:9000/secret'), /private|reserved|rejected/i);
      await assert.rejects(() => engine.validateOutboundUrl('http://169.254.169.254/latest/meta-data/'), /private|reserved|rejected/i);
      await assert.rejects(() => engine.validateOutboundUrl('http://localhost/admin'), /rejected/i);
      await assert.rejects(() => engine.validateOutboundUrl('file:///etc/passwd'), /Protocol/i);
      await assert.rejects(() => engine.validateOutboundUrl('https://user:pass@1.1.1.1/vast'), /credentials/i);
      const ok = await engine.validateOutboundUrl('https://1.1.1.1/vast.xml');
      assert.strictEqual(ok.ip, '1.1.1.1');
    });

    // -----------------------------------------------------------------------
    // 2. Real Client IP Extraction
    // -----------------------------------------------------------------------
    console.log('\n--- 2. Real Client IP Extraction ---');

    test('getRealClientIp prioritizes CF-Connecting-IP, skips loopback, strips ::ffff:', () => {
      assert.strictEqual(
        engine.getRealClientIp({
          headers: {
            'cf-connecting-ip': '::ffff:203.0.113.88',
            'x-forwarded-for': '127.0.0.1, 10.0.0.1',
          },
          socket: { remoteAddress: '::ffff:127.0.0.1' },
        }),
        '203.0.113.88'
      );
      // With only loopback trusted, right-to-left XFF stops at the rightmost untrusted hop (172.68.1.1).
      assert.strictEqual(
        engine.getRealClientIp({
          headers: {
            'x-real-ip': '127.0.0.1',
            'x-forwarded-for': '198.51.100.22, 172.68.1.1',
          },
          socket: { remoteAddress: '127.0.0.1' },
        }),
        '172.68.1.1'
      );
    });

    // -----------------------------------------------------------------------
    // 3. Generic & Configurable Audience Context Normalizers
    // -----------------------------------------------------------------------
    console.log('\n--- 3. Open Configurable Audience Normalizers ---');

    test('normalizeAge, normalizeGender, normalizeInterests, custom fields & stable listenerId', () => {
      assert.strictEqual(engine.normalizeAge('21'), '21');
      assert.strictEqual(engine.normalizeAge(' 18-24 '), '18-24');
      assert.strictEqual(engine.normalizeAge('55+'), '55+');
      assert.strictEqual(engine.normalizeAge('adult'), '');

      assert.strictEqual(engine.normalizeGender('m'), 'male');
      assert.strictEqual(engine.normalizeGender('FEMALE'), 'female');
      assert.strictEqual(engine.normalizeGender('nb', { non_binary: ['nb'] }), 'non_binary');
      assert.strictEqual(engine.normalizeGender('ALL'), '');

      assert.strictEqual(engine.normalizeInterests(' music , comedy, MUSIC , news '), 'music,comedy,news');

      assert.strictEqual(
        engine.normalizeCustomFieldValue('a+, b, INVALID, a+, C', { multi: true, uppercase: true, allowed: ['A+', 'B', 'C'] }),
        'A+,B,C'
      );
      assert.strictEqual(
        engine.normalizeCustomFieldValue('PLUS,premium', { multi: false, lowercase: true, allowed: ['free', 'plus', 'premium'] }),
        'plus'
      );

      const id1 = engine.makeStableListenerId('198.51.100.32', 'VLC/3.0');
      const id2 = engine.makeStableListenerId('198.51.100.32', 'VLC/3.0');
      assert(id1.length === 24 && id1 === id1.toLowerCase());
      assert.strictEqual(id1, id2);
      assert.strictEqual(engine.makeStableListenerId('', ''), '');
    });

    test('extractListenerContext handles dual-mode Geo, custom source domains, custom fields, and ctx_* params', () => {
      const fakeGeo = () => ({ country: 'US', region: 'NY', city: 'New York', ll: [40.7, -74.0] });

      const ctx1 = engine.extractListenerContext({
        url: '/live/example-station?age=25-34&gender=nb&city=Boston&seg=a%2B,b,bad&tier=PREMIUM&ctx_plan=family&interests=music,comedy&listenerId=Listener-001',
        headers: {
          referer: 'https://listen.myapp.example/show/1',
          'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148',
          'cf-connecting-ip': '198.51.100.32',
        },
        socket: { remoteAddress: '127.0.0.1' },
      }, fakeGeo);

      assert.strictEqual(ctx1.age, '25-34');
      assert.strictEqual(ctx1.gender, 'non_binary');
      assert.strictEqual(ctx1.city, 'Boston');
      assert.strictEqual(ctx1.geoSource, 'param');
      assert.strictEqual(ctx1.custom.segment, 'A+,B');
      assert.strictEqual(ctx1.custom.tier, 'premium');
      assert.strictEqual(ctx1.custom.plan, 'family');
      assert.strictEqual(ctx1.interests, 'music,comedy');
      assert.strictEqual(ctx1.listenerId, 'listener-001');
      assert.strictEqual(ctx1.sourcePlatform, 'my_app');
      assert.strictEqual(ctx1.refererHost, 'listen.myapp.example');
      assert.strictEqual(ctx1.deviceType, 'mobile');

      const ctx2 = engine.extractListenerContext({
        url: '/live/example-station',
        headers: { 'user-agent': 'foobar2000/2.6' },
        socket: { remoteAddress: '198.51.100.32' },
      }, fakeGeo);

      assert.strictEqual(ctx2.city, 'New York');
      assert.strictEqual(ctx2.country, 'US');
      assert.strictEqual(ctx2.geoSource, 'geoip');
      assert.strictEqual(ctx2.sourcePlatform, 'dedicated_player');
      assert.strictEqual(ctx2.deviceType, 'desktop');
      assert(ctx2.listenerId.length === 24);
    });

    // -----------------------------------------------------------------------
    // 4. Opt-in VAST Query Parameter Forwarding
    // -----------------------------------------------------------------------
    console.log('\n--- 4. Opt-in VAST Query Forwarding ---');

    test('buildVastRequestUrl only appends configured forwardParams and encodes + and , cleanly', () => {
      const base = 'https://ads.example.com/vast?campaignId=cmp123&adType=audio';
      const ctx = {
        age: '55+',
        gender: 'female',
        city: 'New York',
        interests: 'music,comedy',
        custom: { segment: 'A+,B' },
        listenerId: 'listener-001',
        src: 'web-player',
        pageUrl: 'https://radio.example.com/live',
        genre: 'jazz',
        slot: '',
      };

      // Without forwardParams -> no extra params auto-appended
      const plain = engine.buildVastRequestUrl(base, ctx, null);
      assert.strictEqual(plain, base);

      // With explicit forwardParams (array and mapped key=source)
      const built = engine.buildVastRequestUrl(
        base,
        ctx,
        ['age', 'gender', 'city', 'interests', 'listenerId', 'src', 'PageUrl=pageUrl', 'genre', 'slot', 'seg=custom.segment']
      );
      const u = new URL(built);
      assert.strictEqual(u.searchParams.get('campaignId'), 'cmp123');
      assert.strictEqual(u.searchParams.get('age'), '55+');
      assert.strictEqual(u.searchParams.get('gender'), 'female');
      assert.strictEqual(u.searchParams.get('city'), 'New York');
      assert.strictEqual(u.searchParams.get('seg'), 'A+,B');
      assert.strictEqual(u.searchParams.get('interests'), 'music,comedy');
      assert.strictEqual(u.searchParams.get('listenerId'), 'listener-001');
      assert.strictEqual(u.searchParams.get('src'), 'web-player');
      assert.strictEqual(u.searchParams.get('PageUrl'), 'https://radio.example.com/live');
      assert.strictEqual(u.searchParams.get('genre'), 'jazz');
      assert.strictEqual(u.searchParams.has('slot'), false);
      assert(built.includes('seg=A%2B%2CB'), 'Expected encoded + and , in seg');
      assert(built.includes('age=55%2B'), 'Expected encoded + in age');
      assert(built.includes('interests=music%2Ccomedy'), 'Expected encoded , in interests');
    });

    // -----------------------------------------------------------------------
    // 5. IAB & Custom Macro Substitution
    // -----------------------------------------------------------------------
    console.log('\n--- 5. IAB & Custom Macro Substitution ---');

    test('resolveVastMacros substitutes standard IAB and [CUSTOM:key] macros cleanly', () => {
      const res = engine.resolveVastMacros(
        'https://thirdparty.example.com/vast?ip=[IP]&ua=[UA]&cb=[CB]&city=[CITY]&seg=[CUSTOM:segment]&tier=[tier]&lid=[LISTENER_ID]&src=[SOURCE]&dev=[DEVICE]',
        {
          clientIp: '198.51.100.3',
          userAgent: 'VLC/3.0',
          city: 'Boston',
          custom: { segment: 'A+,B', tier: 'plus' },
          listenerId: 'abc123',
          sourcePlatform: 'dedicated_player',
          deviceType: 'desktop',
        }
      );
      assert(res.includes('ip=198.51.100.3'));
      assert(res.includes('ua=VLC%2F3.0'));
      assert(res.includes('city=Boston'));
      assert(res.includes('seg=A%2B%2CB'));
      assert(res.includes('tier=plus'));
      assert(res.includes('lid=abc123'));
      assert(res.includes('src=dedicated_player'));
      assert(res.includes('dev=desktop'));
      assert(!res.includes('[CB]'));
    });

    // -----------------------------------------------------------------------
    // 6. Multi-VAST Routing & Pre-roll Isolation
    // -----------------------------------------------------------------------
    console.log('\n--- 6. Multi-VAST Selection & Pre-roll Isolation ---');

    test('selectVastUrlsForOutput supports cascade, primary_only, weighted split, and preroll isolation', () => {
      const cascadeCfg = {
        vast_url: 'https://primary/vast',
        fallback_vast_url: 'https://fallback/vast',
        vast_routing_mode: 'cascade',
      };
      const cas = engine.selectVastUrlsForOutput(cascadeCfg, 'example-station', 'url');
      assert.strictEqual(cas.primaryVastUrl, 'https://primary/vast');
      assert.strictEqual(cas.fallbackVastUrl, 'https://fallback/vast');
      assert.strictEqual(cas.cascadeOnNoFill, true);

      const primOnly = engine.selectVastUrlsForOutput({ ...cascadeCfg, vast_routing_mode: 'primary_only' }, 'example-station', 'url');
      assert.strictEqual(primOnly.primaryVastUrl, 'https://primary/vast');
      assert.strictEqual(primOnly.fallbackVastUrl, '');
      assert.strictEqual(primOnly.cascadeOnNoFill, false);

      // Weighted split statistical test (70/30 over 5000 trials)
      const weightedCfg = {
        vast_url: 'primary',
        fallback_vast_url: 'secondary',
        vast_routing_mode: 'weighted',
        vast_primary_weight: 70,
      };
      let primaryWins = 0;
      const trials = 5000;
      for (let i = 0; i < trials; i++) {
        if (engine.selectVastUrlsForOutput(weightedCfg, 'example-station', 'url').primaryVastUrl === 'primary') {
          primaryWins++;
        }
      }
      const ratio = primaryWins / trials;
      assert(ratio >= 0.66 && ratio <= 0.74, `Expected ~0.70 ratio, got ${ratio}`);

      // Pre-roll isolation: custom mode ignores main fallback
      const preCustom = engine.selectVastUrlsForOutput({
        vast_url: 'https://main/vast',
        fallback_vast_url: 'https://fallback/vast',
        preroll_enabled: true,
        preroll_vast_mode: 'custom',
        preroll_vast_url: 'https://preroll/vast',
      }, 'station_a', 'preroll');
      assert.strictEqual(preCustom.primaryVastUrl, 'https://preroll/vast');
      assert.strictEqual(preCustom.fallbackVastUrl, '');

      // Default pre-roll enabled is false unless explicitly configured
      assert.strictEqual(engine.getPrerollSettings('unconfigured', {}).enabled, false);
    });

    // -----------------------------------------------------------------------
    // 7. Cache Identity Normalization
    // -----------------------------------------------------------------------
    console.log('\n--- 7. Cache Identity Normalization ---');

    test('getAdMaterialCacheIdentity handles creative_id, static URLs, and signed URLs', () => {
      assert.strictEqual(
        engine.getAdMaterialCacheIdentity('https://cdn.example.com/ad.mp3?sig=123', 'cr_spot_01'),
        'creative:cr_spot_01'
      );
      assert(engine.getAdMaterialCacheIdentity('https://cdn.example.com/spot.mp3').startsWith('url:'));
      const sA = engine.getAdMaterialCacheIdentity('https://cdn.example.com/spot.mp3?token=a');
      const sB = engine.getAdMaterialCacheIdentity('https://cdn.example.com/spot.mp3?token=b');
      assert.notStrictEqual(sA, sB);
      assert(sA.startsWith('signed:') && sB.startsWith('signed:'));
    });

    // -----------------------------------------------------------------------
    // 8. Custom Break Cues & MP3 Frame Sync Alignment
    // -----------------------------------------------------------------------
    console.log('\n--- 8. Custom Break Cues & MP3 Sync Alignment ---');

    test('matchMetadataBreakCue supports default, ADBREAK_LENGTH, custom cues, and normal titles', () => {
      assert.strictEqual(engine.matchMetadataBreakCue('AdBreaks').isAdBreak, true);
      assert.strictEqual(engine.matchMetadataBreakCue('AdBreaks duration=45').durationFromMeta, 45);
      assert.strictEqual(engine.matchMetadataBreakCue('ADBREAK_LENGTH_30000').durationFromMeta, 30);

      const custom = engine.matchMetadataBreakCue('Break PROMO duration=20', 'Commercial,Promo,[AD]');
      assert.strictEqual(custom.isAdBreak, true);
      assert.strictEqual(custom.durationFromMeta, 20);
      assert.strictEqual(custom.matchedCue, 'Promo');

      assert.strictEqual(engine.matchMetadataBreakCue('Artist - Song Title', 'AdBreaks,Promo').isAdBreak, false);
    });

    test('findMp3SyncOffset locates valid MPEG syncword past leading garbage', () => {
      const buf = Buffer.from([0x12, 0x34, 0xFF, 0x00, 0xFF, 0xFB, 0x90, 0x00, 0xAA]);
      assert.strictEqual(engine.findMp3SyncOffset(buf), 4);
      assert.strictEqual(engine.findMp3SyncOffset(Buffer.from([0x01, 0x02, 0x03])), -1);
    });

    // -----------------------------------------------------------------------
    // 9. XML Entity Decoding
    // -----------------------------------------------------------------------
    console.log('\n--- 9. XML Entity Decoding ---');

    test('cdataText decodes XML entities like &amp; inside and outside CDATA', () => {
      assert.strictEqual(
        engine.cdataText('https://cdn.example.com/ad.mp3?a=1&amp;b=2'),
        'https://cdn.example.com/ad.mp3?a=1&b=2'
      );
      assert.strictEqual(
        engine.cdataText('<![CDATA[https://cdn.example.com/ad.mp3?a=1&b=2]]>'),
        'https://cdn.example.com/ad.mp3?a=1&b=2'
      );
    });

    // -----------------------------------------------------------------------
    // 10. Real-Time Concurrent Listener Tracking
    // -----------------------------------------------------------------------
    console.log('\n--- 10. Real-Time Concurrent Listener Tracking ---');

    test('registerActiveListener / unregisterActiveListener track & serialize live listeners', () => {
      const id1 = engine.registerActiveListener('example-station', {
        ip: '198.51.100.32',
        user_agent: 'Chrome/130',
        connected_at: new Date().toISOString(),
        connect_time_ms: Date.now() - 5000,
        city: 'Boston',
        country: 'US',
        custom_attrs: { segment: 'A+' },
        getBytes: () => 65536,
        getAds: () => 1,
      });
      assert.strictEqual(engine.getActiveListenersMap()['example-station'], 1);
      const clients = engine.getActiveClientsMap();
      assert.strictEqual(clients['example-station'][0].city, 'Boston');
      assert.strictEqual(clients['example-station'][0].custom_attrs.segment, 'A+');
      assert.strictEqual(clients['example-station'][0].bytes_sent, 65536);
      assert.strictEqual(clients['example-station'][0].ads_injected, 1);

      engine.unregisterActiveListener('example-station', id1);
      assert.strictEqual(engine.getActiveListenersMap()['example-station'], undefined);
    });

    // -----------------------------------------------------------------------
    // 11. HTTP Endpoints Integration
    // -----------------------------------------------------------------------
    console.log('\n--- 11. HTTP Endpoints Integration ---');

    function invokeServer(urlPath, options = {}) {
      return new Promise((resolve) => {
        const req = {
          url: urlPath,
          method: options.method || 'GET',
          headers: {
            host: 'localhost:9000',
            ...(options.auth !== false ? { authorization: `Bearer ${TEST_ADMIN_TOKEN}` } : {}),
            ...(options.headers || {}),
          },
          socket: { remoteAddress: options.remoteAddress || '127.0.0.1' },
        };
        let statusCode = 200;
        const headers = {};
        const chunks = [];
        const res = {
          headersSent: false,
          writableEnded: false,
          setHeader(k, v) { headers[k.toLowerCase()] = v; },
          writeHead(code, hdrs = {}) {
            statusCode = code;
            Object.assign(headers, hdrs);
            this.headersSent = true;
          },
          write(chunk) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
          },
          end(chunk) {
            if (chunk !== undefined && chunk !== null) this.write(chunk);
            this.writableEnded = true;
            resolve({ statusCode, headers, body: Buffer.concat(chunks).toString('utf8') });
          },
        };
        engine.server.emit('request', req, res);
      });
    }

    await testAsync('/health returns ok, service splicecast, version 1.0.1 & stats maps', async () => {
      const r = await invokeServer('/health');
      assert.strictEqual(r.statusCode, 200);
      const body = JSON.parse(r.body);
      assert.strictEqual(body.status, 'ok');
      assert.strictEqual(body.service, 'splicecast');
      assert.strictEqual(body.version, '1.0.1');
      assert.strictEqual(typeof body.total_active_listeners, 'number');
      assert(body.stats_by_output && typeof body.stats_by_output === 'object');
      assert(body.cache && typeof body.cache.ram_limit === 'number');
    });

    await testAsync('/outputs and /reload return configured outputs including vast_forward_params', async () => {
      const rel = await invokeServer('/reload', { method: 'POST' });
      assert.strictEqual(rel.statusCode, 200);
      const relJson = JSON.parse(rel.body);
      assert.strictEqual(relJson.status, 'ok');
      assert(relJson.outputs_count >= 1);

      const outRes = await invokeServer('/outputs');
      assert.strictEqual(outRes.statusCode, 200);
      const outJson = JSON.parse(outRes.body);
      assert(Array.isArray(outJson.outputs) && outJson.outputs.length >= 1);
      assert(Object.prototype.hasOwnProperty.call(outJson.outputs[0], 'break_trigger_cues'));
      assert(Object.prototype.hasOwnProperty.call(outJson.outputs[0], 'vast_routing_mode'));
      assert(Object.prototype.hasOwnProperty.call(outJson.outputs[0], 'vast_forward_params'));
      assert(Object.prototype.hasOwnProperty.call(outJson.outputs[0], 'active_listeners'));
    });

    await testAsync('/trigger_break and /decision require explicit station/output; legacy routes return 404', async () => {
      const tbMissing = await invokeServer('/trigger_break', { method: 'POST' });
      assert.strictEqual(tbMissing.statusCode, 400);

      const decMissing = await invokeServer('/decision');
      assert.strictEqual(decMissing.statusCode, 400);

      const tb = await invokeServer('/trigger_break?station=example-station&dur=15', { method: 'POST' });
      assert.strictEqual(tb.statusCode, 200);
      const tbJson = JSON.parse(tb.body);
      assert.strictEqual(tbJson.ok, true);
      assert.strictEqual(tbJson.break_seconds, 15);

      const legacyListen = await invokeServer('/listen/example-station/stream');
      assert.strictEqual(legacyListen.statusCode, 404);

      const legacyRadio = await invokeServer('/radio/8080/stream');
      assert.strictEqual(legacyRadio.statusCode, 404);

      const notFound = await invokeServer('/nonexistent-path');
      assert.strictEqual(notFound.statusCode, 404);
    });

    // -----------------------------------------------------------------------
    // 12. Stream Proxy & Redirect Regression Test (Mocked Origin)
    // -----------------------------------------------------------------------
    console.log('\n--- 12. Stream Proxy & Redirect Regression ---');

    await testAsync('Stream proxy forwards 200 OK audio, follows 302 redirect, and cleans up listener count', async () => {
      const { EventEmitter } = require('events');
      const dns = require('dns');
      const http = require('http');
      const https = require('https');
      const origDnsLookup = dns.promises.lookup;
      const origHttpReq = http.request;
      const origHttpsReq = https.request;

      // Stub DNS for offline/sandbox determinism while keeping SSRF checks active.
      dns.promises.lookup = async () => [{ address: '1.1.1.2', family: 4 }];

      const audioPayload = Buffer.from([0xFF, 0xFB, 0x90, 0x00, 0x11, 0x22, 0x33, 0x44]);
      const capturedOutboundHeaders = [];

      function makeMockRequest(statusCode, headers, bodyBuf, delayMs = 20) {
        return (opts, cb) => {
          if (opts && opts.headers) capturedOutboundHeaders.push(opts.headers);
          const reqObj = new EventEmitter();
          reqObj.setTimeout = () => {};
          reqObj.destroy = () => {};
          reqObj.end = () => {
            process.nextTick(() => {
              const resObj = new EventEmitter();
              resObj.statusCode = statusCode;
              resObj.headers = headers;
              resObj.resume = () => {};
              resObj.setTimeout = () => {};
              cb(resObj);
              if (bodyBuf) {
                setTimeout(() => {
                  resObj.emit('data', bodyBuf);
                }, delayMs);
              } else {
                process.nextTick(() => resObj.emit('end'));
              }
            });
          };
          return reqObj;
        };
      }

      https.request = (opts, cb) => {
        if (opts && opts.hostname === 'www.google-analytics.com') {
          const noopReq = new EventEmitter();
          noopReq.write = () => {};
          noopReq.end = () => {};
          return noopReq;
        }
        if (opts && opts.hostname === 'ads.example.com') {
          if (opts && opts.headers) capturedOutboundHeaders.push(opts.headers);
          const noFillXml = Buffer.from('<VAST version="4.3"><Ad><InLine><AdTitle>No Fill</AdTitle></InLine></Ad></VAST>');
          const reqObj = new EventEmitter();
          reqObj.setTimeout = () => {};
          reqObj.destroy = () => {};
          reqObj.end = () => {
            process.nextTick(() => {
              const resObj = new EventEmitter();
              resObj.statusCode = 200;
              resObj.headers = { 'content-type': 'application/xml' };
              resObj.setTimeout = () => {};
              cb(resObj);
              setTimeout(() => {
                resObj.emit('data', noFillXml);
                resObj.emit('end');
              }, 5);
            });
          };
          return reqObj;
        }
        return makeMockRequest(302, { location: 'http://stream.example.com/live' })(opts, cb);
      };
      http.request = makeMockRequest(200, { 'icy-br': '128' }, audioPayload, 40);

      try {
        await new Promise((resolve, reject) => {
          const clientReq = new EventEmitter();
          clientReq.url = '/live/example-station?age=25-34&city=Boston';
          clientReq.method = 'GET';
          clientReq.headers = { host: 'localhost:9000', 'user-agent': 'TestPlayer/1.0' };
          clientReq.socket = { remoteAddress: '198.51.100.32' };

          const clientRes = new EventEmitter();
          clientRes.headersSent = false;
          clientRes.writableEnded = false;
          clientRes.destroyed = false;
          let outStatus = 0;
          const outHeaders = {};
          const writtenChunks = [];

          clientRes.setHeader = (k, v) => { outHeaders[k.toLowerCase()] = v; };
          clientRes.writeHead = (code, hdrs = {}) => {
            outStatus = code;
            for (const [k, v] of Object.entries(hdrs)) {
              outHeaders[k.toLowerCase()] = v;
            }
            clientRes.headersSent = true;
          };
          clientRes.write = (chunk) => {
            writtenChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
            const total = Buffer.concat(writtenChunks);
            if (total.equals(audioPayload)) {
              try {
                assert.strictEqual(outStatus, 200);
                assert.strictEqual(outHeaders['access-control-allow-origin'], '*');
                assert.strictEqual(outHeaders['content-type'], 'audio/mpeg');
                assert.strictEqual(engine.getActiveListenersMap()['example-station'], 1);
                assert(capturedOutboundHeaders.length >= 2, 'Expected outbound origin headers to be captured');
                for (const hdrs of capturedOutboundHeaders) {
                  const lowerKeys = Object.keys(hdrs).map((k) => k.toLowerCase());
                  assert(!lowerKeys.includes('cf-connecting-ip'), 'Outbound request must NOT send CF-Connecting-IP');
                  assert.strictEqual(hdrs['X-Forwarded-For'], '198.51.100.32');
                }
                clientRes.emit('close');
                assert.strictEqual(engine.getActiveListenersMap()['example-station'], undefined);
                resolve();
              } catch (e) {
                reject(e);
              }
            }
          };
          clientRes.end = (chunk) => {
            if (chunk) writtenChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
            clientRes.writableEnded = true;
            reject(new Error('Stream ended unexpectedly: ' + Buffer.concat(writtenChunks).toString('utf8')));
          };

          engine.server.emit('request', clientReq, clientRes);
        });
      } finally {
        dns.promises.lookup = origDnsLookup;
        http.request = origHttpReq;
        https.request = origHttpsReq;
      }
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\n=== Engine Test Results: ${passed} Passed, ${failed} Failed ===`);
  if (failed > 0) process.exit(1);
})();
