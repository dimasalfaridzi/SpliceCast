'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const ROOT_DIR = path.resolve(__dirname, '../..');

const APP_NAME = 'splicecast';
const SPLICECAST_VERSION = '1.0.0';
const METADATA_BREAK_KEY = 'AdBreaks';
const DEFAULT_BREAK_SEC = 30;
const MAX_BREAK_CAP_SEC = 60;

const TEST_EXPORT =
  process.env.SSAI_TEST_EXPORT === '1' ||
  process.env.SPLICECAST_TEST_EXPORT === '1';

const PORT = parseInt(process.env.PORT || '9000', 10);
const CONFIG_FILE = process.env.SSAI_CONFIG_FILE || path.join(ROOT_DIR, 'config', 'outputs.json');
const ALLOW_PRIVATE_NETWORKS = process.env.SSAI_ALLOW_PRIVATE === '1';

const SQLITE_DB_FILE = process.env.SSAI_SQLITE_FILE || path.join(path.dirname(CONFIG_FILE), 'ssai.sqlite');
const SQLITE_TELEMETRY_ENABLED = TEST_EXPORT
  ? (process.env.SSAI_SQLITE_ENABLED === '1' || Boolean(process.env.SSAI_SQLITE_FILE))
  : (process.env.SSAI_SQLITE_ENABLED !== '0');
const SQLITE_RETENTION_DAYS = parseInt(process.env.SSAI_TELEMETRY_RETENTION_DAYS || '30', 10);
const SQLITE_FLUSH_MS = parseInt(process.env.SSAI_SQLITE_FLUSH_MS || '3000', 10);

const MAX_PREROLL_COOLDOWN_SEC = 604800; // 7 days
const DEFAULT_PREROLL_COOLDOWN_SEC = Math.min(
  MAX_PREROLL_COOLDOWN_SEC,
  Math.max(0, parseInt(process.env.SSAI_PREROLL_COOLDOWN_SEC || '900', 10) || 0)
);
const PREROLL_COOLDOWN_MS = DEFAULT_PREROLL_COOLDOWN_SEC * 1000;

const STREAM_PROFILE_TTL_MS = parseInt(process.env.SSAI_PROFILE_TTL_MS || String(15 * 60 * 1000), 10);
const PREROLL_PROBE_WAIT_MS = parseInt(process.env.SSAI_PREROLL_PROBE_WAIT_MS || '2500', 10);
const ORIGIN_PREPARE_WINDOW_MS = parseInt(process.env.SSAI_ORIGIN_PREPARE_WINDOW_MS || '1500', 10);
const MAX_PREPARED_ORIGIN_MS = parseInt(process.env.SSAI_MAX_PREPARED_ORIGIN_MS || '800', 10);
const MAX_PREPARED_ORIGIN_BYTES = parseInt(process.env.SSAI_MAX_PREPARED_ORIGIN_BYTES || '65536', 10);
const ORIGIN_RECONNECT_MAX_MS = parseInt(process.env.SSAI_ORIGIN_RECONNECT_MAX_MS || '15000', 10);
const AD_CACHE_SCHEMA_VERSION = 'v2';

const ALLOW_AAC_PROFILE_MISMATCH = process.env.SSAI_ALLOW_AAC_PROFILE_MISMATCH === '1';
const ENABLE_VALIDATED_AAC_SILENCE = process.env.SSAI_ENABLE_VALIDATED_AAC_SILENCE === '1';
const SPLICE_DEBUG = process.env.SSAI_SPLICE_DEBUG === '1';
const SPLICE_HEX_DUMP = process.env.SSAI_SPLICE_HEX_DUMP === '1';

const BREAK_COOLDOWN_MS = parseInt(process.env.SSAI_BREAK_COOLDOWN_MS || '90000', 10);
const VAST_REQUEST_TIMEOUT_MS = parseInt(process.env.VAST_REQUEST_TIMEOUT_MS || '3000', 10);

const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const CACHE_DIR = path.resolve(process.env.SSAI_CACHE_DIR || path.join(ROOT_DIR, 'ad_cache'));

const LEGACY_GA4_MEASUREMENT_ID = process.env.GA4_MEASUREMENT_ID || '';
const LEGACY_GA4_API_SECRET = process.env.GA4_API_SECRET || '';

const HLS_ROOT = process.env.HLS_ROOT || path.join(ROOT_DIR, 'hls_out');
const HLS_SEG_TIME = parseInt(process.env.HLS_SEG_TIME || '4', 10);
const HLS_LIST_SIZE = parseInt(process.env.HLS_LIST_SIZE || '8', 10);
const SHADOW_TTL_MS = parseInt(process.env.SHADOW_TTL_MS || '60000', 10);
const ADASSET_ROOT = process.env.ADASSET_ROOT || path.join(ROOT_DIR, 'adasset_cache');

const serverStartedAt = new Date().toISOString();

// Shared keep-alive agents with unbounded sockets so concurrent origin streams
// and outbound VAST/beacon requests never queue behind Node's default pool.
const sharedHttpAgent = new http.Agent({ keepAlive: true, maxSockets: Infinity });
const sharedHttpsAgent = new https.Agent({ keepAlive: true, maxSockets: Infinity });
const originHttpAgent = new http.Agent({ keepAlive: false, maxSockets: Infinity });
const originHttpsAgent = new https.Agent({ keepAlive: false, maxSockets: Infinity, rejectUnauthorized: false });

// Mutable capabilities object so runtime fallback propagates cleanly across modules.
const ffmpegCapabilities = { useFdkAac: false };

if (!TEST_EXPORT) {
  try {
    const encoders = execSync('ffmpeg -encoders', { stdio: ['ignore', 'pipe', 'ignore'] }).toString();
    if (encoders.includes('libfdk_aac')) {
      ffmpegCapabilities.useFdkAac = true;
      console.log('🎙️ FFmpeg libfdk_aac encoder detected and available');
    } else {
      console.log('🎙️ FFmpeg native aac encoder selected');
    }
  } catch (_) {
    ffmpegCapabilities.useFdkAac = false;
  }
}

for (const dir of [CACHE_DIR, HLS_ROOT, ADASSET_ROOT]) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

module.exports = {
  ROOT_DIR,
  APP_NAME,
  SPLICECAST_VERSION,
  METADATA_BREAK_KEY,
  DEFAULT_BREAK_SEC,
  MAX_BREAK_CAP_SEC,
  TEST_EXPORT,
  PORT,
  CONFIG_FILE,
  ALLOW_PRIVATE_NETWORKS,
  SQLITE_DB_FILE,
  SQLITE_TELEMETRY_ENABLED,
  SQLITE_RETENTION_DAYS,
  SQLITE_FLUSH_MS,
  MAX_PREROLL_COOLDOWN_SEC,
  DEFAULT_PREROLL_COOLDOWN_SEC,
  PREROLL_COOLDOWN_MS,
  STREAM_PROFILE_TTL_MS,
  PREROLL_PROBE_WAIT_MS,
  ORIGIN_PREPARE_WINDOW_MS,
  MAX_PREPARED_ORIGIN_MS,
  MAX_PREPARED_ORIGIN_BYTES,
  ORIGIN_RECONNECT_MAX_MS,
  AD_CACHE_SCHEMA_VERSION,
  ALLOW_AAC_PROFILE_MISMATCH,
  ENABLE_VALIDATED_AAC_SILENCE,
  SPLICE_DEBUG,
  SPLICE_HEX_DUMP,
  BREAK_COOLDOWN_MS,
  VAST_REQUEST_TIMEOUT_MS,
  CACHE_TTL_MS,
  CACHE_DIR,
  LEGACY_GA4_MEASUREMENT_ID,
  LEGACY_GA4_API_SECRET,
  HLS_ROOT,
  HLS_SEG_TIME,
  HLS_LIST_SIZE,
  SHADOW_TTL_MS,
  ADASSET_ROOT,
  serverStartedAt,
  sharedHttpAgent,
  sharedHttpsAgent,
  originHttpAgent,
  originHttpsAgent,
  ffmpegCapabilities,
};
