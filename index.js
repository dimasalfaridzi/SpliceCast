'use strict';

// SpliceCast — Open-source Server-Side Audio Insertion (SSAI) Engine
// Supports ICY (Icecast/Shoutcast) inline splice + HLS/SGAI interstitials.

const {
  PORT,
  BIND_HOST,
  ADMIN_PORT,
  ADMIN_BIND_HOST,
  SPLICECAST_VERSION,
  TEST_EXPORT,
} = require('./src/config/env');
const { loadRuntimeConfig, getAudienceConfig, getPrerollSettings } = require('./src/config/runtime-config');
const { logTlsStartupWarnings, getTlsOptions } = require('./src/security/tls');
const { logAdminAuthStartupWarnings, authorizeAdminRequest } = require('./src/security/admin-auth');
const { isPublicIp, validateOutboundUrl, createPinnedLookup, fetchUrl } = require('./src/security/ssrf');
const {
  normalizeIp,
  isLoopbackIp,
  isTrustedProxy,
  resolveClientIp,
  resolvePublicBaseUrl,
  parseTrustedProxies,
} = require('./src/security/proxy-trust');
const { formatIpForStorage, formatUaForStorage, sanitizeUrlForDisplay } = require('./src/security/privacy');
const { getRealClientIp, getGeoFromIp } = require('./src/context/geo');
const {
  normalizeAge,
  normalizeGender,
  normalizeCsvList,
  normalizeInterests,
  normalizeCustomFieldValue,
  extractCustomAudienceFields,
  makeStableListenerId,
  extractRefererHost,
  matchHostToCanonicalSource,
  normalizeSourceContext,
  normalizeDeviceContext,
  extractListenerContext,
} = require('./src/context/listener-context');
const { decodeXmlEntities, cdataText } = require('./src/vast/xml');
const { resolveVastMacros, parseForwardParamsSpec, buildVastRequestUrl } = require('./src/vast/macros');
const { selectVastUrlsForOutput } = require('./src/vast/router');
const { matchMetadataBreakCue, writeAudioWithMetaOut, writeMetadataBlock, flushIcyMetadataIfNeeded } = require('./src/stream/icy');
const { findMp3SyncOffset } = require('./src/audio/mp3');
const {
  ADTS_SAMPLE_RATES,
  parseAdtsHeader,
  buildAdtsHeader,
  AdtsParser,
  parseAllAdtsFrames,
  parseAllAdtsFramesDetailed,
  validatePreparedAacFrames,
} = require('./src/audio/adts');
const {
  streamProfiles,
  buildStreamCodecProfile,
  mergeAdtsIntoProfile,
  computeAacFrameDurationMs,
  getCachedStreamProfile,
} = require('./src/audio/profile');
const { generateValidatedEncodedAacSilence } = require('./src/audio/ffmpeg');
const { createSemaphore, killAllChildProcesses } = require('./src/audio/concurrency');
const { getAdMaterialCacheIdentity, fetchAdToBuffer, pruneDiskCache } = require('./src/audio/ad-cache');
const { aacDiagnostics } = require('./src/stream/diagnostics');
const { preRollCooldowns } = require('./src/stream/proxy');
const {
  computeHlsSessionId,
  timingSafeSidEqual,
  handleHls,
  handleSgaiAssetList,
  handleAdAsset,
} = require('./src/hls/sgai');
const { isValidSlug, isValidMount, resolveSafeChildPath } = require('./src/hls/pipeline');
const {
  sqliteTelemetry,
  registerActiveListener,
  unregisterActiveListener,
  getActiveListenersMap,
  getActiveClientsMap,
  getStatsByOutputMap,
} = require('./src/telemetry/stats');
const { createServer, createAdminServer } = require('./src/http/server');

const separateAdmin = ADMIN_PORT > 0;
const server = createServer({ separateAdmin });
const adminServer = separateAdmin ? createAdminServer(server) : null;

if (!TEST_EXPORT) {
  logTlsStartupWarnings();
  logAdminAuthStartupWarnings();

  server.listen(PORT, BIND_HOST, () => {
    console.log(`SpliceCast v${SPLICECAST_VERSION} listening on http://${BIND_HOST}:${PORT}${separateAdmin ? ' (public only)' : ''}`);
    loadRuntimeConfig(true);
  });

  if (adminServer) {
    adminServer.listen(ADMIN_PORT, ADMIN_BIND_HOST, () => {
      console.log(`SpliceCast Admin API listening on http://${ADMIN_BIND_HOST}:${ADMIN_PORT}`);
    });
  }

  const gracefulShutdown = (signal) => {
    console.log(`🛑 Received ${signal}, stopping child processes and flushing SQLite telemetry...`);
    try { killAllChildProcesses('SIGTERM'); } catch (_) {}
    try { sqliteTelemetry.close(); } catch (_) {}
    process.exit(0);
  };
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
}

module.exports = {
  server,
  adminServer,
  loadRuntimeConfig,
  getAudienceConfig,
  getTlsOptions,
  authorizeAdminRequest,
  isPublicIp,
  validateOutboundUrl,
  createPinnedLookup,
  fetchUrl,
  normalizeIp,
  isLoopbackIp,
  isTrustedProxy,
  parseTrustedProxies,
  resolveClientIp,
  resolvePublicBaseUrl,
  formatIpForStorage,
  formatUaForStorage,
  sanitizeUrlForDisplay,
  getRealClientIp,
  extractRefererHost,
  matchHostToCanonicalSource,
  normalizeSourceContext,
  normalizeDeviceContext,
  normalizeAge,
  normalizeGender,
  normalizeCsvList,
  normalizeInterests,
  normalizeCustomFieldValue,
  extractCustomAudienceFields,
  makeStableListenerId,
  extractListenerContext,
  resolveVastMacros,
  parseForwardParamsSpec,
  buildVastRequestUrl,
  selectVastUrlsForOutput,
  getPrerollSettings,
  getGeoFromIp,
  matchMetadataBreakCue,
  findMp3SyncOffset,
  getAdMaterialCacheIdentity,
  decodeXmlEntities,
  cdataText,
  registerActiveListener,
  unregisterActiveListener,
  getActiveListenersMap,
  getActiveClientsMap,
  getStatsByOutputMap,
  ADTS_SAMPLE_RATES,
  parseAdtsHeader,
  buildAdtsHeader,
  AdtsParser,
  parseAllAdtsFrames,
  parseAllAdtsFramesDetailed,
  buildStreamCodecProfile,
  mergeAdtsIntoProfile,
  computeAacFrameDurationMs,
  getCachedStreamProfile,
  validatePreparedAacFrames,
  generateValidatedEncodedAacSilence,
  createSemaphore,
  fetchAdToBuffer,
  pruneDiskCache,
  computeHlsSessionId,
  timingSafeSidEqual,
  isValidSlug,
  isValidMount,
  resolveSafeChildPath,
  handleHls,
  handleSgaiAssetList,
  handleAdAsset,
  writeAudioWithMetaOut,
  writeMetadataBlock,
  flushIcyMetadataIfNeeded,
  streamProfiles,
  aacDiagnostics,
  sqliteTelemetry,
  preRollCooldowns,
};
