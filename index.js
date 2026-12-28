'use strict';

// SpliceCast — Open-source Server-Side Audio Insertion (SSAI) Engine
// Supports ICY (Icecast/Shoutcast) inline splice + HLS/SGAI interstitials.

const { PORT, SPLICECAST_VERSION, TEST_EXPORT } = require('./src/config/env');
const { loadRuntimeConfig, getAudienceConfig, getPrerollSettings } = require('./src/config/runtime-config');
const { isPublicIp, validateOutboundUrl } = require('./src/security/ssrf');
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
const { getAdMaterialCacheIdentity, fetchAdToBuffer } = require('./src/audio/ad-cache');
const { aacDiagnostics } = require('./src/stream/diagnostics');
const { preRollCooldowns } = require('./src/stream/proxy');
const {
  sqliteTelemetry,
  registerActiveListener,
  unregisterActiveListener,
  getActiveListenersMap,
  getActiveClientsMap,
  getStatsByOutputMap,
} = require('./src/telemetry/stats');
const { createServer } = require('./src/http/server');

const server = createServer();

if (!TEST_EXPORT) {
  server.listen(PORT, () => {
    console.log(`SpliceCast v${SPLICECAST_VERSION} listening on http://0.0.0.0:${PORT}`);
    loadRuntimeConfig(true);
  });

  const gracefulShutdown = (signal) => {
    console.log(`🛑 Received ${signal}, flushing SQLite telemetry before exit...`);
    try { sqliteTelemetry.close(); } catch (_) {}
    process.exit(0);
  };
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
}

module.exports = {
  server,
  loadRuntimeConfig,
  getAudienceConfig,
  isPublicIp,
  validateOutboundUrl,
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
  fetchAdToBuffer,
  writeAudioWithMetaOut,
  writeMetadataBlock,
  flushIcyMetadataIfNeeded,
  streamProfiles,
  aacDiagnostics,
  sqliteTelemetry,
  preRollCooldowns,
};
