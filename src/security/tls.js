'use strict';

const fs = require('fs');
const https = require('https');

function loadCaBundle(caFilePath) {
  if (!caFilePath) return undefined;
  try {
    return fs.readFileSync(caFilePath);
  } catch (err) {
    throw new Error(`Failed to read SPLICECAST_TLS_CA_FILE (${caFilePath}): ${err.message}`);
  }
}

function isInsecureTlsEnabled() {
  return process.env.SPLICECAST_INSECURE_TLS === '1' || process.env.SSAI_INSECURE_TLS === '1';
}

function getTlsCaFile() {
  return (process.env.SPLICECAST_TLS_CA_FILE || '').trim();
}

function getTlsOptions(overrides = {}) {
  const insecure = isInsecureTlsEnabled();
  const caFile = getTlsCaFile();
  const ca = loadCaBundle(caFile);
  return {
    rejectUnauthorized: !insecure,
    minVersion: 'TLSv1.2',
    ...(ca ? { ca } : {}),
    ...overrides,
  };
}

function createHttpsAgent(agentOpts = {}) {
  const tlsOpts = getTlsOptions();
  return new https.Agent({
    keepAlive: true,
    maxSockets: Infinity,
    ...tlsOpts,
    ...agentOpts,
  });
}

function logTlsStartupWarnings() {
  if (isInsecureTlsEnabled()) {
    console.warn(
      '⚠️ [SECURITY WARNING] SPLICECAST_INSECURE_TLS=1 is enabled. Upstream TLS certificate verification is DISABLED.'
    );
  }
}

module.exports = {
  isInsecureTlsEnabled,
  getTlsCaFile,
  loadCaBundle,
  getTlsOptions,
  createHttpsAgent,
  logTlsStartupWarnings,
};
