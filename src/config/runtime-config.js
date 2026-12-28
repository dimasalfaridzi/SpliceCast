'use strict';

const fs = require('fs');
const {
  CONFIG_FILE,
  DEFAULT_PREROLL_COOLDOWN_SEC,
  MAX_PREROLL_COOLDOWN_SEC,
} = require('./env');

const CONFIG_STAT_INTERVAL_MS = 3000;
let runtimeConfigCache = {
  mtimeMs: -1,
  lastStatMs: 0,
  sourceFile: '',
  data: { outputs: {}, audience: {} },
};

function resetRuntimeConfigCache() {
  runtimeConfigCache.mtimeMs = -1;
  runtimeConfigCache.lastStatMs = 0;
}

function loadRuntimeConfig(force = false) {
  const now = Date.now();
  if (!force && runtimeConfigCache.lastStatMs > 0 && (now - runtimeConfigCache.lastStatMs) < CONFIG_STAT_INTERVAL_MS) {
    return runtimeConfigCache.data;
  }
  runtimeConfigCache.lastStatMs = now;
  try {
    // Persistent live config always wins; .example is only a bootstrap fallback.
    const exampleFile = `${CONFIG_FILE}.example`;
    const sourceFile = fs.existsSync(CONFIG_FILE) ? CONFIG_FILE : exampleFile;
    const stat = fs.statSync(sourceFile);
    if (force || stat.mtimeMs !== runtimeConfigCache.mtimeMs || sourceFile !== runtimeConfigCache.sourceFile) {
      const parsed = JSON.parse(fs.readFileSync(sourceFile, 'utf8'));
      if (!parsed || typeof parsed !== 'object' || !parsed.outputs || typeof parsed.outputs !== 'object') {
        throw new Error('Config must contain an outputs object');
      }
      runtimeConfigCache = { mtimeMs: stat.mtimeMs, lastStatMs: now, sourceFile, data: parsed };
      const sourceLabel = sourceFile === CONFIG_FILE ? 'live' : 'example bootstrap';
      console.log(`⚙️ Runtime config loaded (${sourceLabel}): ${Object.keys(parsed.outputs).length} output(s)`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') console.error('Runtime config load error:', err.message);
  }
  return runtimeConfigCache.data;
}

function getAudienceConfig() {
  const cfg = loadRuntimeConfig();
  const aud = cfg && cfg.audience && typeof cfg.audience === 'object' ? cfg.audience : {};
  return {
    gender_aliases: aud.gender_aliases && typeof aud.gender_aliases === 'object' && !Array.isArray(aud.gender_aliases)
      ? aud.gender_aliases
      : {},
    source_domains: aud.source_domains && typeof aud.source_domains === 'object' && !Array.isArray(aud.source_domains)
      ? aud.source_domains
      : {},
    source_aliases: aud.source_aliases && typeof aud.source_aliases === 'object' && !Array.isArray(aud.source_aliases)
      ? aud.source_aliases
      : {},
    custom_fields: aud.custom_fields && typeof aud.custom_fields === 'object' && !Array.isArray(aud.custom_fields)
      ? aud.custom_fields
      : {},
  };
}

function getOutputConfig(outputKey) {
  const cfg = loadRuntimeConfig();
  return cfg.outputs && cfg.outputs[outputKey] && cfg.outputs[outputKey].enabled !== false
    ? cfg.outputs[outputKey]
    : null;
}

function getPrerollSettings(outputKey, outputOverride = null) {
  const output = outputOverride || getOutputConfig(outputKey);

  let cooldownEnabled = DEFAULT_PREROLL_COOLDOWN_SEC > 0;
  let cooldownSec = DEFAULT_PREROLL_COOLDOWN_SEC;

  if (output) {
    const hasCooldownEnabled = Object.prototype.hasOwnProperty.call(output, 'preroll_cooldown_enabled');
    const hasCooldownSec =
      Object.prototype.hasOwnProperty.call(output, 'preroll_cooldown_sec') &&
      output.preroll_cooldown_sec !== '' &&
      output.preroll_cooldown_sec !== null &&
      output.preroll_cooldown_sec !== undefined;

    if (hasCooldownEnabled && output.preroll_cooldown_enabled === false) {
      cooldownEnabled = false;
      cooldownSec = 0;
    } else if (hasCooldownSec) {
      const parsedSec = Math.floor(Number(output.preroll_cooldown_sec));
      if (Number.isFinite(parsedSec) && parsedSec <= 0) {
        cooldownEnabled = false;
        cooldownSec = 0;
      } else if (Number.isFinite(parsedSec) && parsedSec > 0) {
        cooldownEnabled = true;
        cooldownSec = Math.min(MAX_PREROLL_COOLDOWN_SEC, parsedSec);
      }
    }

    const enabled = output.preroll_enabled === true;
    const mode = String(output.preroll_vast_mode || 'main').toLowerCase() === 'custom'
      ? 'custom'
      : 'main';

    return {
      enabled,
      mode,
      customVastUrl: output.preroll_vast_url ? String(output.preroll_vast_url) : '',
      cooldownEnabled,
      cooldownSec,
      cooldownMs: cooldownEnabled ? cooldownSec * 1000 : 0,
    };
  }

  return {
    enabled: false,
    mode: 'main',
    customVastUrl: '',
    cooldownEnabled,
    cooldownSec,
    cooldownMs: cooldownEnabled ? cooldownSec * 1000 : 0,
  };
}

function normalizePublicPath(value) {
  let pathname = String(value || '').trim();
  if (!pathname) return '';
  if (!pathname.startsWith('/')) pathname = `/${pathname}`;
  pathname = pathname.replace(/\/{2,}/g, '/');
  if (pathname.length > 1) pathname = pathname.replace(/\/+$/, '');
  return pathname;
}

function findOutputByPublicPath(requestPath) {
  const normalized = normalizePublicPath(requestPath);
  const cfg = loadRuntimeConfig();

  for (const [key, item] of Object.entries(cfg.outputs || {})) {
    if (!item || item.enabled === false) continue;
    const configuredPath = normalizePublicPath(item.public_path || `/live/${key}`);
    if (configuredPath && configuredPath === normalized) {
      return { key, item, publicPath: configuredPath };
    }
  }
  return null;
}

function resolveOriginUrl(outputKey) {
  const output = getOutputConfig(outputKey);
  return output && output.origin_url ? String(output.origin_url) : '';
}

module.exports = {
  resetRuntimeConfigCache,
  loadRuntimeConfig,
  getAudienceConfig,
  getOutputConfig,
  getPrerollSettings,
  normalizePublicPath,
  findOutputByPublicPath,
  resolveOriginUrl,
};
