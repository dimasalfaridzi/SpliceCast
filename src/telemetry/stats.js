'use strict';

const {
  SQLITE_DB_FILE,
  SQLITE_TELEMETRY_ENABLED,
  SQLITE_RETENTION_DAYS,
  AUDIT_RETENTION_DAYS,
  SQLITE_FLUSH_MS,
} = require('../config/env');
const { loadRuntimeConfig } = require('../config/runtime-config');
const { createSqliteTelemetry } = require('./sqlite-telemetry');

const sqliteTelemetry = createSqliteTelemetry({
  dbPath: SQLITE_DB_FILE,
  enabled: SQLITE_TELEMETRY_ENABLED,
  retentionDays: SQLITE_RETENTION_DAYS,
  auditRetentionDays: AUDIT_RETENTION_DAYS,
  flushIntervalMs: SQLITE_FLUSH_MS,
});

const activeListenersByOutput = new Map(); // slug -> Map<connId, clientInfo>
const outputRuntimeStats = new Map();      // slug -> stats object

function getTotalActiveListeners() {
  let total = 0;
  for (const map of activeListenersByOutput.values()) {
    total += map.size;
  }
  return total;
}

function ensureOutputStats(station) {
  if (!station) return null;
  if (!outputRuntimeStats.has(station)) {
    outputRuntimeStats.set(station, {
      total_connections: 0,
      total_ads_injected: 0,
      total_vast_nofills: 0,
      total_bytes_sent: 0,
      last_ad_at: null,
      last_listener_at: null,
    });
  }
  return outputRuntimeStats.get(station);
}

function recordOutputConnect(station) {
  const st = ensureOutputStats(station);
  if (!st) return;
  st.total_connections += 1;
  st.last_listener_at = new Date().toISOString();
}

function recordOutputAdPlay(station) {
  const st = ensureOutputStats(station);
  if (!st) return;
  st.total_ads_injected += 1;
  st.last_ad_at = new Date().toISOString();
}

function recordOutputVastNoFill(station) {
  const st = ensureOutputStats(station);
  if (!st) return;
  st.total_vast_nofills += 1;
}

function recordOutputDisconnectBytes(station, bytesSent) {
  const st = ensureOutputStats(station);
  if (!st) return;
  const n = Number(bytesSent) || 0;
  if (n > 0) st.total_bytes_sent += n;
}

function registerActiveListener(station, clientInfo) {
  if (!station) return null;
  if (!activeListenersByOutput.has(station)) {
    activeListenersByOutput.set(station, new Map());
  }
  const connId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  activeListenersByOutput.get(station).set(connId, clientInfo);
  return connId;
}

function unregisterActiveListener(station, connId) {
  if (!station || !connId) return;
  const stMap = activeListenersByOutput.get(station);
  if (stMap) {
    stMap.delete(connId);
    if (stMap.size === 0) {
      activeListenersByOutput.delete(station);
    }
  }
}

function getActiveListenersMap() {
  const map = {};
  for (const [k, v] of activeListenersByOutput.entries()) {
    map[k] = v.size;
  }
  return map;
}

function getActiveClientsMap() {
  const map = {};
  for (const [k, v] of activeListenersByOutput.entries()) {
    map[k] = Array.from(v.entries()).map(([id, info]) => ({
      id,
      ip: info.ip || '',
      user_agent: info.user_agent || '',
      connected_at: info.connected_at,
      duration_seconds: Math.max(0, Math.round((Date.now() - info.connect_time_ms) / 1000)),
      bytes_sent: typeof info.getBytes === 'function' ? info.getBytes() : 0,
      ads_injected: typeof info.getAds === 'function' ? info.getAds() : 0,
      city: info.city || '',
      province: info.province || '',
      country: info.country || '',
      geo_source: info.geo_source || 'unknown',
      age_group: info.age_group || '',
      gender: info.gender || '',
      interests: info.interests || '',
      custom_attrs: info.custom_attrs && typeof info.custom_attrs === 'object' ? info.custom_attrs : {},
      listener_id: info.listener_id || '',
      source_platform: info.source_platform || 'unknown',
      referer_host: info.referer_host || '',
      device_type: info.device_type || 'unknown',
    }));
  }
  return map;
}

function getStatsByOutputMap() {
  const cfg = loadRuntimeConfig();
  const keys = new Set([
    ...Object.keys((cfg && cfg.outputs) || {}),
    ...outputRuntimeStats.keys(),
    ...activeListenersByOutput.keys(),
  ]);
  const out = {};
  for (const k of keys) {
    const st = outputRuntimeStats.get(k) || {
      total_connections: 0,
      total_ads_injected: 0,
      total_vast_nofills: 0,
      total_bytes_sent: 0,
      last_ad_at: null,
      last_listener_at: null,
    };
    const activeMap = activeListenersByOutput.get(k);
    let activeBytes = 0;
    if (activeMap) {
      for (const info of activeMap.values()) {
        if (typeof info.getBytes === 'function') activeBytes += info.getBytes();
      }
    }
    out[k] = {
      active_listeners: activeMap ? activeMap.size : 0,
      total_connections: st.total_connections,
      total_ads_injected: st.total_ads_injected,
      total_vast_nofills: st.total_vast_nofills,
      total_bytes_sent: st.total_bytes_sent + activeBytes,
      last_ad_at: st.last_ad_at,
      last_listener_at: st.last_listener_at,
    };
  }
  return out;
}

module.exports = {
  sqliteTelemetry,
  activeListenersByOutput,
  outputRuntimeStats,
  getTotalActiveListeners,
  recordOutputConnect,
  recordOutputAdPlay,
  recordOutputVastNoFill,
  recordOutputDisconnectBytes,
  registerActiveListener,
  unregisterActiveListener,
  getActiveListenersMap,
  getActiveClientsMap,
  getStatsByOutputMap,
};
