'use strict';

const fs = require('fs');
const path = require('path');

let DatabaseSync = null;
let nodeSqliteLoadError = '';
try {
  ({ DatabaseSync } = require('node:sqlite'));
} catch (err) {
  nodeSqliteLoadError = err && err.message ? err.message : 'node:sqlite unavailable';
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  all_outputs INTEGER NOT NULL DEFAULT 0,
  permissions_json TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS user_outputs (
  user_id INTEGER NOT NULL,
  output_slug TEXT NOT NULL,
  PRIMARY KEY (user_id, output_slug),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  username TEXT NOT NULL,
  action TEXT NOT NULL,
  target_output TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at);

CREATE TABLE IF NOT EXISTS listener_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  station TEXT NOT NULL,
  mount_path TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  duration_sec INTEGER NOT NULL DEFAULT 0,
  bytes_sent INTEGER NOT NULL DEFAULT 0,
  ads_injected INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  listener_id TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  province TEXT NOT NULL DEFAULT '',
  country TEXT NOT NULL DEFAULT '',
  geo_source TEXT NOT NULL DEFAULT 'unknown',
  device_type TEXT NOT NULL DEFAULT 'unknown',
  source_platform TEXT NOT NULL DEFAULT 'unknown',
  referer_host TEXT NOT NULL DEFAULT '',
  age_group TEXT NOT NULL DEFAULT '',
  gender TEXT NOT NULL DEFAULT '',
  interests TEXT NOT NULL DEFAULT '',
  custom_attrs_json TEXT NOT NULL DEFAULT '{}',
  end_reason TEXT NOT NULL DEFAULT 'client_close'
);
CREATE INDEX IF NOT EXISTS idx_listener_sessions_station_ended ON listener_sessions (station, ended_at);
CREATE INDEX IF NOT EXISTS idx_listener_sessions_ended ON listener_sessions (ended_at);

CREATE TABLE IF NOT EXISTS ad_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  station TEXT NOT NULL,
  trigger_type TEXT NOT NULL DEFAULT 'url',
  outcome TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  creative_id TEXT NOT NULL DEFAULT '',
  duration_sec INTEGER NOT NULL DEFAULT 0,
  ad_url TEXT NOT NULL DEFAULT '',
  listener_ip TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ad_events_station_created ON ad_events (station, created_at);
CREATE INDEX IF NOT EXISTS idx_ad_events_created ON ad_events (created_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  key_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  first_attempt_ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hourly_stats (
  bucket_hour TEXT NOT NULL,
  station TEXT NOT NULL,
  sessions INTEGER NOT NULL DEFAULT 0,
  total_duration_sec INTEGER NOT NULL DEFAULT 0,
  total_bytes_sent INTEGER NOT NULL DEFAULT 0,
  ads_played INTEGER NOT NULL DEFAULT 0,
  ads_no_fill INTEGER NOT NULL DEFAULT 0,
  ads_skipped_cooldown INTEGER NOT NULL DEFAULT 0,
  ads_skipped_other INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, station)
);
`;

function toIsoTimestamp(value) {
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) return new Date(parsed).toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return new Date(value).toISOString();
  }
  return new Date().toISOString();
}

function toBucketHour(isoStr) {
  const ms = Date.parse(isoStr);
  const d = new Date(Number.isNaN(ms) ? Date.now() : ms);
  d.setUTCMinutes(0, 0, 0);
  return d.toISOString().slice(0, 13) + ':00:00Z';
}

function sanitizeStr(value, maxLen = 512) {
  if (value === null || value === undefined) return '';
  return String(value).slice(0, maxLen);
}

function sanitizeInt(value, min = 0) {
  const n = Math.floor(Number(value) || 0);
  return n < min ? min : n;
}

function serializeCustomAttrs(attrs) {
  if (!attrs || typeof attrs !== 'object' || Array.isArray(attrs)) return '{}';
  try {
    return JSON.stringify(attrs).slice(0, 2048);
  } catch (_) {
    return '{}';
  }
}

function createSqliteTelemetry(options = {}) {
  const dbPath = String(options.dbPath || '');
  const requestedEnabled = options.enabled !== false;
  const retentionDays = Math.max(1, sanitizeInt(options.retentionDays ?? 30, 1));
  const auditRetentionDays = Math.max(1, sanitizeInt(options.auditRetentionDays ?? 90, 1));
  const flushIntervalMs = Math.max(250, sanitizeInt(options.flushIntervalMs ?? 3000, 250));
  const maxQueueSize = Math.max(100, sanitizeInt(options.maxQueueSize ?? 5000, 100));

  let db = null;
  let active = false;
  let lastError = '';
  let lastFlushAt = null;
  let lastPruneAt = null;
  let flushedSessions = 0;
  let flushedAdEvents = 0;

  const sessionQueue = [];
  const adEventQueue = [];

  let stmts = null;
  let flushTimer = null;
  let pruneTimer = null;

  if (requestedEnabled && !DatabaseSync) {
    lastError = nodeSqliteLoadError || 'node:sqlite unavailable';
  } else if (requestedEnabled && dbPath) {
    try {
      const dir = path.dirname(dbPath);
      fs.mkdirSync(dir, { recursive: true });
      db = new DatabaseSync(dbPath);
      db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
      db.exec(SCHEMA_SQL);

      if (process.platform !== 'win32') {
        for (const p of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
          try {
            if (fs.existsSync(p)) fs.chmodSync(p, 0o660);
          } catch (_) {}
        }
      }

      stmts = {
        insertSession: db.prepare(`
          INSERT INTO listener_sessions (
            station, mount_path, started_at, ended_at, duration_sec, bytes_sent, ads_injected,
            ip, user_agent, listener_id, city, province, country, geo_source,
            device_type, source_platform, referer_host, age_group, gender, interests, custom_attrs_json, end_reason
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `),
        insertAdEvent: db.prepare(`
          INSERT INTO ad_events (
            created_at, station, trigger_type, outcome, provider, creative_id, duration_sec, ad_url, listener_ip, reason
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `),
        upsertHourlySession: db.prepare(`
          INSERT INTO hourly_stats (bucket_hour, station, sessions, total_duration_sec, total_bytes_sent)
          VALUES (?, ?, 1, ?, ?)
          ON CONFLICT(bucket_hour, station) DO UPDATE SET
            sessions = sessions + 1,
            total_duration_sec = total_duration_sec + excluded.total_duration_sec,
            total_bytes_sent = total_bytes_sent + excluded.total_bytes_sent
        `),
        upsertHourlyAd: db.prepare(`
          INSERT INTO hourly_stats (bucket_hour, station, ads_played, ads_no_fill, ads_skipped_cooldown, ads_skipped_other)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(bucket_hour, station) DO UPDATE SET
            ads_played = ads_played + excluded.ads_played,
            ads_no_fill = ads_no_fill + excluded.ads_no_fill,
            ads_skipped_cooldown = ads_skipped_cooldown + excluded.ads_skipped_cooldown,
            ads_skipped_other = ads_skipped_other + excluded.ads_skipped_other
        `),
        pruneSessions: db.prepare('DELETE FROM listener_sessions WHERE ended_at < ?'),
        pruneAdEvents: db.prepare('DELETE FROM ad_events WHERE created_at < ?'),
        pruneAuditLogs: db.prepare('DELETE FROM audit_logs WHERE created_at < ?'),
      };

      active = true;
    } catch (err) {
      lastError = err && err.message ? err.message : String(err);
      active = false;
      try { if (db) db.close(); } catch (_) {}
      db = null;
      stmts = null;
    }
  }

  function recordSession(session) {
    if (!active || !session || !session.station) return false;
    if (sessionQueue.length >= maxQueueSize) {
      sessionQueue.shift();
    }
    const endedAt = toIsoTimestamp(session.ended_at);
    const startedAt = toIsoTimestamp(session.started_at || endedAt);
    sessionQueue.push({
      station: sanitizeStr(session.station, 128),
      mount_path: sanitizeStr(session.mount_path, 256),
      started_at: startedAt,
      ended_at: endedAt,
      duration_sec: sanitizeInt(session.duration_sec, 0),
      bytes_sent: sanitizeInt(session.bytes_sent, 0),
      ads_injected: sanitizeInt(session.ads_injected, 0),
      ip: sanitizeStr(session.ip, 128),
      user_agent: sanitizeStr(session.user_agent, 1024),
      listener_id: sanitizeStr(session.listener_id, 256),
      city: sanitizeStr(session.city, 128),
      province: sanitizeStr(session.province, 128),
      country: sanitizeStr(session.country, 64),
      geo_source: sanitizeStr(session.geo_source || 'unknown', 64),
      device_type: sanitizeStr(session.device_type || 'unknown', 64),
      source_platform: sanitizeStr(session.source_platform || 'unknown', 64),
      referer_host: sanitizeStr(session.referer_host, 256),
      age_group: sanitizeStr(session.age_group, 64),
      gender: sanitizeStr(session.gender, 32),
      interests: sanitizeStr(session.interests, 512),
      custom_attrs_json: serializeCustomAttrs(session.custom_attrs),
      end_reason: sanitizeStr(session.end_reason || 'client_close', 128),
    });
    return true;
  }

  function recordAdEvent(ev) {
    if (!active || !ev || !ev.station || !ev.outcome) return false;
    if (adEventQueue.length >= maxQueueSize) {
      adEventQueue.shift();
    }
    adEventQueue.push({
      created_at: toIsoTimestamp(ev.created_at),
      station: sanitizeStr(ev.station, 128),
      trigger_type: sanitizeStr(ev.trigger_type || 'url', 32),
      outcome: sanitizeStr(ev.outcome, 64),
      provider: sanitizeStr(ev.provider, 32),
      creative_id: sanitizeStr(ev.creative_id, 128),
      duration_sec: sanitizeInt(ev.duration_sec, 0),
      ad_url: sanitizeStr(ev.ad_url, 1024),
      listener_ip: sanitizeStr(ev.listener_ip, 128),
      reason: sanitizeStr(ev.reason, 256),
    });
    return true;
  }

  function flush() {
    if (!active || !db || !stmts) {
      return { flushedSessions: 0, flushedAdEvents: 0 };
    }
    if (sessionQueue.length === 0 && adEventQueue.length === 0) {
      return { flushedSessions: 0, flushedAdEvents: 0 };
    }

    const sessionsBatch = sessionQueue.splice(0, sessionQueue.length);
    const adBatch = adEventQueue.splice(0, adEventQueue.length);

    try {
      db.exec('BEGIN IMMEDIATE');
      for (const s of sessionsBatch) {
        stmts.insertSession.run(
          s.station, s.mount_path, s.started_at, s.ended_at, s.duration_sec, s.bytes_sent, s.ads_injected,
          s.ip, s.user_agent, s.listener_id, s.city, s.province, s.country, s.geo_source,
          s.device_type, s.source_platform, s.referer_host, s.age_group, s.gender, s.interests, s.custom_attrs_json, s.end_reason
        );
        stmts.upsertHourlySession.run(toBucketHour(s.ended_at), s.station, s.duration_sec, s.bytes_sent);
      }

      for (const a of adBatch) {
        stmts.insertAdEvent.run(
          a.created_at, a.station, a.trigger_type, a.outcome, a.provider,
          a.creative_id, a.duration_sec, a.ad_url, a.listener_ip, a.reason
        );
        const isPlayed = a.outcome === 'played' ? 1 : 0;
        const isNoFill = a.outcome === 'no_fill' ? 1 : 0;
        const isCooldown = a.outcome === 'skipped_cooldown' ? 1 : 0;
        const isOther = (!isPlayed && !isNoFill && !isCooldown) ? 1 : 0;
        stmts.upsertHourlyAd.run(toBucketHour(a.created_at), a.station, isPlayed, isNoFill, isCooldown, isOther);
      }

      db.exec('COMMIT');
      flushedSessions += sessionsBatch.length;
      flushedAdEvents += adBatch.length;
      lastFlushAt = new Date().toISOString();
      lastError = '';
      return { flushedSessions: sessionsBatch.length, flushedAdEvents: adBatch.length };
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch (_) {}
      lastError = err && err.message ? err.message : String(err);
      return { flushedSessions: 0, flushedAdEvents: 0, error: lastError };
    }
  }

  function pruneOldLogs(nowMs = Date.now()) {
    if (!active || !db || !stmts) {
      return { deletedSessions: 0, deletedAdEvents: 0, deletedAuditLogs: 0 };
    }
    const rawCutoffIso = new Date(nowMs - retentionDays * 86400 * 1000).toISOString();
    const auditCutoffIso = new Date(nowMs - auditRetentionDays * 86400 * 1000).toISOString();

    try {
      const r1 = stmts.pruneSessions.run(rawCutoffIso);
      const r2 = stmts.pruneAdEvents.run(rawCutoffIso);
      const r3 = stmts.pruneAuditLogs.run(auditCutoffIso);
      lastPruneAt = new Date().toISOString();
      return {
        deletedSessions: Number(r1 && r1.changes ? r1.changes : 0),
        deletedAdEvents: Number(r2 && r2.changes ? r2.changes : 0),
        deletedAuditLogs: Number(r3 && r3.changes ? r3.changes : 0),
      };
    } catch (err) {
      lastError = err && err.message ? err.message : String(err);
      return { deletedSessions: 0, deletedAdEvents: 0, deletedAuditLogs: 0, error: lastError };
    }
  }

  function getStatus() {
    return {
      enabled: active,
      path: active ? dbPath : '',
      retention_days: retentionDays,
      queued_sessions: sessionQueue.length,
      queued_ad_events: adEventQueue.length,
      flushed_sessions: flushedSessions,
      flushed_ad_events: flushedAdEvents,
      last_flush_at: lastFlushAt,
      last_prune_at: lastPruneAt,
      last_error: lastError || null,
    };
  }

  function close() {
    if (flushTimer) {
      clearInterval(flushTimer);
      flushTimer = null;
    }
    if (pruneTimer) {
      clearInterval(pruneTimer);
      pruneTimer = null;
    }
    flush();
    if (db) {
      try { db.close(); } catch (_) {}
      db = null;
    }
    stmts = null;
    active = false;
  }

  if (active) {
    flushTimer = setInterval(() => {
      flush();
    }, flushIntervalMs);
    if (flushTimer.unref) flushTimer.unref();

    pruneOldLogs();
    pruneTimer = setInterval(() => {
      pruneOldLogs();
    }, 6 * 60 * 60 * 1000);
    if (pruneTimer.unref) pruneTimer.unref();
  }

  return {
    recordSession,
    recordAdEvent,
    flush,
    pruneOldLogs,
    getStatus,
    close,
    getDb: () => db,
  };
}

module.exports = {
  SCHEMA_SQL,
  toBucketHour,
  createSqliteTelemetry,
};
