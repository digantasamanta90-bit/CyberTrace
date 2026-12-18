import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { config } from "../config.js";

/**
 * Create an isolated SQLite scan cache instance backed by node:sqlite.
 */
export function createScanCache({
  dbPath = config.cacheDbPath,
  ttlHours = config.cacheTtlHours,
} = {}) {
  let db = null;

  function ensureDb() {
    if (!db) {
      return initCache();
    }
    return db;
  }

  function initCache() {
    if (db) {
      return db;
    }

    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }

    db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      db.exec("PRAGMA journal_mode = WAL;");
    }

    db.exec(`
      CREATE TABLE IF NOT EXISTS scan_cache (
        scan_id TEXT PRIMARY KEY,
        target_domain TEXT NOT NULL,
        scanned_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        exposure_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        total_nodes INTEGER NOT NULL,
        total_edges INTEGER NOT NULL,
        result_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_scan_cache_domain
        ON scan_cache (target_domain);
      CREATE INDEX IF NOT EXISTS idx_scan_cache_expires
        ON scan_cache (expires_at);
    `);

    return db;
  }

  function getCachedByDomain(domain) {
    const conn = ensureDb();
    const normalized = String(domain).trim().toLowerCase();
    const nowIso = new Date().toISOString();

    const row = conn
      .prepare(
        `SELECT result_json
         FROM scan_cache
         WHERE target_domain = ? AND expires_at > ?
         ORDER BY scanned_at DESC
         LIMIT 1`,
      )
      .get(normalized, nowIso);

    if (!row) {
      return null;
    }
    return JSON.parse(row.result_json);
  }

  function getScanById(scanId) {
    const conn = ensureDb();
    const nowIso = new Date().toISOString();

    const row = conn
      .prepare(
        `SELECT result_json
         FROM scan_cache
         WHERE scan_id = ? AND expires_at > ?
         LIMIT 1`,
      )
      .get(scanId, nowIso);

    if (!row) {
      return null;
    }
    return JSON.parse(row.result_json);
  }

  function saveScan(scanResult) {
    const conn = ensureDb();
    const nowMs = Date.now();
    const scannedAt = scanResult.scanned_at || new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttlHours * 3600 * 1000).toISOString();
    const summary = scanResult.summary ?? {};

    conn
      .prepare(
        `INSERT OR REPLACE INTO scan_cache (
          scan_id,
          target_domain,
          scanned_at,
          expires_at,
          exposure_score,
          risk_level,
          total_nodes,
          total_edges,
          result_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        scanResult.scan_id,
        String(scanResult.target_domain).trim().toLowerCase(),
        String(scannedAt),
        expiresAt,
        Number(summary.exposure_score ?? 0),
        String(summary.risk_level ?? "Low"),
        Number(summary.total_nodes ?? 0),
        Number(summary.total_edges ?? 0),
        JSON.stringify(scanResult),
      );
  }

  function listRecentScans(limit = 10) {
    const conn = ensureDb();
    const nowIso = new Date().toISOString();

    return conn
      .prepare(
        `SELECT
           scan_id,
           target_domain,
           scanned_at,
           exposure_score,
           risk_level,
           total_nodes,
           total_edges
         FROM scan_cache
         WHERE expires_at > ?
         ORDER BY scanned_at DESC
         LIMIT ?`,
      )
      .all(nowIso, Number(limit));
  }

  function clearExpiredScans() {
    const conn = ensureDb();
    const nowIso = new Date().toISOString();
    const info = conn
      .prepare("DELETE FROM scan_cache WHERE expires_at <= ?")
      .run(nowIso);
    return Number(info.changes ?? 0);
  }

  function closeCache() {
    if (db) {
      db.close();
      db = null;
    }
  }

  return {
    initCache,
    getCachedByDomain,
    getScanById,
    saveScan,
    listRecentScans,
    clearExpiredScans,
    closeCache,
  };
}

const defaultCache = createScanCache();

export const initCache = defaultCache.initCache;
export const getCachedByDomain = defaultCache.getCachedByDomain;
export const getScanById = defaultCache.getScanById;
export const saveScan = defaultCache.saveScan;
export const listRecentScans = defaultCache.listRecentScans;
export const clearExpiredScans = defaultCache.clearExpiredScans;
export const closeCache = defaultCache.closeCache;
