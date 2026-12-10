/**
 * SQLite WAL store (node:sqlite) for QuantAnalytics (ADR-011, ADR-029, ADR-031).
 *
 * Enforces:
 *   - PRAGMA journal_mode = WAL, synchronous = FULL, foreign_keys = ON
 *   - Zero raw IP, cookie, email, phone, or PII columns
 *   - Append-only immutability trigger on analytics_events updates
 */

import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS sites (
  id                   TEXT PRIMARY KEY,
  org_id               TEXT NOT NULL,
  name                 TEXT NOT NULL,
  domain               TEXT NOT NULL,
  umami_website_id     TEXT,
  allowed_origins_json TEXT NOT NULL DEFAULT '[]',
  respect_dnt          INTEGER NOT NULL DEFAULT 1 CHECK (respect_dnt IN (0, 1)),
  respect_gpc          INTEGER NOT NULL DEFAULT 1 CHECK (respect_gpc IN (0, 1)),
  retention_days       INTEGER NOT NULL DEFAULT 90 CHECK (typeof(retention_days) = 'integer' AND retention_days > 0 AND retention_days <= 730),
  status               TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PAUSED')),
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL,
  UNIQUE (org_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_sites_org
  ON sites (org_id, status);

CREATE TABLE IF NOT EXISTS daily_salts (
  salt_day   TEXT PRIMARY KEY,
  salt_hex   TEXT NOT NULL,
  rotated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analytics_events (
  seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
  id                   TEXT NOT NULL UNIQUE,
  site_id              TEXT NOT NULL REFERENCES sites(id),
  org_id               TEXT NOT NULL,
  event_id             TEXT,
  visitor_hash         TEXT NOT NULL,
  session_hash         TEXT NOT NULL,
  event_day            TEXT NOT NULL,
  event_type           TEXT NOT NULL CHECK (event_type IN ('pageview', 'event')),
  event_name           TEXT NOT NULL DEFAULT 'pageview',
  path                 TEXT NOT NULL,
  referrer_domain      TEXT NOT NULL DEFAULT '',
  utm_source           TEXT NOT NULL DEFAULT '',
  utm_medium           TEXT NOT NULL DEFAULT '',
  utm_campaign         TEXT NOT NULL DEFAULT '',
  utm_term             TEXT NOT NULL DEFAULT '',
  utm_content          TEXT NOT NULL DEFAULT '',
  click_id             TEXT NOT NULL DEFAULT '',
  properties_json      TEXT NOT NULL DEFAULT '{}',
  redacted_field_count INTEGER NOT NULL DEFAULT 0 CHECK (typeof(redacted_field_count) = 'integer' AND redacted_field_count >= 0),
  duration_ms          INTEGER NOT NULL DEFAULT 0 CHECK (typeof(duration_ms) = 'integer' AND duration_ms >= 0),
  occurred_at_ms       INTEGER NOT NULL CHECK (typeof(occurred_at_ms) = 'integer' AND occurred_at_ms > 0),
  created_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_analytics_events_dedup
  ON analytics_events (site_id, event_id)
  WHERE event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_analytics_events_site_day
  ON analytics_events (org_id, site_id, event_day, occurred_at_ms);

CREATE INDEX IF NOT EXISTS idx_analytics_events_visitor
  ON analytics_events (site_id, visitor_hash, occurred_at_ms, seq);

CREATE TRIGGER IF NOT EXISTS trg_analytics_events_immutable_update
BEFORE UPDATE ON analytics_events
BEGIN
  SELECT RAISE(ABORT, 'analytics_events is append-only');
END;

CREATE TABLE IF NOT EXISTS funnels (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL,
  site_id    TEXT NOT NULL REFERENCES sites(id),
  name       TEXT NOT NULL,
  steps_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (org_id, site_id, name)
);

CREATE TABLE IF NOT EXISTS opt_out_counters (
  site_id       TEXT NOT NULL REFERENCES sites(id),
  event_day     TEXT NOT NULL,
  signal        TEXT NOT NULL CHECK (signal IN ('DNT', 'GPC')),
  dropped_count INTEGER NOT NULL DEFAULT 0 CHECK (typeof(dropped_count) = 'integer' AND dropped_count >= 0),
  PRIMARY KEY (site_id, event_day, signal)
);
`;

export function openStore(dbPath = ":memory:") {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA);
  return db;
}
