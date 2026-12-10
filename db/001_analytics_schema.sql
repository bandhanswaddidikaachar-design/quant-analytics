-- QuantAnalytics PostgreSQL Schema (db/001_analytics_schema.sql)
-- Standalone isolated schema `quant_analytics` (ADR-031, zero cross-schema FKs).
-- Privacy-by-design: ZERO raw IP, cookie, email, phone, or PII columns.
-- Mirrors the runtime SQLite WAL contract in services/analytics-ingest/src/store.mjs.

CREATE SCHEMA IF NOT EXISTS quant_analytics;

CREATE TABLE IF NOT EXISTS quant_analytics.sites (
  id                   TEXT PRIMARY KEY,
  org_id               TEXT NOT NULL,
  name                 TEXT NOT NULL,
  domain               TEXT NOT NULL,
  umami_website_id     TEXT,
  allowed_origins_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  respect_dnt          BOOLEAN NOT NULL DEFAULT TRUE,
  respect_gpc          BOOLEAN NOT NULL DEFAULT TRUE,
  retention_days       INTEGER NOT NULL DEFAULT 90 CHECK (retention_days > 0 AND retention_days <= 730),
  status               TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PAUSED')),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_quant_analytics_sites_org
  ON quant_analytics.sites (org_id, status);

CREATE TABLE IF NOT EXISTS quant_analytics.daily_salts (
  salt_day   DATE PRIMARY KEY,
  salt_hex   TEXT NOT NULL,
  rotated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS quant_analytics.analytics_events (
  seq                  BIGSERIAL PRIMARY KEY,
  id                   TEXT NOT NULL UNIQUE,
  site_id              TEXT NOT NULL REFERENCES quant_analytics.sites(id),
  org_id               TEXT NOT NULL,
  event_id             TEXT,
  visitor_hash         TEXT NOT NULL,
  session_hash         TEXT NOT NULL,
  event_day            DATE NOT NULL,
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
  properties_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
  redacted_field_count INTEGER NOT NULL DEFAULT 0 CHECK (redacted_field_count >= 0),
  duration_ms          BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
  occurred_at_ms       BIGINT NOT NULL CHECK (occurred_at_ms > 0),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_quant_analytics_events_dedup
  ON quant_analytics.analytics_events (site_id, event_id)
  WHERE event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_quant_analytics_events_site_day
  ON quant_analytics.analytics_events (org_id, site_id, event_day, occurred_at_ms);

CREATE INDEX IF NOT EXISTS idx_quant_analytics_events_visitor
  ON quant_analytics.analytics_events (site_id, visitor_hash, occurred_at_ms);

CREATE TABLE IF NOT EXISTS quant_analytics.funnels (
  id         TEXT PRIMARY KEY,
  org_id     TEXT NOT NULL,
  site_id    TEXT NOT NULL REFERENCES quant_analytics.sites(id),
  name       TEXT NOT NULL,
  steps_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, site_id, name)
);

CREATE TABLE IF NOT EXISTS quant_analytics.opt_out_counters (
  site_id       TEXT NOT NULL REFERENCES quant_analytics.sites(id),
  event_day     DATE NOT NULL,
  signal        TEXT NOT NULL CHECK (signal IN ('DNT', 'GPC')),
  dropped_count BIGINT NOT NULL DEFAULT 0 CHECK (dropped_count >= 0),
  PRIMARY KEY (site_id, event_day, signal)
);
