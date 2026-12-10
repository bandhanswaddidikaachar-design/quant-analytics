# QuantAnalytics (`quant-analytics`)

Standalone privacy-first, cookieless website and application analytics service for Quantrinity, built on **Umami (MIT)** and a zero-dependency Node.js 24 ingestion and funnel gateway.

Built strictly outside `quant-platform` per **ADR-031**, licensed under **MIT**, and adhering to **ADR-029** (Umami MIT only — zero GoatCounter EUPL, zero third-party tracking cookies).

## Privacy-by-Design Guarantees (`services/analytics-ingest`)

1. **Zero Raw IP Addresses, Cookies, or PII Storage**:
   - `analytics-ingest` never sets or reads tracking cookies (`Set-Cookie` is never emitted; `Tk: N` is returned).
   - Neither SQLite nor PostgreSQL defines `ip`, `ip_address`, `email`, `phone`, or `cookie` columns.
   - Top-level PII/tracking keys (`email`, `phone`, `ip`, `ip_address`, `cookie`, etc.) in event payloads are rejected (`400 PII_FIELD_REJECTED`).
   - Nested `properties` and URL query parameters are recursively scanned and any email, phone, or IP keys/values are automatically redacted before persistence.
2. **Rotating Daily Salted Visitor Hashes**:
   - Computes `SHA-256(daily_salt + site_id + ip + ua)` strictly in memory using a per-UTC-day 256-bit cryptographic random salt (`daily_salts`).
   - Counts unique visitors accurately within a UTC day without enabling cross-day or cross-site tracking.
3. **DNT & GPC Opt-Out Enforcement**:
   - Honors `DNT: 1` and `Sec-GPC: 1` headers (and explicit opt-out signals) before any hashing or event persistence occurs, recording only an anonymous aggregate opt-out counter (`202 Accepted`, `dropped: true`).
4. **Multi-Site Org Isolation & Funnel Queries**:
   - Every site belongs to a specific `org_id` with optional `allowed_origins` validation on ingestion.
   - Dashboard KPIs, time-series, top pages, sources, UTM campaigns, custom events, and ordered multi-step funnel conversion queries strictly enforce `org_id` ownership (`403 ORG_ACCESS_DENIED` on cross-org access).

## Architecture & Files

- `REPO_MANIFEST.json` — Standalone repo contract (`analytics-ingest` on port `4340`, `quant_analytics` DB, Umami MIT upstream).
- `db/001_analytics_schema.sql` — Isolated PostgreSQL schema `quant_analytics` (zero cross-schema foreign keys, zero raw IP/PII columns).
- `infra/analytics-compose.yml` — Pinned permissive sidecar stack (`umami:postgresql-v2.15.1` MIT, `postgres:17.2-alpine`, `valkey:8.0.2-alpine`).
- `services/analytics-ingest/` — Zero-dependency Node.js 24 ESM + `node:sqlite` WAL ingestion & analytics API.

## Quickstart

```bash
# Run unit & integration suite (node --test)
npm test

# Start analytics-ingest server (default http://127.0.0.1:4340)
npm start
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `QUANT_ANALYTICS_PORT` | `4340` | HTTP server port |
| `QUANT_ANALYTICS_BIND` | `127.0.0.1` | Bind address |
| `QUANT_ANALYTICS_DB_PATH` | `./data/quant-analytics.sqlite` | SQLite WAL database path |
