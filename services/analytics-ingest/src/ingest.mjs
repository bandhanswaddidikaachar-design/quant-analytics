/**
 * Privacy-by-Design Event Ingestion for QuantAnalytics.
 *
 * Guarantees:
 *   - NEVER stores raw IP addresses, cookies, or PII fields
 *   - Rejects top-level PII/tracking keys & auto-redacts PII in nested properties/URLs
 *   - Computes rotating daily salted visitor hashes: SHA-256(daily_salt + site_id + ip + ua)
 *   - Respects DNT: 1 and Sec-GPC: 1 before hashing or persistence
 *   - Resolves org_id strictly server-side from site_id (rejects spoofed client org_id)
 */

import { randomUUID } from "node:crypto";
import {
  assertNoTopLevelPii,
  computeDailySessionHash,
  computeDailyVisitorHash,
  evaluateOptOut,
  extractReferrerDomain,
  getOrCreateDailySalt,
  sanitizePath,
  sanitizeProperties,
  scrubPiiString,
  toUtcDayString,
} from "./privacy.mjs";
import { getSiteById, validateSiteOrigin } from "./sites.mjs";

function ingestError(message, status, code) {
  return Object.assign(new Error(message), { status, code });
}

function cleanAttributionField(val) {
  if (typeof val !== "string" || !val.trim()) return "";
  const { value, redacted } = scrubPiiString(val.trim());
  return redacted ? "[REDACTED]" : value.slice(0, 128);
}

export function ingestEvent(db, payload, transport = {}) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw ingestError("Event payload must be a JSON object", 400, "INVALID_PAYLOAD");
  }

  const siteId = typeof payload.site_id === "string" ? payload.site_id.trim() : "";
  if (!siteId) {
    throw ingestError("site_id is required", 400, "MISSING_SITE_ID");
  }

  const site = getSiteById(db, siteId);
  if (!site) {
    throw ingestError(`Site '${siteId}' not found`, 404, "SITE_NOT_FOUND");
  }
  if (site.status !== "ACTIVE") {
    throw ingestError(`Site '${siteId}' is not active`, 403, "SITE_PAUSED");
  }

  // Never trust client-supplied org_id if it differs from server-side site ownership
  if (payload.org_id !== undefined && String(payload.org_id).trim() !== site.org_id) {
    throw ingestError("Client org_id does not match registered site org", 403, "ORG_SPOOF_REJECTED");
  }

  validateSiteOrigin(site, transport.origin);

  const occurredAtMs =
    typeof payload.occurred_at_ms === "number" && Number.isFinite(payload.occurred_at_ms)
      ? Math.trunc(payload.occurred_at_ms)
      : typeof payload.occurred_at === "string" && payload.occurred_at.trim()
        ? Date.parse(payload.occurred_at)
        : Date.now();

  if (!Number.isFinite(occurredAtMs) || occurredAtMs <= 0) {
    throw ingestError("Invalid occurred_at / occurred_at_ms timestamp", 400, "INVALID_TIMESTAMP");
  }

  const eventDay = toUtcDayString(occurredAtMs);

  // Honor DNT / Sec-GPC BEFORE any hashing or event persistence
  const optOut = evaluateOptOut({
    headers: transport.headers || {},
    body: payload,
    site,
  });

  if (optOut.optedOut) {
    db.prepare(
      `INSERT INTO opt_out_counters (site_id, event_day, signal, dropped_count)
       VALUES (?, ?, ?, 1)
       ON CONFLICT(site_id, event_day, signal)
       DO UPDATE SET dropped_count = opt_out_counters.dropped_count + 1`,
    ).run(site.id, eventDay, optOut.signal);

    return {
      status: 202,
      accepted: false,
      dropped: true,
      privacy_honored: true,
      signal: optOut.signal,
      reason: optOut.reason,
    };
  }

  // Reject explicit top-level PII / IP / cookie keys
  assertNoTopLevelPii(payload);

  const eventType = payload.event_type === "event" ? "event" : "pageview";
  if (payload.event_type !== undefined && payload.event_type !== "pageview" && payload.event_type !== "event") {
    throw ingestError("event_type must be 'pageview' or 'event'", 400, "INVALID_EVENT_TYPE");
  }

  const eventName =
    eventType === "event"
      ? typeof payload.event_name === "string" && payload.event_name.trim()
        ? payload.event_name.trim().slice(0, 128)
        : (() => {
            throw ingestError("event_name is required for custom events", 400, "MISSING_EVENT_NAME");
          })()
      : "pageview";

  const durationMs =
    payload.duration_ms === undefined
      ? 0
      : Number.isInteger(payload.duration_ms) && payload.duration_ms >= 0
        ? payload.duration_ms
        : (() => {
            throw ingestError("duration_ms must be a non-negative integer", 400, "INVALID_DURATION");
          })();

  const eventId =
    typeof payload.event_id === "string" && payload.event_id.trim() ? payload.event_id.trim() : null;

  if (eventId) {
    const dup = db
      .prepare(
        `SELECT id, site_id, org_id, event_type, event_name, path, event_day, visitor_hash, session_hash, redacted_field_count
         FROM analytics_events WHERE site_id = ? AND event_id = ?`,
      )
      .get(site.id, eventId);
    if (dup) {
      return {
        status: 200,
        accepted: true,
        deduplicated: true,
        redacted_keys: [],
        event: dup,
      };
    }
  }

  const pathSanitized = sanitizePath(payload.path ?? payload.url ?? "/");
  const propsSanitized = sanitizeProperties(payload.properties);
  const allRedactedKeys = [...pathSanitized.redactedKeys, ...propsSanitized.redactedKeys];
  const redactedFieldCount = allRedactedKeys.length;

  const referrerDomain = extractReferrerDomain(payload.referrer ?? payload.referrer_domain ?? "");

  // Rotating daily salted SHA-256 visitor hash; raw IP and UA remain strictly in memory only
  const dailySalt = getOrCreateDailySalt(db, eventDay);
  const ephemeralIp = String(transport.clientIp || "0.0.0.0");
  const ephemeralUa = String(transport.userAgent || "unknown");

  const visitorHash = computeDailyVisitorHash({
    dailySalt,
    siteId: site.id,
    ip: ephemeralIp,
    ua: ephemeralUa,
  });
  const sessionHash = computeDailySessionHash({
    dailySalt,
    siteId: site.id,
    ip: ephemeralIp,
    ua: ephemeralUa,
    occurredAtMs,
  });

  const id = `evt_${randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO analytics_events (
      id, site_id, org_id, event_id, visitor_hash, session_hash, event_day,
      event_type, event_name, path, referrer_domain,
      utm_source, utm_medium, utm_campaign, utm_term, utm_content, click_id,
      properties_json, redacted_field_count, duration_ms, occurred_at_ms, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    site.id,
    site.org_id,
    eventId,
    visitorHash,
    sessionHash,
    eventDay,
    eventType,
    eventName,
    pathSanitized.path,
    referrerDomain,
    cleanAttributionField(payload.utm_source),
    cleanAttributionField(payload.utm_medium),
    cleanAttributionField(payload.utm_campaign),
    cleanAttributionField(payload.utm_term),
    cleanAttributionField(payload.utm_content),
    cleanAttributionField(payload.click_id),
    JSON.stringify(propsSanitized.sanitized),
    redactedFieldCount,
    durationMs,
    occurredAtMs,
    nowIso,
  );

  return {
    status: 201,
    accepted: true,
    deduplicated: false,
    redacted_keys: allRedactedKeys,
    event: {
      id,
      site_id: site.id,
      org_id: site.org_id,
      event_type: eventType,
      event_name: eventName,
      path: pathSanitized.path,
      event_day: eventDay,
      visitor_hash: visitorHash,
      session_hash: sessionHash,
      redacted_field_count: redactedFieldCount,
    },
  };
}
