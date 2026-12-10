/**
 * Privacy-by-Design Engine for QuantAnalytics:
 *   - Rejects top-level PII/tracking keys (email, phone, ip, cookie, etc.)
 *   - Recursively auto-redacts email, phone, IP, and cookie keys/values in properties and URLs
 *   - Computes rotating daily salted visitor hashes: SHA-256(daily_salt + site_id + ip + ua)
 *   - Evaluates DNT (Do Not Track) and Sec-GPC (Global Privacy Control) opt-out headers
 */

import { createHash, randomBytes } from "node:crypto";

export const TOP_LEVEL_PII_KEYS = new Set([
  "email",
  "email_address",
  "user_email",
  "phone",
  "phone_number",
  "mobile",
  "tel",
  "telephone",
  "ip",
  "ip_address",
  "client_ip",
  "remote_addr",
  "raw_ip",
  "x_forwarded_for",
  "cookie",
  "cookies",
  "session_cookie",
  "ssn",
  "aadhaar",
  "pan",
  "password",
  "passwd",
  "credit_card",
  "card_number",
]);

const PII_KEY_REGEX =
  /^(e[-_]?mail|email[-_]?address|user[-_]?email|phone|phone[-_]?number|mobile|tel|telephone|ip|ip[-_]?address|client[-_]?ip|remote[-_]?addr|raw[-_]?ip|x[-_]?forwarded[-_]?for|cookie|cookies|session[-_]?cookie|ssn|aadhaar|pan|password|passwd|secret|token|auth|authorization|credit[-_]?card|card[-_]?number|full[-_]?name|first[-_]?name|last[-_]?name|street[-_]?address)$/i;

const EMAIL_VALUE_REGEX = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const IPV4_VALUE_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const IPV6_VALUE_REGEX = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi;
const PHONE_VALUE_REGEX = /(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)/g;

export function createPrivacyError(message, status = 400, code = "PII_FIELD_REJECTED") {
  return Object.assign(new Error(message), { status, code });
}

export function assertNoTopLevelPii(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw createPrivacyError("Event payload must be a JSON object", 400, "INVALID_PAYLOAD");
  }
  const found = [];
  for (const key of Object.keys(payload)) {
    if (TOP_LEVEL_PII_KEYS.has(key.toLowerCase())) {
      found.push(key);
    }
  }
  if (found.length > 0) {
    throw createPrivacyError(
      `Forbidden top-level PII/tracking field(s) rejected: ${found.join(", ")}`,
      400,
      "PII_FIELD_REJECTED",
    );
  }
}

export function scrubPiiString(value) {
  if (typeof value !== "string") return { value, redacted: false };
  let scrubbed = value;
  let redacted = false;

  const replacePattern = (regex) => {
    regex.lastIndex = 0;
    if (regex.test(scrubbed)) {
      redacted = true;
      regex.lastIndex = 0;
      scrubbed = scrubbed.replace(regex, "[REDACTED]");
    }
  };

  replacePattern(EMAIL_VALUE_REGEX);
  replacePattern(IPV4_VALUE_REGEX);
  replacePattern(IPV6_VALUE_REGEX);
  replacePattern(PHONE_VALUE_REGEX);

  return { value: scrubbed, redacted };
}

export function sanitizeProperties(rawProps) {
  if (rawProps === undefined || rawProps === null) {
    return { sanitized: {}, redactedKeys: [], redactedCount: 0 };
  }
  if (typeof rawProps !== "object" || Array.isArray(rawProps)) {
    throw createPrivacyError("Event properties must be a plain object", 400, "INVALID_PROPERTIES");
  }

  const redactedKeys = [];

  function walk(node, pathPrefix) {
    if (node === null || node === undefined) return node;
    if (typeof node === "string") {
      const { value, redacted } = scrubPiiString(node);
      if (redacted && pathPrefix) redactedKeys.push(pathPrefix);
      return value;
    }
    if (typeof node === "number" || typeof node === "boolean") {
      return node;
    }
    if (Array.isArray(node)) {
      return node.map((item, idx) => walk(item, `${pathPrefix}[${idx}]`));
    }
    if (typeof node === "object") {
      const clean = {};
      for (const [k, v] of Object.entries(node)) {
        const keyPath = pathPrefix ? `${pathPrefix}.${k}` : k;
        if (PII_KEY_REGEX.test(k)) {
          redactedKeys.push(keyPath);
          continue;
        }
        clean[k] = walk(v, keyPath);
      }
      return clean;
    }
    return undefined;
  }

  const sanitized = walk(rawProps, "");
  return {
    sanitized,
    redactedKeys,
    redactedCount: redactedKeys.length,
  };
}

export function sanitizePath(rawPath) {
  const input = typeof rawPath === "string" && rawPath.trim() ? rawPath.trim() : "/";
  let parsed;
  try {
    parsed = new URL(input, "https://analytics.local");
  } catch {
    const scrubbed = scrubPiiString(input);
    return {
      path: scrubbed.value.startsWith("/") ? scrubbed.value : `/${scrubbed.value}`,
      redactedKeys: scrubbed.redacted ? ["path"] : [],
    };
  }

  const redactedKeys = [];
  const cleanParams = new URLSearchParams();

  for (const [k, v] of parsed.searchParams.entries()) {
    if (PII_KEY_REGEX.test(k)) {
      redactedKeys.push(`query.${k}`);
      continue;
    }
    const scrubbedVal = scrubPiiString(v);
    if (scrubbedVal.redacted) {
      redactedKeys.push(`query.${k}`);
      continue;
    }
    cleanParams.append(k, scrubbedVal.value);
  }

  const pathScrubbed = scrubPiiString(parsed.pathname || "/");
  if (pathScrubbed.redacted) {
    redactedKeys.push("path");
  }

  const qs = cleanParams.toString();
  return {
    path: qs ? `${pathScrubbed.value}?${qs}` : pathScrubbed.value,
    redactedKeys,
  };
}

export function extractReferrerDomain(referrer) {
  if (typeof referrer !== "string" || !referrer.trim()) return "";
  const trimmed = referrer.trim();
  try {
    const u = trimmed.includes("://") ? new URL(trimmed) : new URL(`https://${trimmed}`);
    return (u.hostname || "").toLowerCase().slice(0, 255);
  } catch {
    return "";
  }
}

export function evaluateOptOut({ headers = {}, body = {}, site = null } = {}) {
  const respectGpc = site ? site.respect_gpc !== 0 && site.respect_gpc !== false : true;
  const respectDnt = site ? site.respect_dnt !== 0 && site.respect_dnt !== false : true;

  const secGpcHeader = String(headers["sec-gpc"] ?? headers["Sec-GPC"] ?? "").trim();
  const dntHeader = String(headers["dnt"] ?? headers["DNT"] ?? "").trim();

  if (respectGpc && (secGpcHeader === "1" || body?.gpc === true || body?.gpc === "1")) {
    return { optedOut: true, signal: "GPC", reason: "OPT_OUT_GPC" };
  }
  if (respectDnt && (dntHeader === "1" || body?.dnt === true || body?.dnt === "1")) {
    return { optedOut: true, signal: "DNT", reason: "OPT_OUT_DNT" };
  }
  return { optedOut: false, signal: null, reason: null };
}

export function toUtcDayString(occurredAtMs) {
  return new Date(occurredAtMs).toISOString().slice(0, 10);
}

export function getOrCreateDailySalt(db, dayStr) {
  const existing = db.prepare("SELECT salt_hex FROM daily_salts WHERE salt_day = ?").get(dayStr);
  if (existing) {
    return existing.salt_hex;
  }
  const saltHex = randomBytes(32).toString("hex");
  const nowIso = new Date().toISOString();
  db.prepare(
    "INSERT INTO daily_salts (salt_day, salt_hex, rotated_at) VALUES (?, ?, ?) ON CONFLICT(salt_day) DO NOTHING",
  ).run(dayStr, saltHex, nowIso);
  const row = db.prepare("SELECT salt_hex FROM daily_salts WHERE salt_day = ?").get(dayStr);
  return row.salt_hex;
}

export function rotateDailySalt(db, dayStr) {
  const saltHex = randomBytes(32).toString("hex");
  const nowIso = new Date().toISOString();
  db.prepare(
    `INSERT INTO daily_salts (salt_day, salt_hex, rotated_at) VALUES (?, ?, ?)
     ON CONFLICT(salt_day) DO UPDATE SET salt_hex = excluded.salt_hex, rotated_at = excluded.rotated_at`,
  ).run(dayStr, saltHex, nowIso);
  return saltHex;
}

export function pruneExpiredSalts(db, retainFromDayStr) {
  const result = db.prepare("DELETE FROM daily_salts WHERE salt_day < ?").run(retainFromDayStr);
  return Number(result.changes || 0);
}

/**
 * Computes rotating daily salted visitor hash:
 *   SHA-256(daily_salt + site_id + ip + ua)
 * Inputs `ip` and `ua` are processed strictly in memory and never persisted.
 */
export function computeDailyVisitorHash({ dailySalt, siteId, ip = "0.0.0.0", ua = "unknown" }) {
  return createHash("sha256")
    .update(`${dailySalt}${siteId}${ip}${ua}`)
    .digest("hex");
}

/**
 * Computes a cookieless 30-minute session bucket hash from the rotating daily salt.
 */
export function computeDailySessionHash({
  dailySalt,
  siteId,
  ip = "0.0.0.0",
  ua = "unknown",
  occurredAtMs,
}) {
  const bucket30m = Math.floor(occurredAtMs / (30 * 60 * 1000));
  return createHash("sha256")
    .update(`${dailySalt}${siteId}${ip}${ua}session${bucket30m}`)
    .digest("hex");
}
