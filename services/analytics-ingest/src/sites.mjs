/**
 * Multi-site org-isolated registry for QuantAnalytics.
 */

import { randomUUID } from "node:crypto";

function siteError(message, status, code) {
  return Object.assign(new Error(message), { status, code });
}

function formatSite(row) {
  if (!row) return null;
  return {
    id: row.id,
    org_id: row.org_id,
    name: row.name,
    domain: row.domain,
    umami_website_id: row.umami_website_id || null,
    allowed_origins: JSON.parse(row.allowed_origins_json || "[]"),
    respect_dnt: row.respect_dnt === 1,
    respect_gpc: row.respect_gpc === 1,
    retention_days: row.retention_days,
    status: row.status,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export function createSite(db, input) {
  const orgId = typeof input?.org_id === "string" ? input.org_id.trim() : "";
  const name = typeof input?.name === "string" ? input.name.trim() : "";
  const domain = typeof input?.domain === "string" ? input.domain.trim().toLowerCase() : "";

  if (!orgId) throw siteError("org_id is required", 400, "MISSING_ORG_ID");
  if (!name) throw siteError("name is required", 400, "MISSING_SITE_NAME");
  if (!domain) throw siteError("domain is required", 400, "MISSING_DOMAIN");

  const allowedOrigins = Array.isArray(input?.allowed_origins)
    ? input.allowed_origins.map((o) => String(o).trim().toLowerCase()).filter(Boolean)
    : [];

  const respectDnt = input?.respect_dnt === false ? 0 : 1;
  const respectGpc = input?.respect_gpc === false ? 0 : 1;
  const retentionDays =
    input?.retention_days === undefined ? 90 : Number.parseInt(String(input.retention_days), 10);

  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 730) {
    throw siteError("retention_days must be an integer between 1 and 730", 400, "INVALID_RETENTION");
  }

  const id =
    typeof input?.id === "string" && input.id.trim()
      ? input.id.trim()
      : `site_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const umamiWebsiteId =
    typeof input?.umami_website_id === "string" && input.umami_website_id.trim()
      ? input.umami_website_id.trim()
      : randomUUID();
  const now = new Date().toISOString();

  try {
    db.prepare(
      `INSERT INTO sites (
        id, org_id, name, domain, umami_website_id, allowed_origins_json,
        respect_dnt, respect_gpc, retention_days, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)`,
    ).run(
      id,
      orgId,
      name,
      domain,
      umamiWebsiteId,
      JSON.stringify(allowedOrigins),
      respectDnt,
      respectGpc,
      retentionDays,
      now,
      now,
    );
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE")) {
      throw siteError(`Site domain '${domain}' already exists for org '${orgId}'`, 409, "SITE_EXISTS");
    }
    throw err;
  }

  return getSiteById(db, id);
}

export function getSiteById(db, siteId) {
  const row = db.prepare("SELECT * FROM sites WHERE id = ?").get(siteId);
  return formatSite(row);
}

export function listSitesForOrg(db, orgId) {
  if (typeof orgId !== "string" || !orgId.trim()) {
    throw siteError("org_id is required", 400, "MISSING_ORG_ID");
  }
  const rows = db
    .prepare("SELECT * FROM sites WHERE org_id = ? ORDER BY created_at ASC, id ASC")
    .all(orgId.trim());
  return rows.map(formatSite);
}

export function getSiteForOrg(db, orgId, siteId) {
  if (typeof orgId !== "string" || !orgId.trim()) {
    throw siteError("org_id is required", 400, "MISSING_ORG_ID");
  }
  if (typeof siteId !== "string" || !siteId.trim()) {
    throw siteError("site_id is required", 400, "MISSING_SITE_ID");
  }
  const site = getSiteById(db, siteId.trim());
  if (!site) {
    throw siteError(`Site '${siteId}' not found`, 404, "SITE_NOT_FOUND");
  }
  if (site.org_id !== orgId.trim()) {
    throw siteError(
      `Access denied: site '${siteId}' does not belong to org '${orgId}'`,
      403,
      "ORG_ACCESS_DENIED",
    );
  }
  return site;
}

export function validateSiteOrigin(site, originHeader) {
  if (!site.allowed_origins || site.allowed_origins.length === 0) return;
  if (!originHeader || typeof originHeader !== "string" || !originHeader.trim()) {
    throw siteError("Origin header required for allowlisted site", 403, "ORIGIN_NOT_ALLOWED");
  }
  const normalized = originHeader.trim().toLowerCase().replace(/\/+$/, "");
  if (!site.allowed_origins.includes(normalized)) {
    throw siteError(
      `Origin '${normalized}' is not in allowed_origins for site '${site.id}'`,
      403,
      "ORIGIN_NOT_ALLOWED",
    );
  }
}
