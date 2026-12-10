/**
 * QuantAnalytics Ingestion & Query HTTP Server (Zero-Dep Node 24 ESM — ADR-011, ADR-029, ADR-031).
 */

import { createServer } from "node:http";
import { resolve } from "node:path";
import { URL } from "node:url";

import { ingestEvent } from "./ingest.mjs";
import { createFunnel, listFunnels, queryDashboard, queryFunnel } from "./queries.mjs";
import { createSite, listSitesForOrg } from "./sites.mjs";
import { openStore } from "./store.mjs";

const MAX_BODY_BYTES = 512 * 1024;

function applyPrivacyAndSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Tk", "N");
  res.setHeader("X-QuantAnalytics-Privacy", "cookieless-daily-salted-sha256");
}

function sendJson(res, status, body) {
  applyPrivacyAndSecurityHeaders(res);
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
  });
  res.end(payload);
}

function readJson(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        rejectPromise(
          Object.assign(new Error("Request payload too large"), {
            status: 413,
            code: "PAYLOAD_TOO_LARGE",
          }),
        );
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolvePromise({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return rejectPromise(
            Object.assign(new Error("JSON body must be an object"), {
              status: 400,
              code: "INVALID_JSON",
            }),
          );
        }
        return resolvePromise(parsed);
      } catch {
        return rejectPromise(
          Object.assign(new Error("Malformed JSON body"), {
            status: 400,
            code: "INVALID_JSON",
          }),
        );
      }
    });
    req.on("error", rejectPromise);
  });
}

function sendError(res, err) {
  const status = Number.isInteger(err?.status) ? err.status : 500;
  const code = err?.code || "INTERNAL_ERROR";
  sendJson(res, status, {
    error: code,
    code,
    message: err?.message || "Unexpected error",
  });
}

function assertOrgHeaderMatches(req, orgId) {
  const headerOrg = req.headers["x-quant-org-id"];
  if (typeof headerOrg === "string" && headerOrg.trim() && headerOrg.trim() !== orgId) {
    throw Object.assign(
      new Error(`Header x-quant-org-id '${headerOrg.trim()}' does not match path org '${orgId}'`),
      { status: 403, code: "ORG_ACCESS_DENIED" },
    );
  }
}

export function createAnalyticsServer(options = {}) {
  const dbPath =
    options.dbPath ??
    process.env.QUANT_ANALYTICS_DB_PATH ??
    resolve(process.cwd(), "data/quant-analytics.sqlite");
  const db = openStore(dbPath);

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const method = req.method || "GET";
      const path = url.pathname;

      if (method === "GET" && path === "/healthz") {
        const modeRow = db.prepare("PRAGMA journal_mode;").get();
        return sendJson(res, 200, {
          ok: true,
          service: "quant-analytics/analytics-ingest",
          engine: "umami-mit-gateway",
          cookieless: true,
          sqlite_journal_mode: modeRow?.journal_mode || "unknown",
        });
      }

      // Event collection endpoint (+ Umami-compatible /api/send alias)
      if (method === "POST" && (path === "/v1/collect" || path === "/api/send")) {
        const body = await readJson(req);
        const forwardedFor = req.headers["x-forwarded-for"];
        const ephemeralIp =
          typeof forwardedFor === "string" && forwardedFor.trim()
            ? forwardedFor.split(",")[0].trim()
            : req.socket?.remoteAddress || "127.0.0.1";

        const result = ingestEvent(db, body, {
          headers: req.headers,
          origin: req.headers.origin,
          clientIp: ephemeralIp,
          userAgent: req.headers["user-agent"] || "unknown",
        });
        return sendJson(res, result.status, result);
      }

      // Multi-site org-isolated registry
      const orgSitesMatch = /^\/v1\/orgs\/([^/]+)\/sites$/.exec(path);
      if (orgSitesMatch) {
        const orgId = decodeURIComponent(orgSitesMatch[1]);
        assertOrgHeaderMatches(req, orgId);
        if (method === "GET") {
          return sendJson(res, 200, { org_id: orgId, sites: listSitesForOrg(db, orgId) });
        }
        if (method === "POST") {
          const body = await readJson(req);
          const site = createSite(db, { ...body, org_id: orgId });
          return sendJson(res, 201, { site });
        }
      }

      // Org-isolated dashboard query
      const dashboardMatch = /^\/v1\/orgs\/([^/]+)\/sites\/([^/]+)\/dashboard$/.exec(path);
      if (method === "GET" && dashboardMatch) {
        const orgId = decodeURIComponent(dashboardMatch[1]);
        const siteId = decodeURIComponent(dashboardMatch[2]);
        assertOrgHeaderMatches(req, orgId);
        const dashboard = queryDashboard(db, {
          org_id: orgId,
          site_id: siteId,
          from: url.searchParams.get("from"),
          to: url.searchParams.get("to"),
        });
        return sendJson(res, 200, dashboard);
      }

      // Saved funnel registry
      const funnelsMatch = /^\/v1\/orgs\/([^/]+)\/sites\/([^/]+)\/funnels$/.exec(path);
      if (funnelsMatch) {
        const orgId = decodeURIComponent(funnelsMatch[1]);
        const siteId = decodeURIComponent(funnelsMatch[2]);
        assertOrgHeaderMatches(req, orgId);
        if (method === "GET") {
          return sendJson(res, 200, {
            funnels: listFunnels(db, { org_id: orgId, site_id: siteId }),
          });
        }
        if (method === "POST") {
          const body = await readJson(req);
          const funnel = createFunnel(db, {
            org_id: orgId,
            site_id: siteId,
            name: body.name,
            steps: body.steps,
          });
          return sendJson(res, 201, { funnel });
        }
      }

      // Funnel conversion query
      const funnelQueryMatch = /^\/v1\/orgs\/([^/]+)\/sites\/([^/]+)\/funnels\/query$/.exec(path);
      if (method === "POST" && funnelQueryMatch) {
        const orgId = decodeURIComponent(funnelQueryMatch[1]);
        const siteId = decodeURIComponent(funnelQueryMatch[2]);
        assertOrgHeaderMatches(req, orgId);
        const body = await readJson(req);
        const result = queryFunnel(db, {
          org_id: orgId,
          site_id: siteId,
          steps: body.steps,
          from: body.from,
          to: body.to,
        });
        return sendJson(res, 200, result);
      }

      return sendJson(res, 404, { error: "NOT_FOUND", code: "NOT_FOUND", path });
    } catch (err) {
      return sendError(res, err);
    }
  });

  return {
    server,
    db,
    close() {
      return new Promise((resolveClose) => {
        server.close(() => {
          try {
            db.close();
          } catch {
            // ignore
          }
          resolveClose();
        });
      });
    },
  };
}
