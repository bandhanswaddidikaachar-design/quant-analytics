/**
 * Multi-site Org-Isolated Dashboard & Funnel Conversion Queries for QuantAnalytics.
 */

import { randomUUID } from "node:crypto";
import { getSiteForOrg } from "./sites.mjs";

function queryError(message, status = 400, code = "INVALID_QUERY") {
  return Object.assign(new Error(message), { status, code });
}

function roundPct(num, den) {
  if (!den || den <= 0) return 0;
  return Math.round((num / den) * 10000) / 100;
}

function parseTimeRange(fromInput, toInput) {
  const now = Date.now();
  const defaultFrom = now - 30 * 24 * 60 * 60 * 1000;

  let fromMs = defaultFrom;
  if (fromInput !== undefined && fromInput !== null && String(fromInput).trim() !== "") {
    const raw = String(fromInput).trim();
    fromMs = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : Date.parse(raw);
  }

  let toMs = now + 24 * 60 * 60 * 1000;
  if (toInput !== undefined && toInput !== null && String(toInput).trim() !== "") {
    const raw = String(toInput).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
      toMs = Date.parse(`${raw}T23:59:59.999Z`);
    } else {
      toMs = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : Date.parse(raw);
    }
  }

  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || fromMs > toMs) {
    throw queryError("Invalid from/to query window", 400, "INVALID_DATE_RANGE");
  }
  return { fromMs, toMs };
}

export function queryDashboard(db, { org_id, site_id, from, to }) {
  const site = getSiteForOrg(db, org_id, site_id);
  const { fromMs, toMs } = parseTimeRange(from, to);

  const summary = db
    .prepare(
      `SELECT
         COUNT(DISTINCT visitor_hash) AS unique_visitors,
         COUNT(DISTINCT session_hash) AS sessions,
         COALESCE(SUM(CASE WHEN event_type = 'pageview' THEN 1 ELSE 0 END), 0) AS pageviews,
         COALESCE(SUM(CASE WHEN event_type = 'event' THEN 1 ELSE 0 END), 0) AS custom_events,
         COALESCE(AVG(NULLIF(duration_ms, 0)), 0) AS avg_duration_ms
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?`,
    )
    .get(site.org_id, site.id, fromMs, toMs);

  const sessionPageviewCounts = db
    .prepare(
      `SELECT session_hash, SUM(CASE WHEN event_type = 'pageview' THEN 1 ELSE 0 END) AS pv_count
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       GROUP BY session_hash`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const totalSessions = sessionPageviewCounts.length;
  const singlePageSessions = sessionPageviewCounts.filter((r) => Number(r.pv_count) <= 1).length;
  const bounceRate = roundPct(singlePageSessions, totalSessions);

  const timeseries = db
    .prepare(
      `SELECT
         event_day AS day,
         COUNT(DISTINCT visitor_hash) AS unique_visitors,
         SUM(CASE WHEN event_type = 'pageview' THEN 1 ELSE 0 END) AS pageviews,
         SUM(CASE WHEN event_type = 'event' THEN 1 ELSE 0 END) AS custom_events
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       GROUP BY event_day
       ORDER BY event_day ASC`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const topPages = db
    .prepare(
      `SELECT
         path,
         COUNT(*) AS pageviews,
         COUNT(DISTINCT visitor_hash) AS unique_visitors
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND event_type = 'pageview'
         AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       GROUP BY path
       ORDER BY pageviews DESC, path ASC
       LIMIT 20`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const topSources = db
    .prepare(
      `SELECT
         CASE WHEN referrer_domain = '' THEN '(direct)' ELSE referrer_domain END AS referrer_domain,
         COUNT(*) AS events,
         COUNT(DISTINCT visitor_hash) AS unique_visitors
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       GROUP BY CASE WHEN referrer_domain = '' THEN '(direct)' ELSE referrer_domain END
       ORDER BY events DESC, referrer_domain ASC
       LIMIT 20`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const topCampaigns = db
    .prepare(
      `SELECT
         utm_source,
         utm_medium,
         utm_campaign,
         SUM(CASE WHEN event_type = 'pageview' THEN 1 ELSE 0 END) AS pageviews,
         SUM(CASE WHEN event_type = 'event' THEN 1 ELSE 0 END) AS custom_events,
         COUNT(DISTINCT visitor_hash) AS unique_visitors
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?
         AND (utm_source != '' OR utm_medium != '' OR utm_campaign != '')
       GROUP BY utm_source, utm_medium, utm_campaign
       ORDER BY unique_visitors DESC, pageviews DESC
       LIMIT 20`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const customEvents = db
    .prepare(
      `SELECT
         event_name,
         COUNT(*) AS count,
         COUNT(DISTINCT visitor_hash) AS unique_visitors
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND event_type = 'event'
         AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       GROUP BY event_name
       ORDER BY count DESC, event_name ASC
       LIMIT 50`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const optOutRow = db
    .prepare(
      `SELECT COALESCE(SUM(dropped_count), 0) AS total_opt_outs
       FROM opt_out_counters
       WHERE site_id = ?`,
    )
    .get(site.id);

  return {
    site: {
      id: site.id,
      org_id: site.org_id,
      name: site.name,
      domain: site.domain,
    },
    window: { from_ms: fromMs, to_ms: toMs },
    kpis: {
      unique_visitors: Number(summary?.unique_visitors || 0),
      pageviews: Number(summary?.pageviews || 0),
      custom_events: Number(summary?.custom_events || 0),
      sessions: Number(summary?.sessions || 0),
      bounce_rate: bounceRate,
      avg_duration_ms: Math.round(Number(summary?.avg_duration_ms || 0)),
      opt_outs_honored: Number(optOutRow?.total_opt_outs || 0),
    },
    timeseries,
    top_pages: topPages,
    top_sources: topSources,
    top_campaigns: topCampaigns,
    custom_events: customEvents,
    privacy: {
      cookieless: true,
      raw_ip_stored: false,
      pii_stored: false,
      dnt_gpc_honored: site.respect_dnt || site.respect_gpc,
      hash_rotation: "daily_salted_sha256",
    },
  };
}

function normalizeFunnelSteps(rawSteps) {
  if (!Array.isArray(rawSteps) || rawSteps.length < 2) {
    throw queryError("Funnel must define at least 2 steps", 400, "INVALID_FUNNEL_STEPS");
  }
  return rawSteps.map((step, index) => {
    if (!step || typeof step !== "object") {
      throw queryError(`Funnel step ${index} must be an object`, 400, "INVALID_FUNNEL_STEPS");
    }
    const name =
      typeof step.name === "string" && step.name.trim() ? step.name.trim() : `Step ${index + 1}`;
    const eventType = step.event_type === "event" ? "event" : "pageview";
    const match = step.match && typeof step.match === "object" ? step.match : step;
    const path = typeof match.path === "string" && match.path.trim() ? match.path.trim() : null;
    const pathPrefix =
      typeof match.path_prefix === "string" && match.path_prefix.trim() ? match.path_prefix.trim() : null;
    const eventName =
      typeof match.event_name === "string" && match.event_name.trim() ? match.event_name.trim() : null;

    if (!path && !pathPrefix && !eventName) {
      throw queryError(
        `Funnel step ${index} ('${name}') must specify path, path_prefix, or event_name`,
        400,
        "INVALID_FUNNEL_STEPS",
      );
    }

    return {
      name,
      event_type: eventType,
      match: { path, path_prefix: pathPrefix, event_name: eventName },
    };
  });
}

function eventMatchesStep(eventRow, step) {
  if (eventRow.event_type !== step.event_type) return false;
  const { path, path_prefix, event_name } = step.match;
  if (event_name !== null && eventRow.event_name !== event_name) return false;
  if (path !== null) {
    const eventPathNoQuery = eventRow.path.split("?")[0];
    if (eventRow.path !== path && eventPathNoQuery !== path) return false;
  }
  if (path_prefix !== null && !eventRow.path.startsWith(path_prefix)) return false;
  return true;
}

export function createFunnel(db, { org_id, site_id, name, steps }) {
  const site = getSiteForOrg(db, org_id, site_id);
  const funnelName = typeof name === "string" ? name.trim() : "";
  if (!funnelName) {
    throw queryError("Funnel name is required", 400, "MISSING_FUNNEL_NAME");
  }
  const normalizedSteps = normalizeFunnelSteps(steps);
  const id = `fnl_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const now = new Date().toISOString();

  try {
    db.prepare(
      `INSERT INTO funnels (id, org_id, site_id, name, steps_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).run(id, site.org_id, site.id, funnelName, JSON.stringify(normalizedSteps), now);
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE")) {
      throw queryError(`Funnel '${funnelName}' already exists for site '${site.id}'`, 409, "FUNNEL_EXISTS");
    }
    throw err;
  }

  return {
    id,
    org_id: site.org_id,
    site_id: site.id,
    name: funnelName,
    steps: normalizedSteps,
    created_at: now,
  };
}

export function listFunnels(db, { org_id, site_id }) {
  const site = getSiteForOrg(db, org_id, site_id);
  const rows = db
    .prepare("SELECT * FROM funnels WHERE org_id = ? AND site_id = ? ORDER BY created_at ASC, id ASC")
    .all(site.org_id, site.id);
  return rows.map((r) => ({
    id: r.id,
    org_id: r.org_id,
    site_id: r.site_id,
    name: r.name,
    steps: JSON.parse(r.steps_json),
    created_at: r.created_at,
  }));
}

export function queryFunnel(db, { org_id, site_id, steps, from, to }) {
  const site = getSiteForOrg(db, org_id, site_id);
  const normalizedSteps = normalizeFunnelSteps(steps);
  const { fromMs, toMs } = parseTimeRange(from, to);

  const rows = db
    .prepare(
      `SELECT seq, visitor_hash, event_type, event_name, path, occurred_at_ms
       FROM analytics_events
       WHERE org_id = ? AND site_id = ? AND occurred_at_ms >= ? AND occurred_at_ms <= ?
       ORDER BY visitor_hash ASC, occurred_at_ms ASC, seq ASC`,
    )
    .all(site.org_id, site.id, fromMs, toMs);

  const stepCounts = new Array(normalizedSteps.length).fill(0);

  let currentVisitor = null;
  let visitorEvents = [];

  const evaluateVisitor = (events) => {
    if (events.length === 0) return;
    let searchIdx = 0;
    for (let s = 0; s < normalizedSteps.length; s += 1) {
      const step = normalizedSteps[s];
      let matchedAt = -1;
      for (let i = searchIdx; i < events.length; i += 1) {
        if (eventMatchesStep(events[i], step)) {
          matchedAt = i;
          break;
        }
      }
      if (matchedAt === -1) {
        break;
      }
      stepCounts[s] += 1;
      searchIdx = matchedAt + 1;
    }
  };

  for (const row of rows) {
    if (row.visitor_hash !== currentVisitor) {
      evaluateVisitor(visitorEvents);
      currentVisitor = row.visitor_hash;
      visitorEvents = [row];
    } else {
      visitorEvents.push(row);
    }
  }
  evaluateVisitor(visitorEvents);

  const firstCount = stepCounts[0];
  const stepResults = normalizedSteps.map((step, idx) => {
    const visitors = stepCounts[idx];
    const prevVisitors = idx === 0 ? visitors : stepCounts[idx - 1];
    const dropOffCount = idx === 0 ? 0 : Math.max(0, prevVisitors - visitors);
    return {
      step_index: idx,
      name: step.name,
      event_type: step.event_type,
      visitors,
      step_conversion_rate: idx === 0 ? 100 : roundPct(visitors, prevVisitors),
      overall_conversion_rate: roundPct(visitors, firstCount),
      drop_off_count: dropOffCount,
      drop_off_rate: idx === 0 ? 0 : roundPct(dropOffCount, prevVisitors),
    };
  });

  const finalVisitors = stepCounts[stepCounts.length - 1];

  return {
    site_id: site.id,
    org_id: site.org_id,
    window: { from_ms: fromMs, to_ms: toMs },
    entered_visitors: firstCount,
    converted_visitors: finalVisitors,
    overall_conversion_rate: roundPct(finalVisitors, firstCount),
    steps: stepResults,
  };
}
