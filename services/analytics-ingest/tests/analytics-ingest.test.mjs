import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { openStore } from "../src/store.mjs";
import { createSite, listSitesForOrg } from "../src/sites.mjs";
import { ingestEvent } from "../src/ingest.mjs";
import { createFunnel, listFunnels, queryDashboard, queryFunnel } from "../src/queries.mjs";
import { computeDailyVisitorHash, getOrCreateDailySalt, pruneExpiredSalts } from "../src/privacy.mjs";
import { createAnalyticsServer } from "../src/server.mjs";

const REPO_ROOT = resolve(fileURLToPath(new URL("../../..", import.meta.url)));

function makeTempDbPath() {
  const dir = mkdtempSync(join(tmpdir(), "quant-analytics-test-"));
  return { dir, dbPath: join(dir, "quant-analytics.sqlite") };
}

test("1. SQLite WAL persistence across close/reopen, append-only trigger, and isolated Postgres DDL", () => {
  const { dir, dbPath } = makeTempDbPath();
  try {
    const db1 = openStore(dbPath);
    const journalMode = db1.prepare("PRAGMA journal_mode;").get().journal_mode;
    assert.equal(journalMode.toLowerCase(), "wal");

    const site = createSite(db1, {
      org_id: "org_alpha",
      name: "Quantrinity Docs",
      domain: "docs.quantrinity.in",
      allowed_origins: ["https://docs.quantrinity.in"],
    });

    const ingestRes = ingestEvent(
      db1,
      {
        site_id: site.id,
        event_type: "pageview",
        path: "/getting-started",
        occurred_at: "2026-12-10T10:00:00.000Z",
      },
      {
        origin: "https://docs.quantrinity.in",
        clientIp: "203.0.113.10",
        userAgent: "QuantBrowser/1.0",
      },
    );
    assert.equal(ingestRes.accepted, true);

    assert.throws(() => {
      db1.prepare("UPDATE analytics_events SET path = '/tampered'").run();
    }, /append-only/);

    db1.close();

    const db2 = openStore(dbPath);
    const sites = listSitesForOrg(db2, "org_alpha");
    assert.equal(sites.length, 1);
    assert.equal(sites[0].id, site.id);

    const dash = queryDashboard(db2, {
      org_id: "org_alpha",
      site_id: site.id,
      from: "2026-12-09",
      to: "2026-12-11",
    });
    assert.equal(dash.kpis.pageviews, 1);
    assert.equal(dash.kpis.unique_visitors, 1);
    db2.close();

    const ddl = readFileSync(join(REPO_ROOT, "db", "001_analytics_schema.sql"), "utf8");
    assert.match(ddl, /CREATE SCHEMA IF NOT EXISTS quant_analytics/);
    assert.doesNotMatch(ddl, /\b(raw_ip|ip_address|email_address|phone_number|cookie_id)\b/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("2. Zero raw IP, cookies, or PII stored in DB rows or SQLite file bytes (rejects top-level PII & auto-redacts nested/URL PII)", () => {
  const { dir, dbPath } = makeTempDbPath();
  try {
    const db = openStore(dbPath);
    const site = createSite(db, {
      org_id: "org_privacy",
      name: "Privacy App",
      domain: "app.quantrinity.in",
    });

    // Verify table schema itself has zero IP/PII/cookie columns
    const cols = db.prepare("PRAGMA table_info(analytics_events);").all().map((c) => c.name);
    for (const forbidden of ["ip", "ip_address", "raw_ip", "email", "phone", "cookie", "user_agent"]) {
      assert.equal(cols.includes(forbidden), false, `Forbidden column ${forbidden} must not exist`);
    }

    // Top-level PII / IP / cookie keys must be rejected
    for (const [badKey, badVal] of [
      ["email", "alice@example.com"],
      ["phone", "+14155550199"],
      ["ip", "203.0.113.42"],
      ["ip_address", "203.0.113.42"],
      ["cookie", "session=secret123"],
    ]) {
      assert.throws(
        () =>
          ingestEvent(
            db,
            {
              site_id: site.id,
              path: "/home",
              [badKey]: badVal,
            },
            { clientIp: "203.0.113.42", userAgent: "TestUA/1.0" },
          ),
        (err) => err.code === "PII_FIELD_REJECTED" && err.status === 400,
      );
    }

    // Nested properties and URL query params containing email/phone/IP must be auto-redacted
    const res = ingestEvent(
      db,
      {
        site_id: site.id,
        event_type: "event",
        event_name: "checkout_started",
        path: "/checkout?utm_source=newsletter&email=alice@example.com&phone=+14155550199&ip=203.0.113.42",
        utm_source: "newsletter",
        properties: {
          plan: "pro",
          email: "alice@example.com",
          phone_number: "+1-415-555-0199",
          client_ip: "203.0.113.42",
          nested: {
            contact: "Reach me at alice@example.com or 203.0.113.42",
            tier: "enterprise",
          },
        },
        occurred_at: "2026-12-10T12:00:00.000Z",
      },
      { clientIp: "203.0.113.42", userAgent: "Mozilla/5.0" },
    );

    assert.equal(res.accepted, true);
    assert.ok(res.event.redacted_field_count >= 6);
    assert.equal(res.event.path, "/checkout?utm_source=newsletter");

    const stored = db.prepare("SELECT * FROM analytics_events WHERE id = ?").get(res.event.id);
    const props = JSON.parse(stored.properties_json);
    assert.equal(props.plan, "pro");
    assert.equal(props.nested.tier, "enterprise");
    assert.equal("email" in props, false);
    assert.equal("phone_number" in props, false);
    assert.equal("client_ip" in props, false);
    assert.equal(props.nested.contact, "Reach me at [REDACTED] or [REDACTED]");

    // Checkpoint WAL and assert raw SQLite file bytes contain ZERO raw IP, email, phone, or cookie strings
    db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
    db.close();

    const dbBytes = readFileSync(dbPath, "utf8");
    for (const secret of ["203.0.113.42", "alice@example.com", "415-555-0199", "4155550199", "session=secret123"]) {
      assert.equal(dbBytes.includes(secret), false, `SQLite file must not contain raw PII '${secret}'`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("3. Rotating daily salted SHA-256 visitor hash prevents cross-day and cross-site correlation", () => {
  const db = openStore(":memory:");
  const siteA = createSite(db, { org_id: "org_1", name: "Site A", domain: "a.example.com" });
  const siteB = createSite(db, { org_id: "org_1", name: "Site B", domain: "b.example.com" });

  const ip = "198.51.100.77";
  const ua = "Mozilla/5.0 QuantTest";

  // Two hits on the same day for siteA -> identical visitor_hash
  const day1Hit1 = ingestEvent(
    db,
    { site_id: siteA.id, path: "/", occurred_at: "2026-12-10T08:00:00.000Z" },
    { clientIp: ip, userAgent: ua },
  );
  const day1Hit2 = ingestEvent(
    db,
    { site_id: siteA.id, path: "/pricing", occurred_at: "2026-12-10T08:05:00.000Z" },
    { clientIp: ip, userAgent: ua },
  );
  assert.equal(day1Hit1.event.visitor_hash, day1Hit2.event.visitor_hash);

  // Verify exact formula: SHA-256(daily_salt + site_id + ip + ua)
  const day1Salt = getOrCreateDailySalt(db, "2026-12-10");
  const expectedDay1Hash = createHash("sha256").update(`${day1Salt}${siteA.id}${ip}${ua}`).digest("hex");
  assert.equal(day1Hit1.event.visitor_hash, expectedDay1Hash);
  assert.equal(
    day1Hit1.event.visitor_hash,
    computeDailyVisitorHash({ dailySalt: day1Salt, siteId: siteA.id, ip, ua }),
  );

  // Same visitor on same day on Site B -> completely different hash (cross-site unlinkable)
  const siteBHit = ingestEvent(
    db,
    { site_id: siteB.id, path: "/", occurred_at: "2026-12-10T08:10:00.000Z" },
    { clientIp: ip, userAgent: ua },
  );
  assert.notEqual(siteBHit.event.visitor_hash, day1Hit1.event.visitor_hash);

  // Same visitor on next UTC day on Site A -> different daily salt & unlinkable hash
  const day2Hit = ingestEvent(
    db,
    { site_id: siteA.id, path: "/", occurred_at: "2026-12-11T08:00:00.000Z" },
    { clientIp: ip, userAgent: ua },
  );
  const day2Salt = getOrCreateDailySalt(db, "2026-12-11");
  assert.notEqual(day1Salt, day2Salt);
  assert.notEqual(day2Hit.event.visitor_hash, day1Hit1.event.visitor_hash);

  // Pruning expired salts removes Day 1 salt
  const pruned = pruneExpiredSalts(db, "2026-12-11");
  assert.equal(pruned, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS c FROM daily_salts").get().c, 1);
  db.close();
});

test("4. DNT and Sec-GPC opt-out headers are strictly honored without storing events or visitor hashes", async () => {
  const srv = createAnalyticsServer({ dbPath: ":memory:" });
  await new Promise((resolveListen) => srv.server.listen(0, "127.0.0.1", resolveListen));
  const { port } = srv.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const createRes = await fetch(`${baseUrl}/v1/orgs/org_dnt/sites`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Privacy Site", domain: "privacy.quantrinity.in" }),
    });
    assert.equal(createRes.status, 201);
    const { site } = await createRes.json();

    // Must never emit Set-Cookie
    assert.equal(createRes.headers.get("set-cookie"), null);
    assert.equal(createRes.headers.get("tk"), "N");

    // Send pageview with DNT: 1
    const dntRes = await fetch(`${baseUrl}/v1/collect`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        dnt: "1",
        "user-agent": "PrivacyBrowser/2.0",
      },
      body: JSON.stringify({
        site_id: site.id,
        path: "/secret-page",
        occurred_at: "2026-12-10T09:00:00.000Z",
      }),
    });
    assert.equal(dntRes.status, 202);
    assert.equal(dntRes.headers.get("set-cookie"), null);
    const dntJson = await dntRes.json();
    assert.equal(dntJson.accepted, false);
    assert.equal(dntJson.dropped, true);
    assert.equal(dntJson.reason, "OPT_OUT_DNT");

    // Send custom event with Sec-GPC: 1
    const gpcRes = await fetch(`${baseUrl}/api/send`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "sec-gpc": "1",
      },
      body: JSON.stringify({
        site_id: site.id,
        event_type: "event",
        event_name: "signup",
        path: "/signup",
        occurred_at: "2026-12-10T09:05:00.000Z",
      }),
    });
    assert.equal(gpcRes.status, 202);
    const gpcJson = await gpcRes.json();
    assert.equal(gpcJson.reason, "OPT_OUT_GPC");

    // Verify ZERO events and ZERO daily salts were created for opted-out requests
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS c FROM analytics_events").get().c, 0);
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS c FROM daily_salts").get().c, 0);

    // Dashboard reports 0 tracked events and 2 opt-outs honored
    const dashRes = await fetch(
      `${baseUrl}/v1/orgs/org_dnt/sites/${site.id}/dashboard?from=2026-12-09&to=2026-12-11`,
    );
    assert.equal(dashRes.status, 200);
    const dash = await dashRes.json();
    assert.equal(dash.kpis.pageviews, 0);
    assert.equal(dash.kpis.unique_visitors, 0);
    assert.equal(dash.kpis.opt_outs_honored, 2);
  } finally {
    await srv.close();
  }
});

test("5. Multi-site org isolation, origin allowlist, and ordered funnel step conversion accuracy", async () => {
  const srv = createAnalyticsServer({ dbPath: ":memory:" });
  await new Promise((resolveListen) => srv.server.listen(0, "127.0.0.1", resolveListen));
  const { port } = srv.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const siteARes = await fetch(`${baseUrl}/v1/orgs/org_acme/sites`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Acme Store",
        domain: "acme.quantrinity.in",
        allowed_origins: ["https://acme.quantrinity.in"],
      }),
    });
    const { site: siteA } = await siteARes.json();

    const siteBRes = await fetch(`${baseUrl}/v1/orgs/org_beta/sites`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Beta Store",
        domain: "beta.quantrinity.in",
      }),
    });
    const { site: siteB } = await siteBRes.json();

    // Spoofed origin on siteA must fail closed (403)
    const badOrigin = await fetch(`${baseUrl}/v1/collect`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://evil.attacker.example",
      },
      body: JSON.stringify({ site_id: siteA.id, path: "/landing" }),
    });
    assert.equal(badOrigin.status, 403);

    // Spoofed org_id in collect body must fail closed (403)
    const spoofOrg = await fetch(`${baseUrl}/v1/collect`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://acme.quantrinity.in",
      },
      body: JSON.stringify({ site_id: siteA.id, org_id: "org_beta", path: "/landing" }),
    });
    assert.equal(spoofOrg.status, 403);

    const postEvent = async (ip, ua, body) => {
      const r = await fetch(`${baseUrl}/v1/collect`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://acme.quantrinity.in",
          "x-forwarded-for": ip,
          "user-agent": ua,
        },
        body: JSON.stringify({ site_id: siteA.id, ...body }),
      });
      assert.equal(r.status, 201);
    };

    const t0 = Date.parse("2026-12-10T14:00:00.000Z");

    // Visitor 1: completes all 4 steps in order (/landing -> /pricing -> signup_completed -> /checkout)
    await postEvent("198.51.100.1", "UA-1", {
      path: "/landing",
      referrer: "https://quantzing.com/post/1",
      utm_source: "quantads",
      utm_medium: "cpc",
      utm_campaign: "launch_q4",
      duration_ms: 12000,
      occurred_at_ms: t0,
    });
    await postEvent("198.51.100.1", "UA-1", {
      path: "/pricing",
      duration_ms: 8000,
      occurred_at_ms: t0 + 10_000,
    });
    await postEvent("198.51.100.1", "UA-1", {
      event_type: "event",
      event_name: "signup_completed",
      path: "/pricing",
      occurred_at_ms: t0 + 20_000,
    });
    await postEvent("198.51.100.1", "UA-1", {
      path: "/checkout",
      duration_ms: 16000,
      occurred_at_ms: t0 + 30_000,
    });

    // Visitor 2: reaches /landing -> /pricing and drops off
    await postEvent("198.51.100.2", "UA-2", { path: "/landing", occurred_at_ms: t0 + 1000 });
    await postEvent("198.51.100.2", "UA-2", { path: "/pricing", occurred_at_ms: t0 + 2000 });

    // Visitor 3: skips /pricing (/landing -> signup_completed directly) — must NOT count for Step 2 or Step 3
    await postEvent("198.51.100.3", "UA-3", { path: "/landing", occurred_at_ms: t0 + 1000 });
    await postEvent("198.51.100.3", "UA-3", {
      event_type: "event",
      event_name: "signup_completed",
      path: "/landing",
      occurred_at_ms: t0 + 5000,
    });

    // Visitor 4: visits /pricing BEFORE /landing (out of funnel order) — counts only at Step 1 (/landing)
    await postEvent("198.51.100.4", "UA-4", { path: "/pricing", occurred_at_ms: t0 + 1000 });
    await postEvent("198.51.100.4", "UA-4", { path: "/landing", occurred_at_ms: t0 + 5000 });

    // Save funnel definition
    const steps = [
      { name: "Landing", event_type: "pageview", path: "/landing" },
      { name: "Pricing", event_type: "pageview", path: "/pricing" },
      { name: "Signup", event_type: "event", event_name: "signup_completed" },
      { name: "Checkout", event_type: "pageview", path: "/checkout" },
    ];
    const saveFunnelRes = await fetch(`${baseUrl}/v1/orgs/org_acme/sites/${siteA.id}/funnels`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "Acquisition Funnel", steps }),
    });
    assert.equal(saveFunnelRes.status, 201);
    const funnelsListRes = await fetch(`${baseUrl}/v1/orgs/org_acme/sites/${siteA.id}/funnels`);
    const funnelsList = await funnelsListRes.json();
    assert.equal(funnelsList.funnels.length, 1);

    // Query funnel conversion
    const funnelRes = await fetch(`${baseUrl}/v1/orgs/org_acme/sites/${siteA.id}/funnels/query`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ steps, from: "2026-12-10", to: "2026-12-10" }),
    });
    assert.equal(funnelRes.status, 200);
    const funnel = await funnelRes.json();

    assert.equal(funnel.entered_visitors, 4);
    assert.equal(funnel.converted_visitors, 1);
    assert.equal(funnel.overall_conversion_rate, 25);
    assert.deepEqual(
      funnel.steps.map((s) => ({
        name: s.name,
        visitors: s.visitors,
        step_conversion_rate: s.step_conversion_rate,
        overall_conversion_rate: s.overall_conversion_rate,
        drop_off_count: s.drop_off_count,
      })),
      [
        { name: "Landing", visitors: 4, step_conversion_rate: 100, overall_conversion_rate: 100, drop_off_count: 0 },
        { name: "Pricing", visitors: 2, step_conversion_rate: 50, overall_conversion_rate: 50, drop_off_count: 2 },
        { name: "Signup", visitors: 1, step_conversion_rate: 50, overall_conversion_rate: 25, drop_off_count: 1 },
        { name: "Checkout", visitors: 1, step_conversion_rate: 100, overall_conversion_rate: 25, drop_off_count: 0 },
      ],
    );

    // Verify dashboard KPIs & campaigns for org_acme
    const dashRes = await fetch(
      `${baseUrl}/v1/orgs/org_acme/sites/${siteA.id}/dashboard?from=2026-12-10&to=2026-12-10`,
    );
    assert.equal(dashRes.status, 200);
    const dash = await dashRes.json();
    assert.equal(dash.kpis.unique_visitors, 4);
    assert.equal(dash.kpis.pageviews, 8);
    assert.equal(dash.kpis.custom_events, 2);
    assert.equal(dash.kpis.sessions, 4);
    assert.equal(dash.kpis.bounce_rate, 25);
    assert.equal(dash.kpis.avg_duration_ms, 12000);
    assert.equal(dash.top_campaigns[0].utm_campaign, "launch_q4");
    assert.equal(dash.top_sources[0].referrer_domain, "(direct)");
    assert.equal(dash.top_sources[1].referrer_domain, "quantzing.com");

    // Cross-org access denial: org_beta MUST NOT read org_acme's siteA dashboard or funnels
    const crossDash = await fetch(
      `${baseUrl}/v1/orgs/org_beta/sites/${siteA.id}/dashboard?from=2026-12-10&to=2026-12-10`,
    );
    assert.equal(crossDash.status, 403);
    const crossFunnel = await fetch(`${baseUrl}/v1/orgs/org_beta/sites/${siteA.id}/funnels/query`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ steps }),
    });
    assert.equal(crossFunnel.status, 403);

    // Org B's own siteB remains clean and isolated
    const betaDashRes = await fetch(
      `${baseUrl}/v1/orgs/org_beta/sites/${siteB.id}/dashboard?from=2026-12-10&to=2026-12-10`,
    );
    assert.equal(betaDashRes.status, 200);
    const betaDash = await betaDashRes.json();
    assert.equal(betaDash.kpis.unique_visitors, 0);
  } finally {
    await srv.close();
  }
});

test("6. Governance: MIT License, Umami MIT pin (ADR-029), zero GoatCounter/EUPL, and pinned compose", () => {
  const manifest = JSON.parse(readFileSync(join(REPO_ROOT, "REPO_MANIFEST.json"), "utf8"));
  assert.equal(manifest.name, "quant-analytics");
  assert.deepEqual(manifest.upstreams, [
    { repo: "umami-software/umami", license: "MIT", pattern: "sidecar" },
  ]);

  const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8"));
  assert.equal(rootPkg.license, "MIT");

  const licenseTxt = readFileSync(join(REPO_ROOT, "LICENSE"), "utf8");
  assert.match(licenseTxt, /MIT License/);

  const compose = readFileSync(join(REPO_ROOT, "infra", "analytics-compose.yml"), "utf8");
  const composeImages = compose
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, "").trim())
    .filter((line) => /^image:/i.test(line));
  assert.ok(composeImages.some((line) => line.includes("ghcr.io/umami-software/umami:postgresql-v2.15.1")));
  for (const imageLine of composeImages) {
    assert.doesNotMatch(imageLine, /:latest\b/);
    assert.doesNotMatch(imageLine, /goatcounter/i);
  }
});
