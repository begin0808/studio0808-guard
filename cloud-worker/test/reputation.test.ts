// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { EMPTY_FILE_SHA256, createApp, normalizePath } from "../src/app.ts";
import { FixedWindowRateLimiter } from "../src/rateLimit.ts";
import { KvStore, MemoryStore, normalizeIoc } from "../src/store.ts";
import { MAX_BATCH_SIZE, MAX_BODY_BYTES } from "../src/validation.ts";
import { ADMIN_TOKEN, BASE, FakeKv, hex, makeApp, postJson } from "./helpers.ts";

const BATCH = "/v1/reputation/batch";

describe("routing", () => {
  it("returns 404 for unknown paths and 405 for non-POST methods", async () => {
    const { app } = makeApp();
    assert.equal((await app(new Request(`${BASE}/`))).status, 404);
    assert.equal((await app(postJson("/v1/reputation", {}))).status, 404);
    const get = await app(new Request(`${BASE}${BATCH}`));
    assert.equal(get.status, 405);
    assert.equal(get.headers.get("allow"), "POST");
  });

  it("strips the configured deployment prefix", async () => {
    assert.equal(normalizePath("/guard/v1/reputation/batch", "/guard"), BATCH);
    assert.equal(normalizePath("/guardian/v1/reputation/batch", "/guard"), "/guardian/v1/reputation/batch");
    assert.equal(normalizePath(BATCH, ""), BATCH);
    const { app } = makeApp({ routePrefix: "/guard" });
    const res = await app(postJson(`/guard${BATCH}`, { sha256: [hex("a")] }));
    assert.equal(res.status, 200);
  });

  it("requires application/json", async () => {
    const { app } = makeApp();
    const res = await app(
      new Request(`${BASE}${BATCH}`, { method: "POST", headers: { "content-type": "text/plain" }, body: "{}" }),
    );
    assert.equal(res.status, 415);
  });

  it("sets no-store and nosniff security headers", async () => {
    const { app } = makeApp();
    const res = await app(postJson(BATCH, { sha256: [hex("a")] }));
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.match(res.headers.get("content-type") ?? "", /^application\/json/);
  });
});

describe("POST /v1/reputation/batch", () => {
  it("answers whitelisted / malicious / unknown in request order (Rust client format)", async () => {
    const { app, store } = makeApp();
    await store.addKillSwitch([hex("a")], "fp", "2026-12-05T00:00:00.000Z");
    store.iocs.set(hex("b"), { threat_name: "Trojan.Test.Edge", severity: "critical" });
    store.iocs.set(EMPTY_FILE_SHA256, { threat_name: "Poisoned.EmptyFile", severity: "critical" });

    const res = await app(
      postJson(BATCH, {
        items: [
          { sha256: hex("a"), type: "pe" },
          { sha256: hex("b"), type: "pe" },
          { sha256: hex("c"), type: "script" },
          { sha256: EMPTY_FILE_SHA256, type: "pe" },
        ],
      }),
    );
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      results: [
        { sha256: hex("a"), status: "whitelisted" },
        { sha256: hex("b"), status: "malicious", threat_name: "Trojan.Test.Edge", severity: "critical" },
        { sha256: hex("c"), status: "unknown" },
        { sha256: EMPTY_FILE_SHA256, status: "unknown" },
      ],
    });
  });

  it("gives the Kill-Switch whitelist priority over malicious IOCs", async () => {
    const { app, store } = makeApp();
    store.iocs.set(hex("d"), { threat_name: "Heuristic.FalsePositive", severity: "high" });
    let res = await app(postJson(BATCH, { sha256: [hex("d")] }));
    assert.equal(((await res.json()) as { results: { status: string }[] }).results[0]?.status, "malicious");

    await store.addKillSwitch([hex("d")], "global FP", "2026-12-05T00:00:00.000Z");
    res = await app(postJson(BATCH, { sha256: [hex("d")] }));
    assert.deepEqual(await res.json(), { results: [{ sha256: hex("d"), status: "whitelisted" }] });
  });

  it("accepts exactly 50 hashes and rejects 51", async () => {
    const { app } = makeApp();
    const hashes = Array.from({ length: MAX_BATCH_SIZE + 1 }, (_, i) => i.toString(16).padStart(64, "0"));
    const ok = await app(postJson(BATCH, { sha256: hashes.slice(0, MAX_BATCH_SIZE) }));
    assert.equal(ok.status, 200);
    assert.equal(((await ok.json()) as { results: unknown[] }).results.length, MAX_BATCH_SIZE);
    const tooMany = await app(postJson(BATCH, { sha256: hashes }));
    assert.equal(tooMany.status, 400);
  });

  it("rejects bodies over 16 KiB by declared length and by streamed bytes", async () => {
    const { app } = makeApp();
    const declared = await app(
      postJson(BATCH, { sha256: [hex("a")] }, { "content-length": String(MAX_BODY_BYTES + 1) }),
    );
    assert.equal(declared.status, 413);

    const padding = " ".repeat(MAX_BODY_BYTES);
    const streamed = await app(postJson(BATCH, `{"sha256":["${hex("a")}"]}${padding}`));
    assert.equal(streamed.status, 413);

    // Exactly at the limit is accepted.
    const base = `{"sha256":["${hex("a")}"]}`;
    const atLimit = await app(postJson(BATCH, base + " ".repeat(MAX_BODY_BYTES - base.length)));
    assert.equal(atLimit.status, 200);
  });

  it("rejects non-hex, uppercase, paths and unknown fields without echoing input", async () => {
    const { app } = makeApp();
    const bad: unknown[] = [
      { sha256: ["C:\\Users\\secret.exe"] },
      { sha256: [hex("A")] },
      { sha256: [hex("a").slice(1)] },
      { sha256: [] },
      { sha256: [42] },
      { items: [{ sha256: hex("a"), type: "pe", path: "C:\\Users\\secret.exe" }] },
      { items: [{ sha256: hex("a"), type: "exe" }] },
      { sha256: [hex("a")], hostname: "DESKTOP-SECRET" },
      [hex("a")],
      "not json",
    ];
    for (const body of bad) {
      const res = await app(postJson(BATCH, body));
      assert.equal(res.status, 400, `expected 400 for ${JSON.stringify(body)}`);
      const text = await res.text();
      assert.ok(!text.includes("secret"), "error must not echo client data");
      assert.ok(!text.includes("DESKTOP"), "error must not echo client data");
    }
  });

  it("deduplicates repeated hashes", async () => {
    const { app } = makeApp();
    const res = await app(postJson(BATCH, { sha256: [hex("a"), hex("a"), hex("b")] }));
    assert.equal(((await res.json()) as { results: unknown[] }).results.length, 2);
  });

  it("returns 503 (clients degrade gracefully) when storage fails", async () => {
    const failing = new MemoryStore();
    failing.whitelisted = async () => {
      throw new Error("KV outage");
    };
    const { app } = makeApp({ store: failing });
    const res = await app(postJson(BATCH, { sha256: [hex("a")] }));
    assert.equal(res.status, 503);
  });
});

describe("rate limiting", () => {
  it("emits rate-limit headers and 429 + Retry-After once exhausted", async () => {
    let now = 1_000_000;
    const { app } = makeApp({ limiter: new FixedWindowRateLimiter(2, () => now) });
    const headers = { "cf-connecting-ip": "203.0.113.7" };

    const first = await app(postJson(BATCH, { sha256: [hex("a")] }, headers));
    assert.equal(first.headers.get("x-ratelimit-limit"), "2");
    assert.equal(first.headers.get("x-ratelimit-remaining"), "1");
    assert.equal(first.headers.get("x-ratelimit-reset"), "60");
    assert.equal((await app(postJson(BATCH, { sha256: [hex("a")] }, headers))).status, 200);

    const limited = await app(postJson(BATCH, { sha256: [hex("a")] }, headers));
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get("x-ratelimit-remaining"), "0");
    assert.ok(Number(limited.headers.get("retry-after")) >= 1);

    // Other clients are unaffected; the window resets after 60 s.
    const other = await app(postJson(BATCH, { sha256: [hex("a")] }, { "cf-connecting-ip": "198.51.100.1" }));
    assert.equal(other.status, 200);
    now += 60_000;
    assert.equal((await app(postJson(BATCH, { sha256: [hex("a")] }, headers))).status, 200);
  });
});

describe("KV store abstraction", () => {
  it("serves Kill-Switch priority and normalises IOC records from KV", async () => {
    const ks = new FakeKv();
    const iocs = new FakeKv();
    iocs.data.set(hex("1"), JSON.stringify({ threat_name: "Ransom.Test\u0007", severity: "CRITICAL" }));
    iocs.data.set(hex("2"), "{corrupt");
    iocs.data.set(hex("3"), JSON.stringify({ threat_name: "Should.Be.Overridden" }));
    ks.data.set(hex("3"), "{}");
    const app = createApp({
      store: new KvStore(ks, iocs),
      limiter: new FixedWindowRateLimiter(100),
      adminToken: ADMIN_TOKEN,
    });

    const res = await app(postJson(BATCH, { sha256: [hex("1"), hex("2"), hex("3"), hex("4")] }));
    assert.deepEqual(await res.json(), {
      results: [
        { sha256: hex("1"), status: "malicious", threat_name: "Ransom.Test", severity: "critical" },
        { sha256: hex("2"), status: "malicious", threat_name: "Cloud.Reputation.Malicious", severity: "high" },
        { sha256: hex("3"), status: "whitelisted" },
        { sha256: hex("4"), status: "unknown" },
      ],
    });
    // Whitelisted hash is not looked up in the IOC namespace.
    assert.equal(iocs.gets, 3);
  });

  it("normalizeIoc caps names and defaults invalid severities", () => {
    assert.deepEqual(normalizeIoc({ threat_name: "x".repeat(500), severity: "bogus" }), {
      threat_name: "x".repeat(128),
      severity: "high",
    });
    assert.deepEqual(normalizeIoc(null), { threat_name: "Cloud.Reputation.Malicious", severity: "high" });
  });
});
