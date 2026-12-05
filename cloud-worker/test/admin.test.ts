// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { authorizeAdmin, constantTimeEqual, type SubtleWithTimingSafeEqual } from "../src/auth.ts";
import worker from "../src/index.ts";
import { KvStore } from "../src/store.ts";
import { ADMIN_TOKEN, BASE, FakeKv, hex, makeApp, postJson } from "./helpers.ts";

const ADMIN = "/v1/admin/killswitch";
const BATCH = "/v1/reputation/batch";

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

describe("constant-time comparison", () => {
  it("matches equal strings and rejects different ones of any length", async () => {
    assert.equal(await constantTimeEqual(ADMIN_TOKEN, ADMIN_TOKEN), true);
    assert.equal(await constantTimeEqual(ADMIN_TOKEN, `${ADMIN_TOKEN.slice(0, -1)}X`), false);
    assert.equal(await constantTimeEqual(ADMIN_TOKEN, ADMIN_TOKEN.slice(0, 10)), false);
    assert.equal(await constantTimeEqual("", ADMIN_TOKEN), false);
    assert.equal(await constantTimeEqual("", ""), true);
  });

  it("delegates to crypto.subtle.timingSafeEqual on equal-length digests when available", async () => {
    const calls: Array<[number, number]> = [];
    const subtle: SubtleWithTimingSafeEqual = {
      digest: (alg, data) => crypto.subtle.digest(alg, data),
      timingSafeEqual: (a, b) => {
        const va = new Uint8Array(a instanceof ArrayBuffer ? a : a.buffer);
        const vb = new Uint8Array(b instanceof ArrayBuffer ? b : b.buffer);
        calls.push([va.byteLength, vb.byteLength]);
        return va.every((byte, i) => byte === vb[i]);
      },
    };
    assert.equal(await constantTimeEqual("short", ADMIN_TOKEN, subtle), false);
    assert.equal(await constantTimeEqual(ADMIN_TOKEN, ADMIN_TOKEN, subtle), true);
    // Inputs of different lengths are compared as two 32-byte SHA-256 digests.
    assert.deepEqual(calls, [
      [32, 32],
      [32, 32],
    ]);
  });

  it("always runs the comparison, even for a missing header", async () => {
    let compares = 0;
    const subtle: SubtleWithTimingSafeEqual = {
      digest: (alg, data) => crypto.subtle.digest(alg, data),
      timingSafeEqual: () => {
        compares += 1;
        return false;
      },
    };
    const req = new Request(`${BASE}${ADMIN}`, { method: "POST" });
    assert.equal(await authorizeAdmin(req, ADMIN_TOKEN, subtle), "unauthorized");
    assert.equal(compares, 1);
  });
});

describe("POST /v1/admin/killswitch", () => {
  it("adds hashes with a valid Bearer token and they win in the next batch lookup", async () => {
    const { app, store } = makeApp({ now: () => new Date("2026-12-05T08:00:00Z") });
    store.iocs.set(hex("e"), { threat_name: "Heuristic.FP", severity: "high" });

    const res = await app(postJson(ADMIN, { sha256: [hex("e"), hex("f")], reason: "FP\u0000 hotfix" }, bearer(ADMIN_TOKEN)));
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { added: 2, added_at: "2026-12-05T08:00:00.000Z" });
    assert.deepEqual(store.killSwitch.get(hex("e")), { reason: "FP hotfix", added_at: "2026-12-05T08:00:00.000Z" });

    const lookup = await app(postJson(BATCH, { sha256: [hex("e")] }));
    assert.deepEqual(await lookup.json(), { results: [{ sha256: hex("e"), status: "whitelisted" }] });
  });

  it("rejects wrong, truncated, missing and non-Bearer credentials with 401", async () => {
    const { app, store } = makeApp();
    const attempts: Record<string, string>[] = [
      bearer("wrong-token-wrong-token-wrong-token-wrong"),
      bearer(ADMIN_TOKEN.slice(0, -1)),
      bearer(`${ADMIN_TOKEN}x`),
      { authorization: `Basic ${ADMIN_TOKEN}` },
      { authorization: `bearer${ADMIN_TOKEN}` },
      {},
    ];
    for (const headers of attempts) {
      const res = await app(postJson(ADMIN, { sha256: [hex("a")] }, headers));
      assert.equal(res.status, 401, `expected 401 for ${JSON.stringify(headers)}`);
      assert.equal(res.headers.get("www-authenticate"), "Bearer");
    }
    assert.equal(store.killSwitch.size, 0);
  });

  it("fails closed (503) when ADMIN_TOKEN is missing or too short", async () => {
    for (const adminToken of [undefined, "", "short-token"]) {
      const { app, store } = makeApp({ adminToken });
      const res = await app(postJson(ADMIN, { sha256: [hex("a")] }, bearer(adminToken ?? "")));
      assert.equal(res.status, 503);
      assert.equal(store.killSwitch.size, 0);
    }
  });

  it("validates the payload (hash format, 50-item limit, 16 KiB, unknown keys)", async () => {
    const { app } = makeApp();
    const auth = bearer(ADMIN_TOKEN);
    const tooMany = Array.from({ length: 51 }, (_, i) => i.toString(16).padStart(64, "0"));
    const cases: Array<[unknown, number, Record<string, string>?]> = [
      [{ sha256: ["C:\\Windows\\System32\\cmd.exe"] }, 400],
      [{ sha256: [hex("A")] }, 400],
      [{ sha256: tooMany }, 400],
      [{ sha256: [hex("a")], note: "x" }, 400],
      [{ sha256: [hex("a")], reason: 7 }, 400],
      [{ sha256: [hex("a")] }, 413, { "content-length": "16385" }],
    ];
    for (const [body, status, extra] of cases) {
      const res = await app(postJson(ADMIN, body, { ...auth, ...(extra ?? {}) }));
      assert.equal(res.status, status, `expected ${status} for ${JSON.stringify(body)}`);
    }
  });

  it("persists Kill-Switch entries through the KV store", async () => {
    const ks = new FakeKv();
    const { app } = makeApp({ store: new KvStore(ks, new FakeKv()) });
    const res = await app(postJson(ADMIN, { sha256: [hex("9")] }, bearer(ADMIN_TOKEN)));
    assert.equal(res.status, 200);
    assert.ok(ks.data.has(hex("9")));
  });
});

describe("Worker entry point", () => {
  it("wires KV bindings, route prefix and admin secret from env", async () => {
    const ks = new FakeKv();
    const iocs = new FakeKv();
    iocs.data.set(hex("7"), JSON.stringify({ threat_name: "Trojan.Env", severity: "medium" }));
    const env = {
      KILLSWITCH_WHITELIST: ks,
      MALICIOUS_IOCS: iocs,
      ADMIN_TOKEN,
      ROUTE_PREFIX: "/guard",
      RATE_LIMIT_PER_MINUTE: "50",
    };
    const lookup = await worker.fetch(postJson(`/guard${BATCH}`, { sha256: [hex("7")] }), env);
    assert.equal(lookup.status, 200);
    assert.deepEqual(await lookup.json(), {
      results: [{ sha256: hex("7"), status: "malicious", threat_name: "Trojan.Env", severity: "medium" }],
    });

    const admin = await worker.fetch(postJson(`/guard${ADMIN}`, { sha256: [hex("7")] }, bearer(ADMIN_TOKEN)), env);
    assert.equal(admin.status, 200);
    const again = await worker.fetch(postJson(`/guard${BATCH}`, { sha256: [hex("7")] }), env);
    assert.deepEqual(await again.json(), { results: [{ sha256: hex("7"), status: "whitelisted" }] });
  });
});
