// SPDX-License-Identifier: MPL-2.0

/**
 * Studio0808 Guard zero-cost edge reputation Worker (FC-11).
 *
 * - `POST /v1/reputation/batch`  — up to 50 lowercase 64-hex SHA-256 digests, 16 KiB
 *   body cap; Kill-Switch whitelist first (`whitelisted`), then malicious IOCs
 *   (`malicious` + `threat_name` + `severity`), else `unknown`.
 * - `POST /v1/admin/killswitch` — Bearer-token protected (constant-time compare)
 *   emergency false-positive whitelist.
 *
 * Privacy: the Worker never logs request bodies, hashes, or client IPs.
 */

import { createApp } from "./app.ts";
import { FixedWindowRateLimiter, parseRateLimit } from "./rateLimit.ts";
import { KvStore, MemoryStore, type ReputationStore } from "./store.ts";
import type { Env } from "./types.ts";

export { createApp } from "./app.ts";
export { constantTimeEqual, authorizeAdmin } from "./auth.ts";
export { KvStore, MemoryStore } from "./store.ts";
export { FixedWindowRateLimiter } from "./rateLimit.ts";

// Per-isolate state (Workers reuse isolates across requests).
let limiter: FixedWindowRateLimiter | undefined;
let devStore: MemoryStore | undefined;

function storeFor(env: Env): ReputationStore {
  if (env.KILLSWITCH_WHITELIST !== undefined && env.MALICIOUS_IOCS !== undefined) {
    return new KvStore(env.KILLSWITCH_WHITELIST, env.MALICIOUS_IOCS);
  }
  // `wrangler dev` without KV bindings: ephemeral in-memory store.
  devStore ??= new MemoryStore();
  return devStore;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    limiter ??= new FixedWindowRateLimiter(parseRateLimit(env.RATE_LIMIT_PER_MINUTE));
    const app = createApp({
      store: storeFor(env),
      limiter,
      adminToken: env.ADMIN_TOKEN,
      routePrefix: env.ROUTE_PREFIX ?? "",
    });
    return app(request);
  },
};
