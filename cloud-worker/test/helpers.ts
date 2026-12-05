// SPDX-License-Identifier: MPL-2.0

import { createApp, type AppDeps } from "../src/app.ts";
import { FixedWindowRateLimiter } from "../src/rateLimit.ts";
import { MemoryStore } from "../src/store.ts";
import type { KvNamespaceLike } from "../src/types.ts";

export const ADMIN_TOKEN = "test-admin-token-0123456789-abcdefghijklmnop";
export const BASE = "https://edge.test";

export function hex(c: string): string {
  return c.repeat(64);
}

export function makeApp(overrides: Partial<AppDeps> = {}): {
  app: (request: Request) => Promise<Response>;
  store: MemoryStore;
} {
  const store = new MemoryStore();
  const deps: AppDeps = {
    store,
    limiter: new FixedWindowRateLimiter(1000),
    adminToken: ADMIN_TOKEN,
    routePrefix: "",
    ...overrides,
  };
  return { app: createApp(deps), store: deps.store instanceof MemoryStore ? deps.store : store };
}

export function postJson(
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
): Request {
  return new Request(`${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

/** In-memory fake of the Cloudflare KV namespace subset used by `KvStore`. */
export class FakeKv implements KvNamespaceLike {
  readonly data = new Map<string, string>();
  gets = 0;

  async get(key: string): Promise<string | null> {
    this.gets += 1;
    return this.data.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.data.set(key, value);
  }
}
