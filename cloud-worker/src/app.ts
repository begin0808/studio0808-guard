// SPDX-License-Identifier: MPL-2.0

import { authorizeAdmin, type SubtleWithTimingSafeEqual } from "./auth.ts";
import { FixedWindowRateLimiter, type RateLimitDecision } from "./rateLimit.ts";
import type { ReputationStore } from "./store.ts";
import type { ReputationResult } from "./types.ts";
import {
  MAX_BODY_BYTES,
  parseKillSwitchRequest,
  parseReputationRequest,
  readBodyCapped,
} from "./validation.ts";

export const ROUTE_REPUTATION_BATCH = "/v1/reputation/batch";
export const ROUTE_ADMIN_KILLSWITCH = "/v1/admin/killswitch";

/** Permanent FC-12 guard: 0-byte empty-file SHA-256 can never be returned as malicious. */
export const EMPTY_FILE_SHA256 =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/** Dependencies injected into the request handler (real bindings or test fakes). */
export interface AppDeps {
  store: ReputationStore;
  limiter: FixedWindowRateLimiter;
  adminToken: string | undefined;
  routePrefix?: string;
  now?: () => Date;
  subtle?: SubtleWithTimingSafeEqual;
}

const BASE_HEADERS: Readonly<Record<string, string>> = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...BASE_HEADERS, ...extra },
  });
}

function rateLimitHeaders(decision: RateLimitDecision): Record<string, string> {
  const headers: Record<string, string> = {
    "x-ratelimit-limit": String(decision.limit),
    "x-ratelimit-remaining": String(decision.remaining),
    "x-ratelimit-reset": String(decision.resetSeconds),
  };
  if (!decision.allowed) headers["retry-after"] = String(decision.resetSeconds);
  return headers;
}

/** Strips an optional deployment prefix (e.g. `/guard`) from the request path. */
export function normalizePath(pathname: string, prefix: string | undefined): string {
  const p = (prefix ?? "").replace(/\/+$/, "");
  if (p.length > 0 && p.startsWith("/") && (pathname === p || pathname.startsWith(`${p}/`))) {
    return pathname.slice(p.length) || "/";
  }
  return pathname;
}

function isJsonContentType(request: Request): boolean {
  const ct = request.headers.get("content-type") ?? "";
  return ct.split(";")[0]?.trim().toLowerCase() === "application/json";
}

/** Client key for rate limiting only (kept in isolate memory, never logged). */
function clientKey(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "anonymous";
}

async function handleReputationBatch(
  request: Request,
  deps: AppDeps,
  rl: Record<string, string>,
): Promise<Response> {
  const body = await readBodyCapped(request, MAX_BODY_BYTES);
  if (!body.ok) return json(body.status, { error: body.error }, rl);

  const parsed = parseReputationRequest(body.text);
  if (!parsed.ok) return json(parsed.status, { error: parsed.error }, rl);

  // 1. Kill-Switch whitelist always wins (global 5-minute false-positive fix).
  const whitelisted = await deps.store.whitelisted(parsed.hashes);
  // 2. Only non-whitelisted (and non-0-byte) hashes are checked against malicious IOCs.
  const remaining = parsed.hashes.filter((h) => h !== EMPTY_FILE_SHA256 && !whitelisted.has(h));
  const iocs = remaining.length > 0 ? await deps.store.maliciousIocs(remaining) : new Map();

  const results: ReputationResult[] = parsed.hashes.map((sha256) => {
    if (sha256 === EMPTY_FILE_SHA256) return { sha256, status: "unknown" };
    if (whitelisted.has(sha256)) return { sha256, status: "whitelisted" };
    const ioc = iocs.get(sha256);
    if (ioc !== undefined) {
      return { sha256, status: "malicious", threat_name: ioc.threat_name, severity: ioc.severity };
    }
    return { sha256, status: "unknown" };
  });
  return json(200, { results }, rl);
}

async function handleAdminKillSwitch(
  request: Request,
  deps: AppDeps,
  rl: Record<string, string>,
): Promise<Response> {
  const auth = await authorizeAdmin(request, deps.adminToken, deps.subtle);
  if (auth === "disabled") {
    return json(503, { error: "admin API disabled (ADMIN_TOKEN not configured)" }, rl);
  }
  if (auth === "unauthorized") {
    return json(401, { error: "unauthorized" }, { ...rl, "www-authenticate": "Bearer" });
  }
  if (!isJsonContentType(request)) {
    return json(415, { error: "content-type must be application/json" }, rl);
  }
  const body = await readBodyCapped(request, MAX_BODY_BYTES);
  if (!body.ok) return json(body.status, { error: body.error }, rl);

  const parsed = parseKillSwitchRequest(body.text);
  if (!parsed.ok) return json(parsed.status, { error: parsed.error }, rl);

  const addedAt = (deps.now?.() ?? new Date()).toISOString();
  await deps.store.addKillSwitch(parsed.hashes, parsed.reason, addedAt);
  return json(200, { added: parsed.hashes.length, added_at: addedAt }, rl);
}

/** Builds the Worker request handler. */
export function createApp(deps: AppDeps): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    let path: string;
    try {
      path = normalizePath(new URL(request.url).pathname, deps.routePrefix);
    } catch {
      return json(400, { error: "invalid URL" });
    }

    if (path !== ROUTE_REPUTATION_BATCH && path !== ROUTE_ADMIN_KILLSWITCH) {
      return json(404, { error: "not found" });
    }
    if (request.method !== "POST") {
      return json(405, { error: "method not allowed" }, { allow: "POST" });
    }

    const decision = deps.limiter.check(clientKey(request));
    const rl = rateLimitHeaders(decision);
    if (!decision.allowed) {
      return json(429, { error: "rate limit exceeded" }, rl);
    }

    try {
      if (path === ROUTE_ADMIN_KILLSWITCH) {
        return await handleAdminKillSwitch(request, deps, rl);
      }
      if (!isJsonContentType(request)) {
        return json(415, { error: "content-type must be application/json" }, rl);
      }
      return await handleReputationBatch(request, deps, rl);
    } catch {
      // Storage outage: clients degrade gracefully to their local engine.
      return json(503, { error: "temporarily unavailable" }, rl);
    }
  };
}
