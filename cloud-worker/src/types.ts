// SPDX-License-Identifier: MPL-2.0

/** Threat severity levels understood by the Rust client (`s8guard-cloud`). */
export type Severity = "low" | "medium" | "high" | "critical";

/** Coarse file type codes — the only metadata besides the hash a client may send. */
export type FileTypeCode = "pe" | "script";

/** A known-malicious indicator of compromise. */
export interface IocRecord {
  threat_name: string;
  severity: Severity;
}

/** Per-hash reputation result returned by `POST /v1/reputation/batch`. */
export type ReputationResult =
  | { sha256: string; status: "whitelisted" }
  | { sha256: string; status: "malicious"; threat_name: string; severity: Severity }
  | { sha256: string; status: "unknown" };

/**
 * Minimal structural subset of a Cloudflare `KVNamespace` (kept local so the Worker has
 * zero runtime/type dependencies and can be unit-tested with an in-memory fake).
 */
export interface KvNamespaceLike {
  get(key: string, options?: { cacheTtl?: number }): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

/** Worker bindings (`wrangler.toml` vars, KV namespaces, secrets). */
export interface Env {
  KILLSWITCH_WHITELIST?: KvNamespaceLike;
  MALICIOUS_IOCS?: KvNamespaceLike;
  /** Secret (`wrangler secret put ADMIN_TOKEN`), at least 32 characters. */
  ADMIN_TOKEN?: string;
  /** Optional path prefix stripped before routing (e.g. `/guard`). */
  ROUTE_PREFIX?: string;
  /** Requests per client per minute (default 120). */
  RATE_LIMIT_PER_MINUTE?: string;
}
