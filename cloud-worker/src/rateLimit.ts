// SPDX-License-Identifier: MPL-2.0

/** Default requests per client per minute. */
export const DEFAULT_RATE_LIMIT_PER_MINUTE = 120;
const WINDOW_MS = 60_000;
/** Upper bound on tracked clients per isolate (memory safety). */
const MAX_TRACKED_CLIENTS = 10_000;

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Seconds until the current window resets. */
  resetSeconds: number;
}

/**
 * Best-effort fixed-window limiter held in isolate memory (free tier: no Durable
 * Objects). Client keys are kept only in memory for the current window and are never
 * logged or persisted. For hard global limits, add a Cloudflare WAF rate-limit rule.
 */
export class FixedWindowRateLimiter {
  private readonly limit: number;
  private readonly now: () => number;
  private readonly windows = new Map<string, { start: number; count: number }>();

  constructor(limit: number, now: () => number = Date.now) {
    this.limit = Math.max(1, Math.floor(limit));
    this.now = now;
  }

  check(clientKey: string): RateLimitDecision {
    const now = this.now();
    let win = this.windows.get(clientKey);
    if (win === undefined || now - win.start >= WINDOW_MS) {
      if (win === undefined && this.windows.size >= MAX_TRACKED_CLIENTS) {
        this.evictExpired(now);
      }
      win = { start: now, count: 0 };
      this.windows.set(clientKey, win);
    }
    win.count += 1;
    const allowed = win.count <= this.limit;
    return {
      allowed,
      limit: this.limit,
      remaining: Math.max(0, this.limit - win.count),
      resetSeconds: Math.max(1, Math.ceil((win.start + WINDOW_MS - now) / 1000)),
    };
  }

  private evictExpired(now: number): void {
    for (const [key, win] of this.windows) {
      if (now - win.start >= WINDOW_MS) this.windows.delete(key);
    }
    if (this.windows.size >= MAX_TRACKED_CLIENTS) {
      this.windows.clear();
    }
  }
}

/** Parses `RATE_LIMIT_PER_MINUTE`, falling back to the default on invalid input. */
export function parseRateLimit(raw: string | undefined): number {
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : DEFAULT_RATE_LIMIT_PER_MINUTE;
}
