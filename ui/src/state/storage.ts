// SPDX-License-Identifier: MPL-2.0
// Defensive localStorage helpers: every read is shape-checked and falls back to
// a default, so a corrupted/tampered value can never crash the dashboard.

export const KEYS = {
  persona: "s8guard.persona",
  lang: "s8guard.lang",
  history: "s8guard.scanHistory.v1",
  threats: "s8guard.threats.v1",
  updateLog: "s8guard.updateLog.v1",
  lastCheck: "s8guard.lastUpdateCheck.v1",
} as const;

export function loadString<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const v = window.localStorage.getItem(key);
    return v !== null && (allowed as readonly string[]).includes(v) ? (v as T) : fallback;
  } catch {
    return fallback;
  }
}

export function loadJson<T>(key: string, guard: (v: unknown) => v is T, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw || raw.length > 2_000_000) return fallback;
    const parsed: unknown = JSON.parse(raw);
    return guard(parsed) ? parsed : fallback;
  } catch {
    return fallback;
  }
}

export function save(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, typeof value === "string" ? value : JSON.stringify(value));
  } catch {
    // Quota exceeded / storage disabled: preferences simply are not persisted.
  }
}

export const isArray = (v: unknown): v is unknown[] => Array.isArray(v);
export const isNumber = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
