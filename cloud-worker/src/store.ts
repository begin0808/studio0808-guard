// SPDX-License-Identifier: MPL-2.0

import type { IocRecord, KvNamespaceLike, Severity } from "./types.ts";

/** Storage abstraction over the Kill-Switch whitelist and the malicious IOC table. */
export interface ReputationStore {
  /** Returns the subset of `hashes` present in `killswitch_whitelist`. */
  whitelisted(hashes: readonly string[]): Promise<Set<string>>;
  /** Returns IOC records for the subset of `hashes` present in `malicious_iocs`. */
  maliciousIocs(hashes: readonly string[]): Promise<Map<string, IocRecord>>;
  /** Adds hashes to the Kill-Switch whitelist. */
  addKillSwitch(hashes: readonly string[], reason: string, addedAt: string): Promise<void>;
}

const SEVERITIES: ReadonlySet<string> = new Set<Severity>(["low", "medium", "high", "critical"]);
const MAX_THREAT_NAME_CHARS = 128;
const DEFAULT_THREAT_NAME = "Cloud.Reputation.Malicious";

/** Normalises a stored IOC value; a present-but-corrupt entry stays malicious. */
export function normalizeIoc(raw: unknown): IocRecord {
  const obj = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
  const nameRaw = typeof obj["threat_name"] === "string" ? obj["threat_name"] : "";
  // eslint-disable-next-line no-control-regex
  const name = nameRaw.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, MAX_THREAT_NAME_CHARS);
  const sevRaw = typeof obj["severity"] === "string" ? obj["severity"].toLowerCase() : "";
  return {
    threat_name: name.length > 0 ? name : DEFAULT_THREAT_NAME,
    severity: SEVERITIES.has(sevRaw) ? (sevRaw as Severity) : "high",
  };
}

/** In-memory store (unit tests and `wrangler dev` without KV bindings). */
export class MemoryStore implements ReputationStore {
  readonly killSwitch = new Map<string, { reason: string; added_at: string }>();
  readonly iocs = new Map<string, IocRecord>();

  async whitelisted(hashes: readonly string[]): Promise<Set<string>> {
    return new Set(hashes.filter((h) => this.killSwitch.has(h)));
  }

  async maliciousIocs(hashes: readonly string[]): Promise<Map<string, IocRecord>> {
    const out = new Map<string, IocRecord>();
    for (const h of hashes) {
      const rec = this.iocs.get(h);
      if (rec !== undefined) out.set(h, rec);
    }
    return out;
  }

  async addKillSwitch(hashes: readonly string[], reason: string, addedAt: string): Promise<void> {
    for (const h of hashes) this.killSwitch.set(h, { reason, added_at: addedAt });
  }
}

/** Edge-cache TTL (seconds) for KV reads; 60 s is the Cloudflare minimum. */
export const KV_READ_CACHE_TTL_SECONDS = 60;

/**
 * Cloudflare KV-backed store. Keys are lowercase 64-hex SHA-256 digests.
 * KV propagates writes globally within ~60 s, well inside the 5-minute Kill-Switch SLO.
 */
export class KvStore implements ReputationStore {
  private readonly killSwitchKv: KvNamespaceLike;
  private readonly iocKv: KvNamespaceLike;

  constructor(killSwitchKv: KvNamespaceLike, iocKv: KvNamespaceLike) {
    this.killSwitchKv = killSwitchKv;
    this.iocKv = iocKv;
  }

  async whitelisted(hashes: readonly string[]): Promise<Set<string>> {
    const values = await Promise.all(
      hashes.map((h) => this.killSwitchKv.get(h, { cacheTtl: KV_READ_CACHE_TTL_SECONDS })),
    );
    return new Set(hashes.filter((_, i) => values[i] !== null && values[i] !== undefined));
  }

  async maliciousIocs(hashes: readonly string[]): Promise<Map<string, IocRecord>> {
    const values = await Promise.all(
      hashes.map((h) => this.iocKv.get(h, { cacheTtl: KV_READ_CACHE_TTL_SECONDS })),
    );
    const out = new Map<string, IocRecord>();
    hashes.forEach((h, i) => {
      const raw = values[i];
      if (raw === null || raw === undefined) return;
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = null;
      }
      out.set(h, normalizeIoc(parsed));
    });
    return out;
  }

  async addKillSwitch(hashes: readonly string[], reason: string, addedAt: string): Promise<void> {
    const value = JSON.stringify({ reason, added_at: addedAt });
    await Promise.all(hashes.map((h) => this.killSwitchKv.put(h, value)));
  }
}
