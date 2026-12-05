// SPDX-License-Identifier: MPL-2.0

import type { FileTypeCode } from "./types.ts";

/** Maximum accepted request body size (16 KiB). */
export const MAX_BODY_BYTES = 16 * 1024;

/** Maximum hashes per batch request (matches `s8guard_cloud::MAX_BATCH_SIZE`). */
export const MAX_BATCH_SIZE = 50;

/** Strict lowercase 64-hex SHA-256 (Zero-PII contract shared with the Rust client). */
export const SHA256_RE = /^[0-9a-f]{64}$/;

const FILE_TYPES: ReadonlySet<string> = new Set<FileTypeCode>(["pe", "script"]);

export type BodyResult =
  | { ok: true; text: string }
  | { ok: false; status: 400 | 413; error: string };

/**
 * Reads a request body while enforcing `maxBytes` both on the declared
 * `Content-Length` (rejected before reading) and on the actual streamed bytes
 * (chunked uploads cannot bypass the cap).
 */
export async function readBodyCapped(request: Request, maxBytes: number): Promise<BodyResult> {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (!Number.isInteger(length) || length < 0) {
      return { ok: false, status: 400, error: "invalid content-length" };
    }
    if (length > maxBytes) {
      return { ok: false, status: 413, error: `request body exceeds ${maxBytes} bytes` };
    }
  }
  if (request.body === null) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return { ok: false, status: 413, error: `request body exceeds ${maxBytes} bytes` };
    }
    chunks.push(value);
  }

  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true }).decode(joined) };
  } catch {
    return { ok: false, status: 400, error: "request body is not valid UTF-8" };
  }
}

export type HashListResult =
  | { ok: true; hashes: string[] }
  | { ok: false; status: 400; error: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Rejects objects carrying any key outside `allowed` (server-side Zero-PII guard). */
function hasOnlyKeys(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(obj).every((key) => allowed.includes(key));
}

function validateHashList(raw: unknown[]): HashListResult {
  if (raw.length === 0) {
    return { ok: false, status: 400, error: "at least one sha256 is required" };
  }
  if (raw.length > MAX_BATCH_SIZE) {
    return { ok: false, status: 400, error: `at most ${MAX_BATCH_SIZE} hashes per request` };
  }
  const unique = new Set<string>();
  for (const value of raw) {
    if (typeof value !== "string" || !SHA256_RE.test(value)) {
      // Never echo the offending value back (it could be a leaked local path).
      return { ok: false, status: 400, error: "every sha256 must match ^[0-9a-f]{64}$" };
    }
    unique.add(value);
  }
  return { ok: true, hashes: [...unique] };
}

/**
 * Parses a reputation batch body. Accepted shapes (no other keys allowed):
 * - `{"items":[{"sha256":"<64-hex>","type":"pe"|"script"}]}` (Rust client format)
 * - `{"sha256":["<64-hex>", ...]}`
 */
export function parseReputationRequest(text: string): HashListResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "body must be valid JSON" };
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, status: 400, error: "body must be a JSON object" };
  }

  if (Array.isArray(parsed["items"]) && hasOnlyKeys(parsed, ["items"])) {
    const hashes: unknown[] = [];
    for (const item of parsed["items"]) {
      if (!isPlainObject(item) || !hasOnlyKeys(item, ["sha256", "type"])) {
        return { ok: false, status: 400, error: "items accept only sha256 and type" };
      }
      const type = item["type"];
      if (type !== undefined && (typeof type !== "string" || !FILE_TYPES.has(type))) {
        return { ok: false, status: 400, error: "type must be 'pe' or 'script'" };
      }
      hashes.push(item["sha256"]);
    }
    return validateHashList(hashes);
  }
  if (Array.isArray(parsed["sha256"]) && hasOnlyKeys(parsed, ["sha256"])) {
    return validateHashList(parsed["sha256"]);
  }
  return {
    ok: false,
    status: 400,
    error: "expected {\"items\":[{\"sha256\",\"type\"}]} or {\"sha256\":[...]}",
  };
}

export type KillSwitchRequest =
  | { ok: true; hashes: string[]; reason: string }
  | { ok: false; status: 400; error: string };

/** Maximum stored length of an admin-supplied Kill-Switch reason. */
export const MAX_REASON_CHARS = 200;

/** Parses `{"sha256":[...], "reason"?: "..."}` for the admin Kill-Switch endpoint. */
export function parseKillSwitchRequest(text: string): KillSwitchRequest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "body must be valid JSON" };
  }
  if (
    !isPlainObject(parsed) ||
    !Array.isArray(parsed["sha256"]) ||
    !hasOnlyKeys(parsed, ["sha256", "reason"])
  ) {
    return { ok: false, status: 400, error: "expected {\"sha256\":[...],\"reason\"?:string}" };
  }
  const reasonRaw = parsed["reason"];
  if (reasonRaw !== undefined && typeof reasonRaw !== "string") {
    return { ok: false, status: 400, error: "reason must be a string" };
  }
  const list = validateHashList(parsed["sha256"]);
  if (!list.ok) return list;
  // eslint-disable-next-line no-control-regex
  const reason = (reasonRaw ?? "").replace(/[\u0000-\u001f\u007f]/g, "").slice(0, MAX_REASON_CHARS);
  return { ok: true, hashes: list.hashes, reason };
}
