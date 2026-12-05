// SPDX-License-Identifier: MPL-2.0

/** Minimum admin token length; shorter (or missing) tokens disable the admin API. */
export const MIN_ADMIN_TOKEN_LENGTH = 32;

/** Cloudflare Workers extends `SubtleCrypto` with a non-standard `timingSafeEqual`. */
export interface SubtleWithTimingSafeEqual {
  digest(algorithm: AlgorithmIdentifier, data: BufferSource): Promise<ArrayBuffer>;
  timingSafeEqual?: (a: ArrayBuffer | ArrayBufferView, b: ArrayBuffer | ArrayBufferView) => boolean;
}

const encoder = new TextEncoder();

/**
 * Constant-time string comparison.
 *
 * Both inputs are first hashed with SHA-256, so the compared buffers always have the
 * same 32-byte length (neither the token length nor a matching prefix leaks through
 * timing). The digests are compared with `crypto.subtle.timingSafeEqual` on Workers,
 * or with a branch-free XOR accumulator elsewhere (Node tests).
 */
export async function constantTimeEqual(
  a: string,
  b: string,
  subtle: SubtleWithTimingSafeEqual = crypto.subtle as SubtleWithTimingSafeEqual,
): Promise<boolean> {
  const [da, db] = await Promise.all([
    subtle.digest("SHA-256", encoder.encode(a)),
    subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(da, db);
  }
  const va = new Uint8Array(da);
  const vb = new Uint8Array(db);
  let diff = va.length ^ vb.length;
  for (let i = 0; i < va.length; i++) {
    diff |= (va[i] ?? 0) ^ (vb[i] ?? 0);
  }
  return diff === 0;
}

export type AdminAuthResult = "ok" | "unauthorized" | "disabled";

/**
 * Validates `Authorization: Bearer <token>` against the configured admin token.
 * Fails closed: a missing or too-short configured token disables the admin API.
 */
export async function authorizeAdmin(
  request: Request,
  configuredToken: string | undefined,
  subtle?: SubtleWithTimingSafeEqual,
): Promise<AdminAuthResult> {
  if (configuredToken === undefined || configuredToken.length < MIN_ADMIN_TOKEN_LENGTH) {
    return "disabled";
  }
  const header = request.headers.get("authorization") ?? "";
  const match = /^Bearer[ ]+(\S+)$/.exec(header);
  // Always run the comparison (even for a missing/malformed header) to keep timing uniform.
  const presented = match?.[1] ?? "";
  const equal = await constantTimeEqual(presented, configuredToken, subtle);
  return match !== null && equal ? "ok" : "unauthorized";
}
