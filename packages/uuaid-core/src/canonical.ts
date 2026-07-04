import canonicalizeJCS from "canonicalize";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";

/** RFC 8785 JSON Canonicalization Scheme — stable bytes for hashing/signing. */
export function canonicalize(value: unknown): string {
  const out = canonicalizeJCS(value);
  if (out === undefined) throw new Error("cannot canonicalize value");
  return out;
}

export function sha256Hex(data: string | Uint8Array): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bytesToHex(sha256(bytes));
}

/** Content hash of any JSON value: sha256(JCS(value)), 0x-prefixed for on-chain use. */
export function contentHash(value: unknown): string {
  return "0x" + sha256Hex(canonicalize(value));
}
