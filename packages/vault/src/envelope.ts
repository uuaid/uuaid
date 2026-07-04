/**
 * Vault envelope — the portable, crypto-agile ciphertext container for agent
 * memory. Mirrors the philosophy of @uuaid/core's SignatureEnvelope: explicit
 * algorithm identifiers on the wire so ciphers can rotate without breaking
 * stored data ("quantum ready" = the hybrid X25519+ML-KEM-768 recipient mode
 * plus room to swap the AEAD/KDF without a format break).
 *
 * The UUAID service only ever sees this envelope (ciphertext + public
 * parameters). Plaintext and keys never leave the client.
 */

export type VaultMode = "symmetric" | "hybrid-pq";
export type VaultAead = "aes-256-gcm";
export type VaultKdf = "hkdf-sha256";
export type VaultKemAlg = "x25519+ml-kem-768";

export interface VaultKemBlock {
  alg: VaultKemAlg;
  /** Ephemeral X25519 public key, hex (32 bytes). */
  epk: string;
  /** ML-KEM-768 ciphertext, base64 (1088 bytes). */
  kemCt: string;
  /** Recipient key id — sha256 of the recipient public bundle, first 16 hex. */
  recipient: string;
}

export interface VaultEnvelope {
  v: 1;
  mode: VaultMode;
  aead: VaultAead;
  kdf: VaultKdf;
  /** HKDF salt, hex (32 bytes). */
  salt: string;
  /** AEAD nonce, hex (12 bytes). */
  nonce: string;
  /**
   * Authenticated associated data (NOT encrypted, but tamper-bound into the
   * AEAD tag). Callers bind the storage location, e.g. `<agent-uuaid>/<key>`,
   * so a server cannot silently swap envelopes between slots.
   */
  aad?: string;
  /** Ciphertext + GCM tag, base64. */
  ct: string;
  /** Present iff mode === "hybrid-pq". */
  kem?: VaultKemBlock;
}

export const VAULT_INFO = "uuaid-vault-v1";

/** Key-string prefixes (UX affordance, like API keys' `uuaid_live_…`). */
export const VAULT_KEY_PREFIX = "uvk_"; // symmetric vault key (64 hex)
export const VAULT_PUBLIC_PREFIX = "uvpk_"; // recipient public bundle (b64url)
export const VAULT_SECRET_PREFIX = "uvsk_"; // recipient secret bundle (b64url)

export function isVaultEnvelope(x: unknown): x is VaultEnvelope {
  if (typeof x !== "object" || x === null) return false;
  const e = x as Record<string, unknown>;
  return (
    e.v === 1 &&
    (e.mode === "symmetric" || e.mode === "hybrid-pq") &&
    e.aead === "aes-256-gcm" &&
    e.kdf === "hkdf-sha256" &&
    typeof e.salt === "string" &&
    typeof e.nonce === "string" &&
    typeof e.ct === "string" &&
    (e.mode === "symmetric" || typeof e.kem === "object")
  );
}
