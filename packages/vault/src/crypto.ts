import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, concatBytes, utf8ToBytes, randomBytes } from "@noble/hashes/utils.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  VAULT_INFO,
  VAULT_KEY_PREFIX,
  VAULT_PUBLIC_PREFIX,
  VAULT_SECRET_PREFIX,
  type VaultEnvelope,
} from "./envelope";

// ── encoding helpers (node + browser safe, no Buffer) ──
function b64encode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  // btoa exists in browsers and node >= 16
  return btoa(s);
}
function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlEncode(b: Uint8Array): string {
  return b64encode(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return b64decode(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
}

function toBytes(data: Uint8Array | string): Uint8Array {
  return typeof data === "string" ? utf8ToBytes(data) : data;
}

function deriveKey(ikm: Uint8Array, salt: Uint8Array, aad?: string): Uint8Array {
  const info = aad ? `${VAULT_INFO}:${aad}` : VAULT_INFO;
  return hkdf(sha256, ikm, salt, utf8ToBytes(info), 32);
}

function seal(ikm: Uint8Array, plaintext: Uint8Array, aad?: string): Pick<VaultEnvelope, "salt" | "nonce" | "ct" | "aad"> {
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const key = deriveKey(ikm, salt, aad);
  const cipher = aad ? gcm(key, nonce, utf8ToBytes(aad)) : gcm(key, nonce);
  const ct = cipher.encrypt(plaintext);
  return { salt: bytesToHex(salt), nonce: bytesToHex(nonce), ct: b64encode(ct), ...(aad ? { aad } : {}) };
}

function open(ikm: Uint8Array, env: VaultEnvelope, expectedAad?: string): Uint8Array {
  // Fail CLOSED on slot binding: if the envelope claims an aad, the caller MUST
  // assert the expected value. Otherwise a malicious storage server could swap
  // envelopes between slots and we'd verify against the envelope's OWN claimed
  // aad (self-attestation), silently returning the wrong secret. Requiring the
  // caller to supply the expected aad anchors the binding to external truth.
  if (env.aad !== undefined && expectedAad === undefined) {
    throw new Error("vault: this envelope is slot-bound (aad set); pass the expected aad to decrypt");
  }
  if (expectedAad !== undefined && env.aad !== expectedAad) {
    throw new Error(`vault aad mismatch: envelope carries "${env.aad ?? ""}", expected "${expectedAad}"`);
  }
  const aad = expectedAad ?? env.aad;
  const key = deriveKey(ikm, hexToBytes(env.salt), aad);
  const cipher = aad ? gcm(key, hexToBytes(env.nonce), utf8ToBytes(aad)) : gcm(key, hexToBytes(env.nonce));
  return cipher.decrypt(b64decode(env.ct));
}

// ─────────────────────────────────────────────────────────────────────────────
// Symmetric mode — a single vault key the agent (or its operator) holds.
// ─────────────────────────────────────────────────────────────────────────────

/** Generate a fresh symmetric vault key: `uvk_<64 hex>` (32 random bytes). */
export function generateVaultKey(): string {
  return VAULT_KEY_PREFIX + bytesToHex(randomBytes(32));
}

function parseVaultKey(vaultKey: string): Uint8Array {
  if (!vaultKey.startsWith(VAULT_KEY_PREFIX)) throw new Error("vault key must start with uvk_");
  const hex = vaultKey.slice(VAULT_KEY_PREFIX.length);
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("vault key must be uvk_ + 64 hex chars");
  return hexToBytes(hex);
}

/** Encrypt an item under a symmetric vault key. `aad` should bind the storage slot. */
export function encryptItem(vaultKey: string, data: Uint8Array | string, opts?: { aad?: string }): VaultEnvelope {
  const sealed = seal(parseVaultKey(vaultKey), toBytes(data), opts?.aad);
  return { v: 1, mode: "symmetric", aead: "aes-256-gcm", kdf: "hkdf-sha256", ...sealed };
}

/** Decrypt a symmetric envelope. Pass the same `aad` used at encrypt time. */
export function decryptItem(vaultKey: string, env: VaultEnvelope, opts?: { aad?: string }): Uint8Array {
  if (env.mode !== "symmetric") throw new Error(`expected symmetric envelope, got ${env.mode}`);
  return open(parseVaultKey(vaultKey), env, opts?.aad);
}

/** Convenience: decrypt to a UTF-8 string. */
export function decryptItemText(vaultKey: string, env: VaultEnvelope, opts?: { aad?: string }): string {
  return new TextDecoder().decode(decryptItem(vaultKey, env, opts));
}

// ─────────────────────────────────────────────────────────────────────────────
// Hybrid post-quantum recipient mode — encrypt TO an agent's public bundle.
// Shared secret = HKDF over X25519(ecdh) || ML-KEM-768(encapsulation), so an
// attacker must break BOTH the classical and the post-quantum half.
// ─────────────────────────────────────────────────────────────────────────────

export interface RecipientKeypair {
  /** `uvpk_<b64url>` — X25519 pk (32B) || ML-KEM-768 pk (1184B). Shareable. */
  publicBundle: string;
  /** `uvsk_<b64url>` — X25519 sk (32B) || ML-KEM-768 sk (2400B). Keep secret. */
  secretBundle: string;
}

const X25519_PK = 32;
const X25519_SK = 32;
const MLKEM_PK = 1184;
const MLKEM_SK = 2400;

/** Generate a hybrid recipient keypair (X25519 + ML-KEM-768). */
export function generateRecipientKeypair(): RecipientKeypair {
  const xsk = x25519.utils.randomSecretKey();
  const xpk = x25519.getPublicKey(xsk);
  const kem = ml_kem768.keygen();
  return {
    publicBundle: VAULT_PUBLIC_PREFIX + b64urlEncode(concatBytes(xpk, kem.publicKey)),
    secretBundle: VAULT_SECRET_PREFIX + b64urlEncode(concatBytes(xsk, kem.secretKey)),
  };
}

function parsePublicBundle(bundle: string): { xpk: Uint8Array; kempk: Uint8Array } {
  if (!bundle.startsWith(VAULT_PUBLIC_PREFIX)) throw new Error("recipient public bundle must start with uvpk_");
  const raw = b64urlDecode(bundle.slice(VAULT_PUBLIC_PREFIX.length));
  if (raw.length !== X25519_PK + MLKEM_PK) throw new Error(`bad public bundle length ${raw.length}`);
  return { xpk: raw.slice(0, X25519_PK), kempk: raw.slice(X25519_PK) };
}

function parseSecretBundle(bundle: string): { xsk: Uint8Array; kemsk: Uint8Array } {
  if (!bundle.startsWith(VAULT_SECRET_PREFIX)) throw new Error("recipient secret bundle must start with uvsk_");
  const raw = b64urlDecode(bundle.slice(VAULT_SECRET_PREFIX.length));
  if (raw.length !== X25519_SK + MLKEM_SK) throw new Error(`bad secret bundle length ${raw.length}`);
  return { xsk: raw.slice(0, X25519_SK), kemsk: raw.slice(X25519_SK) };
}

/** Short stable id for a recipient bundle (first 16 hex of sha256). */
export function recipientKeyId(publicBundle: string): string {
  return bytesToHex(sha256(utf8ToBytes(publicBundle))).slice(0, 16);
}

/** Encrypt an item TO a recipient's public bundle (hybrid PQ). */
export function encryptForRecipient(publicBundle: string, data: Uint8Array | string, opts?: { aad?: string }): VaultEnvelope {
  const { xpk, kempk } = parsePublicBundle(publicBundle);
  const eskEphemeral = x25519.utils.randomSecretKey();
  const epk = x25519.getPublicKey(eskEphemeral);
  const ss1 = x25519.getSharedSecret(eskEphemeral, xpk);
  const { cipherText, sharedSecret: ss2 } = ml_kem768.encapsulate(kempk);
  const ikm = concatBytes(ss1, ss2);
  const sealed = seal(ikm, toBytes(data), opts?.aad);
  return {
    v: 1,
    mode: "hybrid-pq",
    aead: "aes-256-gcm",
    kdf: "hkdf-sha256",
    ...sealed,
    kem: {
      alg: "x25519+ml-kem-768",
      epk: bytesToHex(epk),
      kemCt: b64encode(cipherText),
      recipient: recipientKeyId(publicBundle),
    },
  };
}

/** Decrypt a hybrid envelope with the recipient's secret bundle. */
export function decryptAsRecipient(secretBundle: string, env: VaultEnvelope, opts?: { aad?: string }): Uint8Array {
  if (env.mode !== "hybrid-pq" || !env.kem) throw new Error(`expected hybrid-pq envelope, got ${env.mode}`);
  if (env.kem.alg !== "x25519+ml-kem-768") throw new Error(`unsupported kem alg ${env.kem.alg}`);
  const { xsk, kemsk } = parseSecretBundle(secretBundle);
  const ss1 = x25519.getSharedSecret(xsk, hexToBytes(env.kem.epk));
  const ss2 = ml_kem768.decapsulate(b64decode(env.kem.kemCt), kemsk);
  return open(concatBytes(ss1, ss2), env, opts?.aad);
}

/** Convenience: decrypt to a UTF-8 string. */
export function decryptAsRecipientText(secretBundle: string, env: VaultEnvelope, opts?: { aad?: string }): string {
  return new TextDecoder().decode(decryptAsRecipient(secretBundle, env, opts));
}
