import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils";
import { canonicalize, contentHash } from "./canonical";
import type { Signature, SignatureEnvelope } from "./envelope";

export interface Ed25519Keypair {
  alg: "ed25519";
  privateKey: string; // hex (32-byte seed)
  publicKey: string;  // hex
}

/**
 * ML-DSA-65 (FIPS 204, NIST security level 3) keypair — the post-quantum half of
 * a hybrid signature. Only the 32-byte `seed` is retained (the full ~4 KB secret
 * key is re-derived on demand), so a keypair stays as compact as an Ed25519 one.
 */
export interface MlDsa65Keypair {
  alg: "ml-dsa-65";
  seed: string;       // hex (32-byte keygen seed)
  publicKey: string;  // hex (~1952 bytes)
}

export type SigningKeypair = Ed25519Keypair | MlDsa65Keypair;
export interface Signer { key: SigningKeypair; keyId: string; }

// ── Ed25519 (classical) ──────────────────────────────────────────────────────

export function generateEd25519(): Ed25519Keypair {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return { alg: "ed25519", privateKey: bytesToHex(priv), publicKey: bytesToHex(pub) };
}

export function signEd25519(payload: unknown, key: Ed25519Keypair, keyId: string): Signature {
  const msg = new TextEncoder().encode(canonicalize(payload));
  const sig = ed25519.sign(msg, hexToBytes(key.privateKey));
  return { alg: "ed25519", keyId, publicKey: key.publicKey, signature: bytesToHex(sig), created: new Date().toISOString() };
}

export function verifyEd25519(payload: unknown, sig: Signature): boolean {
  if (sig.alg !== "ed25519") return false;
  const msg = new TextEncoder().encode(canonicalize(payload));
  try {
    return ed25519.verify(hexToBytes(sig.signature), msg, hexToBytes(sig.publicKey));
  } catch {
    return false;
  }
}

// ── ML-DSA-65 (post-quantum) ─────────────────────────────────────────────────

export function generateMlDsa65(): MlDsa65Keypair {
  const seed = randomBytes(32);
  const { publicKey } = ml_dsa65.keygen(seed);
  return { alg: "ml-dsa-65", seed: bytesToHex(seed), publicKey: bytesToHex(publicKey) };
}

/** Deterministically derive an ML-DSA-65 keypair from a 32-byte hex seed. */
export function mlDsa65FromSeed(seedHex: string): MlDsa65Keypair {
  const { publicKey } = ml_dsa65.keygen(hexToBytes(seedHex));
  return { alg: "ml-dsa-65", seed: seedHex, publicKey: bytesToHex(publicKey) };
}

export function signMlDsa65(payload: unknown, key: MlDsa65Keypair, keyId: string): Signature {
  const msg = new TextEncoder().encode(canonicalize(payload));
  const { secretKey } = ml_dsa65.keygen(hexToBytes(key.seed));
  const sig = ml_dsa65.sign(msg, secretKey);
  return { alg: "ml-dsa-65", keyId, publicKey: key.publicKey, signature: bytesToHex(sig), created: new Date().toISOString() };
}

export function verifyMlDsa65(payload: unknown, sig: Signature): boolean {
  if (sig.alg !== "ml-dsa-65") return false;
  const msg = new TextEncoder().encode(canonicalize(payload));
  try {
    return ml_dsa65.verify(hexToBytes(sig.signature), msg, hexToBytes(sig.publicKey));
  } catch {
    return false;
  }
}

// ── Crypto-agile envelope ────────────────────────────────────────────────────

/** Verify a single signature by dispatching on its declared algorithm. */
export function verifySignature(payload: unknown, sig: Signature): boolean {
  if (sig.alg === "ed25519") return verifyEd25519(payload, sig);
  if (sig.alg === "ml-dsa-65") return verifyMlDsa65(payload, sig);
  return false; // slh-dsa-128s reserved; unknown algs never count as verified
}

function signOne(payload: unknown, signer: Signer): Signature {
  return signer.key.alg === "ed25519"
    ? signEd25519(payload, signer.key, signer.keyId)
    : signMlDsa65(payload, signer.key, signer.keyId);
}

/**
 * Seal a payload into a crypto-agile envelope, signed by one or more keys.
 * Passing both an Ed25519 and an ML-DSA-65 signer yields a HYBRID envelope: it
 * stays verifiable by classical tooling today, and stays unforgeable against a
 * quantum adversary that can later break Ed25519 ("harvest now, forge later").
 */
export function sealEnvelope<T>(payload: T, signers: Signer[]): SignatureEnvelope<T> {
  const signatures = signers.map((s) => signOne(payload, s));
  return { payload, payloadHash: contentHash(payload), signatures };
}

/** Verify every signature in an envelope and the payload-hash binding. */
export function verifyEnvelope(env: SignatureEnvelope): { valid: boolean; verified: number; total: number } {
  let verified = 0;
  for (const s of env.signatures) {
    if (verifySignature(env.payload, s)) verified++;
  }
  const hashOk = contentHash(env.payload) === env.payloadHash;
  const total = env.signatures.length;
  return { valid: hashOk && total > 0 && verified === total, verified, total };
}
