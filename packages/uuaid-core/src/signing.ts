import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import { canonicalize, contentHash } from "./canonical";
import type { Signature, SignatureEnvelope } from "./envelope";

export interface Ed25519Keypair {
  alg: "ed25519";
  privateKey: string; // hex
  publicKey: string;  // hex
}

export function generateEd25519(): Ed25519Keypair {
  const priv = ed25519.utils.randomPrivateKey();
  const pub = ed25519.getPublicKey(priv);
  return { alg: "ed25519", privateKey: bytesToHex(priv), publicKey: bytesToHex(pub) };
}

export function signEd25519(payload: unknown, key: Ed25519Keypair, keyId: string): Signature {
  const msg = new TextEncoder().encode(canonicalize(payload));
  const sig = ed25519.sign(msg, hexToBytes(key.privateKey));
  return {
    alg: "ed25519",
    keyId,
    publicKey: key.publicKey,
    signature: bytesToHex(sig),
    created: new Date().toISOString(),
  };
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

/** Seal a payload into a crypto-agile envelope, signed by one or more keys. */
export function sealEnvelope<T>(
  payload: T,
  signers: Array<{ key: Ed25519Keypair; keyId: string }>,
): SignatureEnvelope<T> {
  const signatures = signers.map(({ key, keyId }) => signEd25519(payload, key, keyId));
  return { payload, payloadHash: contentHash(payload), signatures };
}

/** Verify every signature in an envelope and the payload hash binding. */
export function verifyEnvelope(env: SignatureEnvelope): { valid: boolean; verified: number; total: number } {
  let verified = 0;
  for (const s of env.signatures) {
    if (s.alg === "ed25519" && verifyEd25519(env.payload, s)) verified++;
  }
  const hashOk = contentHash(env.payload) === env.payloadHash;
  const total = env.signatures.length;
  return { valid: hashOk && total > 0 && verified === total, verified, total };
}
