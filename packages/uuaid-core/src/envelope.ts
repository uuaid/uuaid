/** Signature algorithms. Classical now; ML-DSA / SLH-DSA reserved for hybrid PQ. */
export type SignatureAlg = "ed25519" | "ml-dsa-65" | "slh-dsa-128s";

export interface Signature {
  alg: SignatureAlg;
  keyId: string;       // e.g. did:web:registry.uuaid.org#key-1
  publicKey: string;   // hex
  signature: string;   // hex
  created: string;     // ISO 8601
}

/**
 * Crypto-agile signature envelope: a payload plus 1..N signatures.
 * Hybrid records carry both a classical and a post-quantum signature.
 */
export interface SignatureEnvelope<T = unknown> {
  payload: T;
  payloadHash: string; // 0x-sha256 of JCS(payload)
  signatures: Signature[];
}

export function isHybrid(env: SignatureEnvelope): boolean {
  const algs = new Set(env.signatures.map((s) => s.alg));
  const hasClassical = algs.has("ed25519");
  const hasPq = algs.has("ml-dsa-65") || algs.has("slh-dsa-128s");
  return hasClassical && hasPq;
}
