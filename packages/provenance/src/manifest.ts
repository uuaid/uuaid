/**
 * IAASO-0004 provenance manifest — the signed statement "this media was produced
 * by THIS agent".
 *
 * Trust model (design §0): the registry VERIFIES, it never issues. A manifest is
 * sealed client-side with the SUBJECT'S OWN key (agent / camera / AI generator)
 * into a `@uuaid/core` signature envelope; nothing here signs on the registry's
 * behalf and nothing here writes to a trust store.
 *
 * All cryptography is delegated to `@uuaid/core` (`sealEnvelope` / `verifyEnvelope`
 * / JCS canonicalization) so a provenance manifest is byte-for-byte the same kind
 * of artifact as a Verifiable Badge (IAASO-0003) and is verifiable by the same
 * primitives.
 */
import { hexToBytes } from "@noble/hashes/utils";
import {
  contentHash,
  isValidUuaid,
  sealEnvelope,
  verifySignature,
  type Signature,
  type SignatureEnvelope,
  type Signer,
} from "@uuaid/core";

import { toBase64Url } from "./bytes";
import type { Check } from "./types";

/** Manifest spec identifier. Bump on any breaking change to the signed shape. */
export const PROVENANCE_SPEC = "uuaid-prov/1";

/**
 * Hard cap on the serialized sealed manifest, enforced on BOTH embed and extract.
 * A hybrid (Ed25519 + ML-DSA-65) seal is ~11 KB, so this leaves generous headroom
 * while keeping a hostile file from turning a verifier into a memory amplifier.
 */
export const MAX_MANIFEST_BYTES = 60_000;

/**
 * Hard cap on `signatures[]`. Verification cost is linear in the signature count
 * AND in the payload size (each signature is checked over the canonicalized
 * payload), so an uncapped array turns a single public verify request into an
 * O(|signatures| × |payload|) CPU burn on the event loop. IAASO-0004 defines one
 * classical signature plus an optional post-quantum one; 8 leaves room for key
 * rotation overlap and multi-party co-signing without opening the amplifier.
 */
export const MAX_SIGNATURES = 8;

/**
 * Hard cap on how deeply the sealed payload may nest.
 *
 * JCS canonicalization (`@uuaid/core`'s `canonicalize`, and `JSON.stringify`
 * underneath it) RECURSES over the value, so a payload nested a few thousand
 * levels deep — about 10 KB on the wire, far inside {@link MAX_MANIFEST_BYTES} —
 * throws a `RangeError: Maximum call stack size exceeded` from inside
 * `verifySignature`/`contentHash`, which is outside the try/catch those helpers
 * carry. That breaks this module's never-throws contract and, on the public
 * verify route, surfaces as a 500 echoing an internal error message. A manifest
 * is a flat record — `content` and `generator` are one level deep — so 32 is
 * beyond any legitimate document.
 */
export const MAX_PAYLOAD_DEPTH = 32;

/**
 * True when `value` nests deeper than `max`. Deliberately walked with an EXPLICIT
 * stack: a recursive depth-checker would blow the very stack it exists to protect.
 * A cyclic object (only reachable via a direct API caller — JSON cannot express
 * one) terminates here too, since every step down increments the depth.
 */
function nestsTooDeep(value: unknown, max = MAX_PAYLOAD_DEPTH): boolean {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 0 }];
  while (stack.length) {
    const { node, depth } = stack.pop()!;
    if (!node || typeof node !== "object") continue;
    if (depth >= max) return true;
    const children = Array.isArray(node) ? node : Object.values(node as Record<string, unknown>);
    for (const child of children) stack.push({ node: child, depth: depth + 1 });
  }
  return false;
}

export type GeneratorType = "ai-model" | "camera" | "software" | "agent";

/** The signed body of a provenance manifest (normative — IAASO-0004 §4.1). */
export interface ProvenanceManifest {
  spec: typeof PROVENANCE_SPEC;
  /** The producing agent, as a UUAID. */
  subject: string;
  /** 0x-hex sha256 over the NORMALIZED media bytes (see image.ts / sidecar rules). */
  content: { alg: "sha256"; hash: string };
  created_at: string;
  generator?: { type: GeneratorType; name?: string; version?: string };
  claims?: string[];
}

/** Sealed form: a crypto-agile envelope over the manifest. */
export type SealedProvenance = SignatureEnvelope<ProvenanceManifest>;

export interface ManifestKeyInfo {
  alg: string;
  /** Unpadded base64url of the raw public key (the envelope carries it as hex). */
  publicKeyB64u: string;
}

export interface ManifestVerifyResult {
  ok: boolean;
  level: "invalid" | "L0-wellformed" | "L1-signed";
  subject?: string;
  checks: Check[];
  keys: ManifestKeyInfo[];
  /** True when a valid ML-DSA-65 signature is present (quantum-ready hybrid). */
  pqProtected: boolean;
  manifest?: ProvenanceManifest;
}

const GENERATOR_TYPES: ReadonlySet<string> = new Set<GeneratorType>([
  "ai-model",
  "camera",
  "software",
  "agent",
]);

const HASH_RE = /^0x[0-9a-f]{64}$/;

/** Lowercase + 0x-prefix a sha256 hex so hashes compare on one canonical form. */
export function normalizeHash(hash: string): string {
  const h = hash.trim().toLowerCase();
  return h.startsWith("0x") ? h : `0x${h}`;
}

export interface CreateManifestOptions {
  subject: string;
  /** 0x-hex sha256 of the normalized content (see `contentHashForImage`). */
  contentHash: string;
  generator?: { type: GeneratorType; name?: string; version?: string };
  claims?: string[];
  createdAt?: Date | string;
}

/**
 * Build an unsigned manifest. Field order is irrelevant (JCS sorts keys before
 * signing), but optional fields are omitted rather than set to `undefined` so the
 * canonical form of a manifest without a generator is stable.
 */
export function createManifest(opts: CreateManifestOptions): ProvenanceManifest {
  if (!opts.subject) throw new Error("createManifest: subject is required");
  const hash = normalizeHash(opts.contentHash);
  if (!HASH_RE.test(hash)) throw new Error("createManifest: contentHash must be 0x-prefixed sha256 hex");
  if (opts.generator && !GENERATOR_TYPES.has(opts.generator.type)) {
    throw new Error(`createManifest: unknown generator type "${opts.generator.type}"`);
  }
  const createdAt = opts.createdAt ?? new Date();
  return {
    spec: PROVENANCE_SPEC,
    subject: opts.subject,
    content: { alg: "sha256", hash },
    created_at: typeof createdAt === "string" ? createdAt : createdAt.toISOString(),
    ...(opts.generator ? { generator: opts.generator } : {}),
    ...(opts.claims && opts.claims.length ? { claims: [...opts.claims] } : {}),
  };
}

/**
 * Seal a manifest with the subject's own key(s). Ed25519 is REQUIRED; adding an
 * ML-DSA-65 signer produces a HYBRID manifest that survives a future quantum
 * adversary ("harvest now, forge later").
 */
export function sealManifest(manifest: ProvenanceManifest, signers: Signer[]): SealedProvenance {
  if (!signers.length) throw new Error("sealManifest: at least one signer is required");
  if (!signers.some((s) => s.key.alg === "ed25519")) {
    throw new Error("sealManifest: an Ed25519 signer is required (ML-DSA-65 is the optional PQ half)");
  }
  return sealEnvelope(manifest, signers);
}

/** Serialized embed form: compact JSON, UTF-8, uncompressed. */
export function serializeSealed(sealed: SealedProvenance): Uint8Array {
  const bytes = new TextEncoder().encode(JSON.stringify(sealed));
  if (bytes.length > MAX_MANIFEST_BYTES) {
    throw new Error(
      `provenance manifest is ${bytes.length} bytes — exceeds the ${MAX_MANIFEST_BYTES}-byte cap`,
    );
  }
  return bytes;
}

/**
 * Parse a serialized manifest. Returns undefined (never throws) when the bytes are
 * over the cap or are not a plausible sealed envelope — extraction runs on hostile
 * input, so it fails closed rather than propagating.
 */
export function parseSealed(bytes: Uint8Array): { sealed?: SealedProvenance; error?: string } {
  if (bytes.length > MAX_MANIFEST_BYTES) {
    return { error: `manifest is ${bytes.length} bytes — exceeds the ${MAX_MANIFEST_BYTES}-byte cap` };
  }
  try {
    const value = JSON.parse(new TextDecoder("utf-8").decode(bytes));
    if (!value || typeof value !== "object") return { error: "manifest is not a JSON object" };
    return { sealed: value as SealedProvenance };
  } catch (e) {
    return { error: `manifest is not valid JSON: ${(e as Error).message}` };
  }
}

/**
 * The envelope shape IAASO-0004 §4.1 declares REQUIRED, enforced in full:
 * `payload` + `payloadHash` + 1..{@link MAX_SIGNATURES} signatures, each carrying
 * `alg` + `keyId` + `publicKey` + `signature`, over a payload nested at most
 * {@link MAX_PAYLOAD_DEPTH} levels.
 *
 * `keyId` is not an input to the signature math, but §4.1 says it is required "not
 * optional — this is the exact shape `@uuaid/core` produces and both reference
 * verifiers demand; an envelope of any other shape fails `manifest-parse` and is
 * `invalid`". A verifier that silently accepts the shape the spec rejects makes the
 * normative text unenforceable and lets two conforming implementations disagree on
 * the same bytes, so the predicate demands it. `sealEnvelope` always emits it.
 */
function isEnvelopeShaped(value: unknown): value is SealedProvenance {
  const v = value as SealedProvenance | undefined;
  return !!(
    v &&
    typeof v === "object" &&
    v.payload &&
    typeof v.payload === "object" &&
    typeof v.payloadHash === "string" &&
    Array.isArray(v.signatures) &&
    v.signatures.length > 0 &&
    v.signatures.length <= MAX_SIGNATURES &&
    v.signatures.every(
      (s: Signature) =>
        s &&
        typeof s.alg === "string" &&
        typeof s.keyId === "string" &&
        typeof s.publicKey === "string" &&
        typeof s.signature === "string",
    ) &&
    !nestsTooDeep(v.payload)
  );
}

function schemaErrors(m: ProvenanceManifest): string[] {
  const errs: string[] = [];
  if (m.spec !== PROVENANCE_SPEC) errs.push(`spec must be "${PROVENANCE_SPEC}"`);
  if (typeof m.subject !== "string" || !m.subject) errs.push("subject must be a non-empty string");
  if (!m.content || typeof m.content !== "object") errs.push("content is missing");
  else {
    if (m.content.alg !== "sha256") errs.push('content.alg must be "sha256"');
    if (typeof m.content.hash !== "string" || !HASH_RE.test(normalizeHash(m.content.hash))) {
      errs.push("content.hash must be 0x-prefixed sha256 hex");
    }
  }
  if (typeof m.created_at !== "string" || Number.isNaN(Date.parse(m.created_at))) {
    errs.push("created_at must be an ISO 8601 timestamp");
  }
  if (m.generator !== undefined) {
    if (typeof m.generator !== "object" || m.generator === null) errs.push("generator must be an object");
    else if (!GENERATOR_TYPES.has(m.generator.type)) errs.push(`generator.type "${m.generator.type}" is not a known type`);
  }
  if (m.claims !== undefined && (!Array.isArray(m.claims) || m.claims.some((c) => typeof c !== "string"))) {
    errs.push("claims must be an array of strings");
  }
  return errs;
}

function keyInfo(signatures: Signature[]): ManifestKeyInfo[] {
  const out: ManifestKeyInfo[] = [];
  for (const s of signatures) {
    try {
      out.push({ alg: s.alg, publicKeyB64u: toBase64Url(hexToBytes(s.publicKey)) });
    } catch {
      out.push({ alg: s.alg, publicKeyB64u: "" });
    }
  }
  return out;
}

/**
 * Offline verification of a sealed manifest against the content hash the caller
 * recomputed from the media (`expectedHash`).
 *
 * Levels (IAASO-0004 §5): `invalid` → the bytes are not a well-formed manifest;
 * `L0-wellformed` → it parses and matches the schema but something cryptographic
 * failed; `L1-signed` → signatures verify AND the manifest commits to the bytes in
 * front of us. L2 (key bound to a registered UUAID) and L3 (subject live) require
 * registry state and are added by the API route.
 */
export function verifyManifest(sealed: unknown, expectedHash: string): ManifestVerifyResult {
  const checks: Check[] = [];

  const parsed = isEnvelopeShaped(sealed);
  checks.push({
    id: "manifest-parse",
    pass: parsed,
    detail: parsed
      ? "sealed manifest parsed (payload + payloadHash + ≥1 signature)"
      : `no sealed provenance manifest found, or it is not a signature envelope (payload + payloadHash + 1..${MAX_SIGNATURES} signatures, each with alg/keyId/publicKey/signature, over a payload nested at most ${MAX_PAYLOAD_DEPTH} levels)`,
  });
  if (!parsed) return { ok: false, level: "invalid", checks, keys: [], pqProtected: false };

  const env = sealed;
  const keys = keyInfo(env.signatures);
  const manifest = env.payload;

  const errs = schemaErrors(manifest);
  const schemaOk = errs.length === 0;
  checks.push({
    id: "manifest-schema",
    pass: schemaOk,
    detail: schemaOk ? `manifest matches ${PROVENANCE_SPEC}` : `schema violations: ${errs.join("; ")}`,
  });
  if (!schemaOk) return { ok: false, level: "invalid", checks, keys, pqProtected: false, manifest };

  const subjectOk = isValidUuaid(manifest.subject);
  checks.push({
    id: "subject-format",
    pass: subjectOk,
    detail: subjectOk ? `subject is a well-formed UUAID (${manifest.subject})` : `subject "${manifest.subject}" is not a valid UUAID`,
  });

  const claimed = normalizeHash(manifest.content.hash);
  const want = normalizeHash(expectedHash);
  const hashOk = claimed === want;
  checks.push({
    id: "content-hash",
    pass: hashOk,
    detail: hashOk
      ? `manifest commits to these exact bytes (${claimed})`
      : `content hash mismatch — manifest claims ${claimed}, media hashes to ${want}`,
  });

  // Verify each signature EXACTLY ONCE and reuse the verdicts. `verifySignature`
  // re-canonicalizes the payload on every call, so the previous
  // `verifyEnvelope(env)` + per-algorithm re-verification pattern canonicalized a
  // payload of up to MAX_MANIFEST_BYTES as many as 2N+2 times for N signatures —
  // O(|signatures| × |payload|) CPU on a public, unauthenticated verify route.
  let sigValid: boolean[];
  let payloadHashOk: boolean;
  try {
    sigValid = env.signatures.map((s) => verifySignature(manifest, s));
    payloadHashOk = contentHash(manifest) === env.payloadHash;
  } catch (e) {
    // Belt and braces behind MAX_PAYLOAD_DEPTH: canonicalization is the one step
    // that can still fail on a pathological payload (a caller-supplied cyclic
    // object, a BigInt, a future core change). This function is documented as
    // never throwing and the public verify route relies on that, so a throw
    // becomes a failed `signature` check instead of a 500 that echoes an
    // internal error message.
    checks.push({
      id: "signature",
      pass: false,
      detail: `payload could not be canonicalized for verification: ${(e as Error).message}`,
    });
    return { ok: false, level: "L0-wellformed", subject: manifest.subject, checks, keys, pqProtected: false, manifest };
  }
  const verifiedCount = sigValid.filter(Boolean).length;
  const total = env.signatures.length;
  const envValid = payloadHashOk && total > 0 && verifiedCount === total;
  const hasClassical = env.signatures.some((s, i) => s.alg === "ed25519" && sigValid[i]);
  const sigOk = envValid && hasClassical;
  checks.push({
    id: "signature",
    pass: sigOk,
    detail: sigOk
      ? `${verifiedCount}/${total} subject signature(s) valid, payload hash bound`
      : envValid
        ? "no valid Ed25519 signature (Ed25519 is required by IAASO-0004)"
        : "signature or payload-hash binding invalid — manifest tampered",
  });

  const pqIndex = env.signatures.findIndex((s) => s.alg === "ml-dsa-65");
  const pqSig = pqIndex >= 0 ? env.signatures[pqIndex] : undefined;
  const pqProtected = pqIndex >= 0 && sigValid[pqIndex];
  if (pqSig) {
    checks.push({
      id: "pq-signature",
      pass: pqProtected,
      detail: pqProtected
        ? "ML-DSA-65 post-quantum signature valid (hybrid)"
        : "ML-DSA-65 signature present but invalid",
    });
  }

  const signed = sigOk && hashOk && subjectOk && (!pqSig || pqProtected);
  return {
    ok: signed,
    level: signed ? "L1-signed" : "L0-wellformed",
    subject: manifest.subject,
    checks,
    keys,
    pqProtected,
    manifest,
  };
}
