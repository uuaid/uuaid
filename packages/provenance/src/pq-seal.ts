/**
 * ESigPQSeal — independent verifier for the hybrid post-quantum seal that e-sig
 * embeds in a signed PDF (`/Type/ESigPQSeal/V 1/Seal(<base64>)`).
 *
 * Written from the seal's wire contract, NOT by importing the signer's code: a
 * verification authority must not inherit the bugs of the implementation it
 * checks. The payload shape and the checks below mirror
 * esig-suite/packages/esig-core/src/pq-seal.ts + pq-verify.ts as of 2026-08-10.
 *
 * The signed bytes are the seal object MINUS its `sig` field, serialized with a
 * recursively key-sorted JSON writer. That serializer is replicated here verbatim
 * rather than swapped for `@uuaid/core`'s RFC 8785 canonicalizer: the verifier
 * must reproduce the signer's exact input bytes, so the format is part of the
 * contract, not an implementation choice.
 *
 * The seal's Ed25519 public key alone is EVIDENCE about the document, never a binding
 * hook. Resolving it against `agora_profile_keys` on its own attributes nothing: the key
 * is published in plaintext inside every sealed document and a registry row records only
 * an assertion by an agent's controller, so a bare lookup would let anyone who can
 * register a key claim authorship of a third party's genuinely signed documents.
 *
 * What makes the binding sound is the OTHER half — the optional top-level `uuaid` field
 * a signer MAY place in the payload. It is covered by both seal signatures (the payload
 * is reconstructed generically as `{sig, ...rest}`, so the field is signed without this
 * verifier knowing about it), which turns the registry row from the sole hook into
 * corroboration of a claim the signer already proved it authored — exactly the shape the
 * image path has, where a manifest signs its own subject. Absent that assertion a PDF
 * still names nobody. This module validates the assertion's SHAPE only; correlating it
 * with a registry row is the consuming layer's job (apps/api's `/verify-pdf`).
 */
import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { concatBytes, fromBase64, utf8Encode } from "./bytes";

export const PQ_SEAL_VERSION = 1;
export const PQ_SEAL_ALG = "hybrid-ed25519-ml-dsa-65";
/** Object type e-sig writes into the PDF; also the retrieval anchor. */
export const PQ_SEAL_OBJECT_TYPE = "ESigPQSeal";

const ED25519_PUBLIC_LEN = 32;
const ED25519_SIGNATURE_LEN = 64;
const MLDSA65_PUBLIC_LEN = 1952;
const MLDSA65_SIGNATURE_LEN = 3309;

/** Upper bound on an asserted UUAID string — bounds the seal, not the namespace. */
export const UUAID_ASSERTION_MAX_LEN = 255;

/**
 * Structural shape of an asserted UUAID: `uuaid:` followed by three or four
 * `[A-Za-z0-9_-]` segments — covering the compact profile
 * (`uuaid:<namespace>:<objectType>:<uuid>`) and the federated profile
 * (`uuaid:<subjectClass>:<jurisdiction>:<authority>:<localId>`).
 *
 * Structural ONLY, matching the signer's rule byte for byte. Which object types and
 * subject classes exist is registry policy that moves independently of a signed wire
 * format, so neither side bakes that enum in: a newly-registered-but-valid identifier
 * must not be rejected by a verifier that has not been republished. Conformance to
 * ADR-001 (`isValidUuaid`) is a SEPARATE, stricter test applied by the consuming layer
 * before it will bind anything.
 */
const UUAID_ASSERTION_RE = /^uuaid:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)?$/;

/**
 * True when `value` is a structurally well-formed UUAID assertion — the exact rule the
 * signer enforces before it will sign one. An envelope check, NOT proof that the
 * identifier resolves, exists, or belongs to the signer.
 */
export function isWellFormedUuaidAssertion(value: unknown): value is string {
  return typeof value === "string" && value.length <= UUAID_ASSERTION_MAX_LEN && UUAID_ASSERTION_RE.test(value);
}

export interface EsigPqSeal {
  v: number;
  alg: string;
  over: "sha256";
  /** sha256 hex of the first `coveredBytes` bytes of the document. */
  digest: string;
  coveredBytes: number;
  signedAt: string;
  keyId: string;
  /**
   * OPTIONAL signer-asserted UUAID. ABSENT (not `undefined`) when the signer asserts
   * nothing — a seal that never asked for attribution is byte-identical to one produced
   * before this field existed, which is why the seal version stays 1. Signature-covered
   * like every other payload field.
   */
  uuaid?: string;
  keys: { ed25519: string; mldsa65: string; mldsa65Fpr: string };
  sig: { ed25519: string; mldsa65: string };
}

export interface PqSealSignatureVerdict {
  ed25519: boolean;
  mldsa65: boolean;
  /** `keys.mldsa65Fpr` equals sha256(ML-DSA public key). */
  fingerprintOk: boolean;
  /** `keyId` equals sha256(ed25519 ‖ mldsa65).slice(0,32). */
  keyIdOk: boolean;
  ok: boolean;
}

/**
 * Deterministic JSON: recursively key-sorted, no insignificant whitespace. The
 * seal payload holds only strings and safe integers, so this is unambiguous and
 * byte-identical to what the signer serialized.
 */
export function sealCanonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) as string;
  if (Array.isArray(value)) return `[${value.map((v) => sealCanonicalJson(v)).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${sealCanonicalJson(obj[k])}`)
    .join(",")}}`;
}

/**
 * Structural sanity of a decoded seal — every field the signatures commit to.
 *
 * A positive whitelist: unknown fields are ignored, which is exactly why the signer could
 * add `uuaid` without a version bump. The optional `uuaid` is deliberately NOT validated
 * here either — a malformed identity assertion is a bad CLAIM, not a broken seal, and
 * routing it through this function would turn it into "unknown seal version"-class
 * failure that sinks the document's signature math along with it. It gets its own check
 * (`pq-seal-uuaid-format`) in the PDF layer.
 */
export function sealStructureErrors(seal: EsigPqSeal): string[] {
  const errs: string[] = [];
  if (seal?.v !== PQ_SEAL_VERSION) errs.push(`unknown seal version ${seal?.v}`);
  if (seal?.alg !== PQ_SEAL_ALG) errs.push(`unexpected seal algorithm "${seal?.alg}"`);
  if (seal?.over !== "sha256") errs.push('seal digest algorithm must be "sha256"');
  if (typeof seal?.digest !== "string" || !/^[0-9a-f]{64}$/.test(seal.digest)) errs.push("seal digest is not sha256 hex");
  if (!Number.isInteger(seal?.coveredBytes) || seal.coveredBytes <= 0) errs.push("seal coveredBytes is not a positive integer");
  if (typeof seal?.keyId !== "string") errs.push("seal keyId missing");
  if (!seal?.keys || typeof seal.keys !== "object") errs.push("seal keys missing");
  if (!seal?.sig || typeof seal.sig !== "object") errs.push("seal signatures missing");
  if (errs.length) return errs;
  const lengths: Array<[string, string, number]> = [
    ["keys.ed25519", seal.keys.ed25519, ED25519_PUBLIC_LEN],
    ["keys.mldsa65", seal.keys.mldsa65, MLDSA65_PUBLIC_LEN],
    ["sig.ed25519", seal.sig.ed25519, ED25519_SIGNATURE_LEN],
    ["sig.mldsa65", seal.sig.mldsa65, MLDSA65_SIGNATURE_LEN],
  ];
  for (const [name, b64, want] of lengths) {
    let len = -1;
    try {
      len = fromBase64(b64).length;
    } catch {
      /* falls through to the length complaint */
    }
    if (len !== want) errs.push(`${name} must decode to ${want} bytes (got ${len})`);
  }
  return errs;
}

/**
 * Verify both seal signatures over the seal's own payload. Does NOT bind the seal
 * to a document — that is `pq-seal-covered`, checked by the PDF layer. Fails
 * closed: any malformed field yields `ok:false` rather than throwing.
 */
export function verifyPqSealSignatures(seal: EsigPqSeal): PqSealSignatureVerdict {
  const fail: PqSealSignatureVerdict = { ed25519: false, mldsa65: false, fingerprintOk: false, keyIdOk: false, ok: false };
  try {
    if (sealStructureErrors(seal).length) return fail;

    const edPub = fromBase64(seal.keys.ed25519);
    const pqPub = fromBase64(seal.keys.mldsa65);
    const edSig = fromBase64(seal.sig.ed25519);
    const pqSig = fromBase64(seal.sig.mldsa65);

    const { sig: _omitted, ...payload } = seal;
    void _omitted;
    const message = utf8Encode(sealCanonicalJson(payload));

    // Self-consistency of the identity fields the signatures commit to. These add
    // no trust (the keys are the seal's own) but prove the claimed identity
    // corresponds to the key material actually present.
    const fingerprintOk = bytesToHex(sha256(pqPub)) === seal.keys.mldsa65Fpr;
    const keyIdOk = bytesToHex(sha256(concatBytes(edPub, pqPub))).slice(0, 32) === seal.keyId;

    let edOk = false;
    try {
      edOk = ed25519.verify(edSig, message, edPub);
    } catch {
      edOk = false;
    }
    let pqOk = false;
    try {
      pqOk = ml_dsa65.verify(pqSig, message, pqPub);
    } catch {
      pqOk = false;
    }

    return { ed25519: edOk, mldsa65: pqOk, fingerprintOk, keyIdOk, ok: edOk && pqOk && fingerprintOk && keyIdOk };
  } catch {
    return fail;
  }
}

/** Raw Ed25519 public key of the seal, hex-encoded — the `agora_profile_keys` lookup value. */
export function sealEd25519PublicKeyHex(seal: EsigPqSeal): string | undefined {
  try {
    const raw = fromBase64(seal.keys.ed25519);
    return raw.length === ED25519_PUBLIC_LEN ? bytesToHex(raw) : undefined;
  } catch {
    return undefined;
  }
}
