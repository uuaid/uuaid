/**
 * PDF signature verification (IAASO-0004 §6) — an INDEPENDENT verifier for
 * PKCS#7/CMS-signed PDFs, built on pkijs + WebCrypto.
 *
 * Deliberately not sharing code with any signer: a verification authority that
 * imports the producer's library inherits the producer's bugs, and it also keeps
 * this package clear of the node-forge CVE class (VU#725167). pkijs parses the
 * ASN.1; WebCrypto (Node 22 `globalThis.crypto`) does the signature math;
 * `@noble/hashes` does the digests.
 *
 * `ok:true` means the signature MATH is valid over these exact bytes. It does NOT
 * establish trust in the certificate (chain, revocation, AATL/EUTL membership) —
 * self-issued signer certs are their own trust root, so trust is an out-of-band
 * concern. Every detail string says so where it matters.
 *
 * What is checked, per IAASO-0004's stable check ids:
 *   byte-range        the /ByteRange tiles the file around the /Contents hole
 *   coverage          the latest signature reaches EOF (appended-content attack)
 *   contents-der      /Contents holds a well-formed DER ContentInfo
 *   digest            recomputed digest == messageDigest signed attribute
 *   signature         signature over the re-tagged signedAttrs SET verifies
 *   cert-window       signing time falls inside the cert validity (informational)
 *   timestamp-binding RFC 3161 messageImprint == digest(signatureValue) — HARD
 *   pq-seal-*         ESigPQSeal structure / signatures / covered-by-signature, plus
 *                     pq-seal-uuaid-format when the seal asserts a signer UUAID
 */
import { sha256 } from "@noble/hashes/sha256";
import { sha384, sha512 } from "@noble/hashes/sha512";
import { bytesToHex } from "@noble/hashes/utils";
import { Certificate, ContentInfo, CryptoEngine, SignedData, TSTInfo, setEngine } from "pkijs";
import type { SignerInfo } from "pkijs";
import * as asn1js from "asn1js";

import { concatBytes, constantTimeEqual, fromBase64, indexOfAscii, toLatin1 } from "./bytes";
import {
  PQ_SEAL_OBJECT_TYPE,
  isWellFormedUuaidAssertion,
  sealEd25519PublicKeyHex,
  sealStructureErrors,
  verifyPqSealSignatures,
  type EsigPqSeal,
} from "./pq-seal";
import type { Check } from "./types";

// ── OIDs ─────────────────────────────────────────────────────────────────────
const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_TIMESTAMP_TOKEN = "1.2.840.113549.1.9.16.2.14";
const OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";

const DIGEST_BY_OID: Record<string, "SHA-256" | "SHA-384" | "SHA-512"> = {
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
};

/** signatureAlgorithm OID → the digest it implies (when the OID carries one). */
const SIG_ALG_DIGEST: Record<string, "SHA-256" | "SHA-384" | "SHA-512"> = {
  "1.2.840.113549.1.1.11": "SHA-256", // sha256WithRSAEncryption
  "1.2.840.113549.1.1.12": "SHA-384",
  "1.2.840.113549.1.1.13": "SHA-512",
  "1.2.840.10045.4.3.2": "SHA-256", // ecdsa-with-SHA256
  "1.2.840.10045.4.3.3": "SHA-384",
  "1.2.840.10045.4.3.4": "SHA-512",
};

const CURVE_BY_OID: Record<string, { namedCurve: string; size: number }> = {
  "1.2.840.10045.3.1.7": { namedCurve: "P-256", size: 32 },
  "1.3.132.0.34": { namedCurve: "P-384", size: 48 },
  "1.3.132.0.35": { namedCurve: "P-521", size: 66 },
};

const OID_CN = "2.5.4.3";
const OID_O = "2.5.4.10";

// ── Result types ─────────────────────────────────────────────────────────────

export interface PdfCertInfo {
  subjectCommonName?: string;
  subjectOrganization?: string;
  issuerCommonName?: string;
  /** Serial number, lowercase hex. */
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  /** sha256 over the DER-encoded certificate, lowercase hex. */
  fingerprintSha256: string;
}

export interface PdfTimestampInfo {
  present: boolean;
  /** RFC 3161 §2.4.2: messageImprint == digest(signatureValue). */
  bindingOk: boolean;
  genTime?: string;
  tsaCommonName?: string;
  detail: string;
}

export interface PdfSignatureResult {
  index: number;
  byteRange: [number, number, number, number];
  byteRangeOk: boolean;
  /** This signature's covered region ends at EOF (i.e. nothing was appended after it). */
  coversToEof: boolean;
  contentsDerOk: boolean;
  digestValid: boolean;
  signatureValid: boolean;
  digestAlgorithm?: string;
  signatureAlgorithm?: string;
  signer?: PdfCertInfo;
  /** null when there is no certificate to evaluate a window against. */
  certWindowOk: boolean | null;
  timestamp: PdfTimestampInfo;
  checks: Check[];
  failures: string[];
  ok: boolean;
}

export interface PqSealResult {
  present: boolean;
  ok: boolean;
  alg?: string;
  keyId?: string;
  /**
   * Raw Ed25519 public key of the seal, hex — the `agora_profile_keys` lookup value.
   *
   * On its own it attributes NOTHING: the key is published in plaintext inside every
   * sealed document, so a registry row keyed on it alone would let anyone who registers
   * that key claim a third party's signed documents. It becomes a binding hook only in
   * combination with {@link assertedUuaid}, which the signer signed.
   */
  ed25519PublicKeyHex?: string;
  /**
   * The seal's `uuaid` field as the document carries it (coerced to a string, truncated
   * for transport — see below), present ONLY when the seal carries one at all. This is
   * the raw CLAIM, well-formed or not; it exists so the `pq-seal-uuaid-format` check can
   * report what was asserted, and it is never a binding hook.
   *
   * Truncated at {@link MAX_REPORTED_UUAID_LEN}: a hostile PDF can put megabytes in that
   * field, and this value is echoed into a public API response. Every assertion that is
   * legitimately well-formed is at most {@link UUAID_ASSERTION_MAX_LEN} characters, so
   * truncating well above that bound can only ever affect values that already fail the
   * length rule — the well-formed/malformed verdict is unchanged by it.
   */
  uuaidAssertion?: string;
  /**
   * Set alongside {@link uuaidAssertion} (and only then): whether that claim is
   * structurally well-formed. Tracked rather than re-derived from `uuaidAssertion`,
   * which is a display string — JSON can carry a non-string `uuaid` (an array of one
   * well-formed-looking element, say) whose textual coercion would re-derive as valid.
   */
  uuaidAssertionWellFormed?: boolean;
  /**
   * The signer-asserted UUAID, surfaced ONLY when the seal fully verifies (`ok`) AND the
   * assertion is structurally well-formed, so a broken or uncovered seal can never carry
   * an identity forward.
   *
   * CORRELATING THIS WITH A REGISTRY ROW IS VALID ONLY WHEN {@link attributionScopeOk}
   * IS TRUE. `ok` says the seal is intact and sits inside SOME signed byte range; it does
   * NOT say the document is the ceremony the seal attests to. A transplanted seal — a
   * victim's sealed prefix republished under an attacker's own signature — produces a
   * fully-valid, signature-covered seal that still populates this field with the VICTIM's
   * identity, and only `attributionScopeOk` refuses it. A consumer that reads this field
   * without that gate reimplements the vulnerability the gate exists to close.
   *
   * Even gated it is a CLAIM, not an attribution: it proves only that whoever holds the
   * seal key named this subject. Attribution additionally requires the registry to
   * independently say the same key belongs to that subject (IAASO-0004 §6.2).
   */
  assertedUuaid?: string;
  mldsa65Fpr?: string;
  signedAt?: string;
  coveredBytes?: number;
  digestBinds: boolean;
  ed25519: boolean;
  mldsa65: boolean;
  fingerprintOk: boolean;
  keyIdOk: boolean;
  /** The seal object lies inside a signature's signed byte range (so it is RSA-covered). */
  coveredBySignature: boolean;
  /**
   * ATTRIBUTION SCOPE (IAASO-0004 §6.2, ratified 2026-08-11): the document is exactly the
   * sealed signing ceremony the seal attests to, and nothing more.
   *
   * {@link coveredBySignature} alone says "the seal sits inside SOME signed range" — a
   * predicate any signer satisfies, including one who lifted a victim's sealed prefix into
   * a document of their own. The seal's digest covers only `coveredBytes` (the document as
   * it stood BEFORE the seal existed, 574 of 28,109 bytes on a real fixture), so it binds
   * neither the rest of the file nor the classical signer's certificate. Two attacks
   * follow, both reproduced end to end:
   *
   *   TRANSPLANT   an attacker republishes the victim's sealed-but-unsigned prefix (which
   *                every published sealed PDF carries verbatim, the signer being
   *                append-only), appends a revision of their own, signs it with their own
   *                certificate — and inherits `subject: <victim>` at L2/L3.
   *   COUNTERSIGN  a third party appends a revision to a genuinely sealed and signed
   *                document and countersigns it; document-level `coverage` passes on the
   *                attacker's own signature, and the victim's attribution survives content
   *                the victim never signed.
   *
   * This flag is what refuses both. The covering signature must be the LAST signature and
   * must reach EOF (no later revision), and EVERY byte it signs beyond the sealed prefix
   * must be PDF incremental-update signature machinery — on BOTH sides of its /Contents
   * hole, `[coveredBytes, holeStart)` and `[tailStart, EOF)`. What remains unexamined is
   * only the hole itself, which is the CMS blob verified cryptographically. False leaves
   * every seal and signature check exactly as it was — the document is still provably
   * unaltered and provably signed — and denies only ATTRIBUTION.
   */
  attributionScopeOk: boolean;
  /** Why {@link attributionScopeOk} holds, or precisely what put the document out of scope. */
  attributionScopeDetail: string;
  failures: string[];
}

export interface PdfVerifyResult {
  ok: boolean;
  signatures: PdfSignatureResult[];
  pqSeal?: PqSealResult;
  checks: Check[];
}

// ── Engine ───────────────────────────────────────────────────────────────────

let engineSet = false;

/** Point pkijs at the platform WebCrypto (Node 22 exposes it as `globalThis.crypto`). */
function ensureEngine(): void {
  if (engineSet) return;
  const webcrypto = globalThis.crypto;
  if (!webcrypto?.subtle) {
    throw new Error("verifyPdfSignatures: WebCrypto is unavailable (Node >= 22 or a browser is required)");
  }
  setEngine("uuaid-provenance", new CryptoEngine({ name: "uuaid-provenance", crypto: webcrypto }));
  engineSet = true;
}

// ── ASN.1 / DER helpers ──────────────────────────────────────────────────────

function digestBytes(alg: "SHA-256" | "SHA-384" | "SHA-512", data: Uint8Array): Uint8Array {
  if (alg === "SHA-384") return sha384(data);
  if (alg === "SHA-512") return sha512(data);
  return sha256(data);
}

/**
 * Total encoded length (header + content) of the DER value starting at byte 0, or
 * null when the bytes cannot start a DER SEQUENCE. The /Contents hole is
 * zero-padded past the end of the DER; trimming trailing "00" pairs instead would
 * truncate any signature whose final byte is legitimately 0x00 (~1 in 256),
 * falsely rejecting a valid document.
 */
export function derTotalLength(buf: Uint8Array): number | null {
  if (buf.length < 2 || buf[0] !== 0x30) return null;
  const first = buf[1];
  if (first < 0x80) return 2 + first;
  const n = first & 0x7f;
  if (n === 0 || n > 4 || buf.length < 2 + n) return null;
  let value = 0;
  for (let k = 0; k < n; k++) value = value * 256 + buf[2 + k];
  return 2 + n + value;
}

/** 0-9 A-F a-f → nibble value, everything else → -1. Built once. */
const HEX_NIBBLE = (() => {
  const t = new Int8Array(256).fill(-1);
  for (let i = 0; i < 10; i++) t[0x30 + i] = i;
  for (let i = 0; i < 6; i++) { t[0x41 + i] = 10 + i; t[0x61 + i] = 10 + i; }
  return t;
})();

/**
 * Decode a PDF hex string (whitespace and delimiters ignored, per PDF 32000-1 §7.3.4.3)
 * straight into bytes. Deliberately allocation-flat: the previous implementation built
 * an intermediate JavaScript string one `String.fromCharCode` concatenation at a time,
 * which is what made a large `/Contents` region cost ~1 s per declaration.
 */
function decodeHexRegion(region: Uint8Array): Uint8Array {
  const out = new Uint8Array(region.length >> 1);
  let n = 0;
  let hi = -1;
  for (let i = 0; i < region.length; i++) {
    const v = HEX_NIBBLE[region[i]];
    if (v < 0) continue;
    if (hi < 0) hi = v;
    else {
      out[n++] = (hi << 4) | v;
      hi = -1;
    }
  }
  return out.subarray(0, n);
}

function toUint8(buffer: ArrayBuffer): Uint8Array {
  return new Uint8Array(buffer);
}

function oidOf(block: unknown): string | undefined {
  const b = block as { valueBlock?: { toString(): string } } | undefined;
  try {
    const s = b?.valueBlock?.toString();
    return s && /^[0-9.]+$/.test(s) ? s : undefined;
  } catch {
    return undefined;
  }
}

function rdnValue(rdn: { typesAndValues: Array<{ type: string; value: { valueBlock: { value: string } } }> }, oid: string): string | undefined {
  for (const tv of rdn.typesAndValues) {
    if (tv.type === oid) {
      const v = tv.value?.valueBlock?.value;
      if (typeof v === "string") return v;
    }
  }
  return undefined;
}

/** DER ECDSA-Sig-Value {r, s} → the fixed-width r‖s concatenation WebCrypto expects. */
export function ecdsaDerToRaw(der: Uint8Array, size: number): Uint8Array | null {
  if (der.length < 8 || der[0] !== 0x30) return null;
  let at = 1;
  let seqLen = der[at++];
  if (seqLen & 0x80) {
    const n = seqLen & 0x7f;
    if (n === 0 || n > 4) return null;
    seqLen = 0;
    for (let k = 0; k < n; k++) seqLen = seqLen * 256 + der[at++];
  }
  const readInt = (): Uint8Array | null => {
    if (der[at++] !== 0x02) return null;
    let len = der[at++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) return null;
      len = 0;
      for (let k = 0; k < n; k++) len = len * 256 + der[at++];
    }
    if (at + len > der.length) return null;
    let v = der.subarray(at, at + len);
    at += len;
    while (v.length > 1 && v[0] === 0) v = v.subarray(1);
    if (v.length > size) return null;
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  const r = readInt();
  if (!r) return null;
  const s = readInt();
  if (!s) return null;
  return concatBytes(r, s);
}

// ── /ByteRange scanning ──────────────────────────────────────────────────────

const BYTE_RANGE_RE = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;

/**
 * Most `/ByteRange` declarations a document may carry. Each one costs a CMS parse
 * and a digest over its covered bytes, so an uncapped count is a denial-of-service
 * amplifier on a public verify route: a `/ByteRange[...]` declaration is ~29 bytes,
 * so a 20 MB body can declare hundreds of thousands of them. Real documents carry
 * one per incremental signing round; 32 is far beyond any legitimate workflow.
 */
export const MAX_BYTE_RANGES = 32;

/**
 * Largest `/Contents` hex region that will be decoded. A CMS blob with a full chain
 * and an RFC 3161 token is tens of KB; 512 KB of hex (256 KB of DER) is generous.
 * Without this bound, a `/ByteRange` may declare a `/Contents` hole spanning the
 * whole file and force an O(filesize) scan per declaration.
 */
export const MAX_CONTENTS_REGION_BYTES = 512 * 1024;

/**
 * Wall-clock budget for one `verifyPdfSignatures` call. The caps above already bound
 * the work; this is the backstop that keeps any future parser surprise from pinning
 * the event loop, since verification is synchronous CPU between awaits.
 */
const VERIFY_BUDGET_MS = 10_000;

/** `%PDF-` must appear in the header area (Acrobat tolerates leading junk; readers do not scan past 1 KB). */
const PDF_HEADER_WINDOW = 1024;

export function looksLikePdf(bytes: Uint8Array): boolean {
  return indexOfAscii(bytes.subarray(0, PDF_HEADER_WINDOW), "%PDF-") >= 0;
}

/**
 * Every `/ByteRange [a b c d]` in the file, in document order, de-duplicated. A PDF
 * signed with incremental updates carries one per signature; an unsigned placeholder
 * (`[0 0 0 0]`) is skipped rather than reported as a broken signature.
 *
 * Scanning stops once `limit` distinct ranges have been collected. The caller passes
 * `MAX_BYTE_RANGES + 1` so it can tell "at the cap" from "over the cap" and reject
 * the document instead of silently ignoring the tail.
 */
export function scanByteRanges(
  bytes: Uint8Array,
  limit = MAX_BYTE_RANGES + 1,
  latin1?: string,
): Array<[number, number, number, number]> {
  const text = latin1 ?? toLatin1(bytes);
  const out: Array<[number, number, number, number]> = [];
  const seen = new Set<string>();
  BYTE_RANGE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while (out.length < limit && (m = BYTE_RANGE_RE.exec(text)) !== null) {
    const range: [number, number, number, number] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    if (range[1] === 0 && range[3] === 0) continue; // unsigned placeholder
    const key = range.join(" ");
    if (seen.has(key)) continue; // an identical range verifies identically — do it once
    seen.add(key);
    out.push(range);
  }
  return out;
}

// ── Signature verification ───────────────────────────────────────────────────

interface SignedAttrsView {
  der: Uint8Array;
  messageDigest?: Uint8Array;
}

function readSignedAttrs(signerInfo: SignerInfo): SignedAttrsView | undefined {
  const attrs = signerInfo.signedAttrs;
  if (!attrs?.encodedValue) return undefined;
  // The signed bytes are the attribute set tagged UNIVERSAL SET OF (0x31), while
  // the SignerInfo carries it as [0] IMPLICIT (0xA0). Same content, one tag byte.
  const der = toUint8(attrs.encodedValue).slice();
  if (der.length === 0) return undefined;
  der[0] = 0x31;
  let messageDigest: Uint8Array | undefined;
  for (const attr of attrs.attributes) {
    if (attr.type !== OID_MESSAGE_DIGEST) continue;
    const value = attr.values?.[0] as { valueBlock?: { valueHexView?: Uint8Array } } | undefined;
    if (value?.valueBlock?.valueHexView) messageDigest = new Uint8Array(value.valueBlock.valueHexView);
  }
  return { der, messageDigest };
}

/** DER bytes of any pkijs schema-bearing object, or undefined when it has none. */
function derOf(value: unknown): Uint8Array | undefined {
  const v = value as { toSchema?: () => { toBER(sizeOnly: boolean): ArrayBuffer } } | undefined;
  try {
    const ber = v?.toSchema?.().toBER(false);
    return ber ? new Uint8Array(ber) : undefined;
  } catch {
    return undefined;
  }
}

const OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14";

/** The certificate's SubjectKeyIdentifier extension value (the inner OCTET STRING), hex. */
function certSkiHex(cert: Certificate): string | undefined {
  const ext = (cert.extensions ?? []).find((e) => e.extnID === OID_SUBJECT_KEY_IDENTIFIER);
  if (!ext) return undefined;
  try {
    const inner = asn1js.fromBER(new Uint8Array(ext.extnValue.valueBlock.valueHexView).slice().buffer);
    const view = (inner.result as { valueBlock?: { valueHexView?: Uint8Array } })?.valueBlock?.valueHexView;
    return view ? bytesToHex(new Uint8Array(view)) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Resolve the SignerIdentifier to the certificate it names.
 *
 * Both CMS forms are honoured: `issuerAndSerialNumber` (matched on issuer AND
 * serial — a serial is unique only within an issuer) and the `[0]
 * subjectKeyIdentifier` choice, which is legal in CMS/PAdES and which a
 * serial-only matcher cannot resolve at all.
 *
 * When nothing matches, this reports WHY instead of falling back to
 * `certificates[0]`. That fallback verified the signature against whatever
 * certificate the producer happened to place first — commonly an intermediate in
 * a chain-bundled CMS — and reported the resulting mismatch as "signature does not
 * verify", i.e. a false accusation of tampering against a perfectly valid
 * document, with the wrong signer's name printed next to it.
 */
function findSignerCert(
  signedData: SignedData,
  signerInfo: SignerInfo,
): { cert?: Certificate; reason?: string } {
  const certs = (signedData.certificates ?? []).filter((c): c is Certificate => c instanceof Certificate);
  if (!certs.length) return { reason: "CMS carries no signer certificate" };

  const sid = signerInfo.sid as
    | {
        issuer?: unknown;
        serialNumber?: { valueBlock: { valueHexView: Uint8Array } };
        valueBlock?: { valueHexView?: Uint8Array };
      }
    | undefined;

  const wantedSerial = sid?.serialNumber?.valueBlock?.valueHexView;
  if (wantedSerial) {
    const serialHex = bytesToHex(new Uint8Array(wantedSerial));
    const bySerial = certs.filter(
      (c) => bytesToHex(new Uint8Array(c.serialNumber.valueBlock.valueHexView)) === serialHex,
    );
    if (!bySerial.length) {
      return { reason: `no certificate in the CMS has the signer's serial number (${serialHex})` };
    }
    const wantedIssuer = derOf(sid?.issuer);
    if (!wantedIssuer) return { cert: bySerial[0] };
    const exact = bySerial.find((c) => {
      const issuer = derOf(c.issuer);
      return !!issuer && constantTimeEqual(issuer, wantedIssuer);
    });
    if (exact) return { cert: exact };
    return {
      reason: `no certificate in the CMS matches the signer's issuer and serial number (${serialHex})`,
    };
  }

  // [0] IMPLICIT subjectKeyIdentifier — pkijs surfaces it as a raw OCTET STRING.
  const ski = sid?.valueBlock?.valueHexView;
  if (ski && ski.length) {
    const skiHex = bytesToHex(new Uint8Array(ski));
    const hit = certs.find((c) => certSkiHex(c) === skiHex);
    if (hit) return { cert: hit };
    return { reason: `no certificate in the CMS matches the signer's subject key identifier (${skiHex})` };
  }

  return { reason: "SignerInfo carries an unrecognised SignerIdentifier" };
}

function certInfo(cert: Certificate): PdfCertInfo {
  const der = toUint8(cert.toSchema().toBER(false));
  return {
    subjectCommonName: rdnValue(cert.subject as never, OID_CN),
    subjectOrganization: rdnValue(cert.subject as never, OID_O),
    issuerCommonName: rdnValue(cert.issuer as never, OID_CN),
    serialNumber: bytesToHex(new Uint8Array(cert.serialNumber.valueBlock.valueHexView)),
    notBefore: cert.notBefore.value.toISOString(),
    notAfter: cert.notAfter.value.toISOString(),
    fingerprintSha256: bytesToHex(sha256(der)),
  };
}

async function verifySignatureMath(
  cert: Certificate,
  signerInfo: SignerInfo,
  signedAttrsDer: Uint8Array,
  hash: "SHA-256" | "SHA-384" | "SHA-512",
): Promise<{ valid: boolean; failure?: string }> {
  const spki = cert.subjectPublicKeyInfo.toSchema().toBER(false);
  const keyOid = cert.subjectPublicKeyInfo.algorithm.algorithmId;
  const signature = new Uint8Array(signerInfo.signature.valueBlock.valueHexView);
  const subtle = globalThis.crypto.subtle;

  try {
    if (keyOid === OID_RSA_ENCRYPTION) {
      const key = await subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
      const valid = await subtle.verify("RSASSA-PKCS1-v1_5", key, signature, signedAttrsDer);
      return { valid };
    }
    if (keyOid === OID_EC_PUBLIC_KEY) {
      const curveOid = oidOf(cert.subjectPublicKeyInfo.algorithm.algorithmParams);
      const curve = curveOid ? CURVE_BY_OID[curveOid] : undefined;
      if (!curve) return { valid: false, failure: `unsupported EC curve (OID ${curveOid ?? "unknown"})` };
      const raw = ecdsaDerToRaw(signature, curve.size);
      if (!raw) return { valid: false, failure: "ECDSA signature is not a well-formed DER Sig-Value" };
      const key = await subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: curve.namedCurve }, false, ["verify"]);
      const valid = await subtle.verify({ name: "ECDSA", hash }, key, raw, signedAttrsDer);
      return { valid };
    }
    if (keyOid === OID_RSA_PSS) {
      return { valid: false, failure: "RSASSA-PSS signatures are outside the IAASO-0004 verification profile" };
    }
    return { valid: false, failure: `unsupported signer key algorithm (OID ${keyOid})` };
  } catch (e) {
    return { valid: false, failure: `signature verification threw: ${(e as Error).message}` };
  }
}

function eContentBytes(signedData: SignedData): Uint8Array | undefined {
  const eContent = signedData.encapContentInfo.eContent;
  if (!eContent) return undefined;
  return new Uint8Array(eContent.valueBlock.valueHexView);
}

function inspectTimestamp(signerInfo: SignerInfo): PdfTimestampInfo {
  const absent: PdfTimestampInfo = { present: false, bindingOk: true, detail: "no RFC 3161 timestamp token present" };
  const attrs = signerInfo.unsignedAttrs;
  if (!attrs) return absent;
  const attr = attrs.attributes.find((a) => a.type === OID_TIMESTAMP_TOKEN);
  if (!attr) return absent;

  try {
    const tokenSchema = attr.values?.[0];
    const contentInfo = new ContentInfo({ schema: tokenSchema });
    const tokenSigned = new SignedData({ schema: contentInfo.content });
    const info = eContentBytes(tokenSigned);
    if (!info) {
      return { present: true, bindingOk: false, detail: "timestamp token carries no TSTInfo" };
    }
    const tst = new TSTInfo({ schema: asn1js.fromBER(info.slice().buffer).result });
    const imprintAlg = DIGEST_BY_OID[tst.messageImprint.hashAlgorithm.algorithmId];
    const imprint = new Uint8Array(tst.messageImprint.hashedMessage.valueBlock.valueHexView);
    const genTime = tst.genTime instanceof Date ? tst.genTime.toISOString() : undefined;
    const tsaCert = (tokenSigned.certificates ?? []).find((c): c is Certificate => c instanceof Certificate);
    const tsaCommonName = tsaCert ? rdnValue(tsaCert.subject as never, OID_CN) : undefined;

    if (!imprintAlg) {
      return {
        present: true,
        bindingOk: false,
        genTime,
        tsaCommonName,
        detail: `timestamp messageImprint uses unsupported digest OID ${tst.messageImprint.hashAlgorithm.algorithmId}`,
      };
    }
    const signature = new Uint8Array(signerInfo.signature.valueBlock.valueHexView);
    const bindingOk = constantTimeEqual(digestBytes(imprintAlg, signature), imprint);
    return {
      present: true,
      bindingOk,
      genTime,
      tsaCommonName,
      detail: bindingOk
        ? `RFC 3161 token binds this signature${genTime ? ` (genTime ${genTime})` : ""}${tsaCommonName ? `, TSA ${tsaCommonName}` : ""} — BINDING ONLY: the TSA's own signature and certificate are not verified by this profile, so the time is self-asserted`
        : "timestamp messageImprint does not match this signature — the token belongs to a different signature",
    };
  } catch (e) {
    return { present: true, bindingOk: false, detail: `timestamp token could not be parsed: ${(e as Error).message}` };
  }
}

async function verifyOneSignature(
  bytes: Uint8Array,
  range: [number, number, number, number],
  index: number,
): Promise<PdfSignatureResult> {
  const [a, b, c, d] = range;
  const failures: string[] = [];
  const checks: Check[] = [];
  const result: PdfSignatureResult = {
    index,
    byteRange: range,
    byteRangeOk: false,
    coversToEof: c + d === bytes.length,
    contentsDerOk: false,
    digestValid: false,
    signatureValid: false,
    certWindowOk: null,
    timestamp: { present: false, bindingOk: true, detail: "not evaluated" },
    checks,
    failures,
    ok: false,
  };

  // (1) Structure: the ranges must tile the file around the /Contents hex string,
  // STARTING AT BYTE 0. PAdES/ISO 32000 and Acrobat all mandate `a == 0`; without
  // that term a document could declare `/ByteRange [N b c d]` with N > 0 and leave
  // the first N bytes — which a reader renders — covered by no digest, reported by
  // no check, and still verifying `ok:true` with `coverage` passing (coverage only
  // guards the tail). It would also let a PQ seal sitting below `a` satisfy the
  // "inside the signed range" test while being signed by nothing.
  const holeStart = a + b;
  const startsAtZero = a === 0;
  const structurallySane =
    startsAtZero && b > 0 && d >= 0 && holeStart < c && c + d <= bytes.length &&
    bytes[holeStart] === 0x3c /* '<' */ && bytes[c - 1] === 0x3e /* '>' */;
  result.byteRangeOk = structurallySane;
  checks.push({
    id: "byte-range",
    pass: structurallySane,
    detail: structurallySane
      ? `/ByteRange [${range.join(" ")}] tiles the file around the /Contents hole`
      : !startsAtZero
        ? `/ByteRange [${range.join(" ")}] does not start at byte 0 — the first ${a} byte(s) of the document would be covered by no signature`
        : `/ByteRange [${range.join(" ")}] does not delimit a /Contents hole in a ${bytes.length}-byte file`,
  });
  if (!structurallySane) {
    failures.push(startsAtZero ? "malformed /ByteRange" : "/ByteRange does not start at byte 0");
    return result;
  }

  // (2) /Contents → DER, trimmed to its own declared length (never by stripping zeros).
  // The region is bounded FIRST: the structural gate above is trivially satisfiable by
  // arbitrary bytes, so an unbounded region would let one crafted declaration force an
  // O(filesize) scan (and a 20 MB body can carry hundreds of thousands of them).
  const contentsRegion = bytes.subarray(holeStart + 1, c - 1);
  if (contentsRegion.length > MAX_CONTENTS_REGION_BYTES) {
    checks.push({
      id: "contents-der",
      pass: false,
      detail: `/Contents spans ${contentsRegion.length} bytes — beyond the ${MAX_CONTENTS_REGION_BYTES}-byte limit for a signature blob`,
    });
    failures.push("/Contents region is implausibly large");
    return result;
  }
  const contentsBytes = decodeHexRegion(contentsRegion);
  const derLen = derTotalLength(contentsBytes);
  if (derLen === null || derLen > contentsBytes.length) {
    checks.push({ id: "contents-der", pass: false, detail: "/Contents does not hold a well-formed DER structure" });
    failures.push("/Contents is not well-formed DER");
    return result;
  }
  const der = contentsBytes.subarray(0, derLen);

  let signedData: SignedData;
  let signerInfo: SignerInfo;
  try {
    const asn = asn1js.fromBER(der.slice().buffer);
    if (asn.offset === -1) throw new Error("DER parse failed");
    const contentInfo = new ContentInfo({ schema: asn.result });
    if (contentInfo.contentType !== OID_SIGNED_DATA) {
      throw new Error(`ContentInfo is ${contentInfo.contentType}, expected id-signedData`);
    }
    signedData = new SignedData({ schema: contentInfo.content });
    if (!signedData.signerInfos.length) throw new Error("SignedData has no SignerInfo");
    signerInfo = signedData.signerInfos[0];
  } catch (e) {
    checks.push({ id: "contents-der", pass: false, detail: `CMS parse error: ${(e as Error).message}` });
    failures.push(`CMS parse error: ${(e as Error).message}`);
    return result;
  }
  result.contentsDerOk = true;
  checks.push({
    id: "contents-der",
    pass: true,
    detail: `/Contents holds a ${derLen}-byte CMS SignedData (${contentsBytes.length - derLen} bytes of padding)`,
  });

  const digestAlg = DIGEST_BY_OID[signerInfo.digestAlgorithm.algorithmId];
  const sigDigestAlg = SIG_ALG_DIGEST[signerInfo.signatureAlgorithm.algorithmId];
  result.digestAlgorithm = signerInfo.digestAlgorithm.algorithmId;
  result.signatureAlgorithm = signerInfo.signatureAlgorithm.algorithmId;

  // (3) Integrity: recomputed digest of the covered bytes == messageDigest attr.
  const attrs = readSignedAttrs(signerInfo);
  const covered = concatBytes(bytes.subarray(a, a + b), bytes.subarray(c, c + d));
  if (!attrs) {
    checks.push({ id: "digest", pass: false, detail: "SignerInfo carries no signed attributes" });
    checks.push({ id: "signature", pass: false, detail: "cannot verify without signed attributes" });
    failures.push("SignerInfo has no signed attributes");
    return result;
  }
  if (!digestAlg) {
    checks.push({
      id: "digest",
      pass: false,
      detail: `unsupported digest algorithm OID ${signerInfo.digestAlgorithm.algorithmId}`,
    });
    failures.push("unsupported digest algorithm");
  } else if (!attrs.messageDigest) {
    checks.push({ id: "digest", pass: false, detail: "messageDigest signed attribute missing" });
    failures.push("messageDigest signed attribute missing");
  } else {
    result.digestValid = constantTimeEqual(digestBytes(digestAlg, covered), attrs.messageDigest);
    checks.push({
      id: "digest",
      pass: result.digestValid,
      detail: result.digestValid
        ? `${digestAlg} over the ${covered.length} signed bytes matches the messageDigest attribute`
        : "document digest does not match the messageDigest attribute — content altered after signing",
    });
    if (!result.digestValid) failures.push("digest mismatch — content altered after signing");
  }

  // (4) Authenticity: the signature over the re-tagged signedAttrs SET.
  const lookup = findSignerCert(signedData, signerInfo);
  const cert = lookup.cert;
  if (!cert) {
    const reason = lookup.reason ?? "signer certificate not found";
    checks.push({ id: "signature", pass: false, detail: `signer certificate not found — ${reason}` });
    failures.push(reason);
    return result;
  }
  result.signer = certInfo(cert);
  const hash = sigDigestAlg ?? digestAlg ?? "SHA-256";
  const math = await verifySignatureMath(cert, signerInfo, attrs.der, hash);
  result.signatureValid = math.valid;
  checks.push({
    id: "signature",
    pass: math.valid,
    detail: math.valid
      ? `signature verifies against the embedded certificate (${result.signer.subjectCommonName ?? "unnamed signer"}) — MATH ONLY, this does not establish trust in that certificate`
      : (math.failure ?? "signature does not verify against the embedded certificate"),
  });
  if (!math.valid) failures.push(math.failure ?? "signature does not verify");

  // (5) RFC 3161 binding — a hard failure when a token is present but unbound.
  result.timestamp = inspectTimestamp(signerInfo);
  checks.push({ id: "timestamp-binding", pass: result.timestamp.bindingOk, detail: result.timestamp.detail });
  if (!result.timestamp.bindingOk) failures.push("timestamp does not bind this signature");

  // (6) Validity window — informational: it does not gate `ok`.
  //
  // The reference clock is the token's own genTime when one is present, and that
  // value is SELF-ASSERTED: `inspectTimestamp` enforces only the RFC 3161
  // messageImprint binding, never the TSA's SignedData signature or its
  // certificate. Anyone who can produce the document's signature can attach a
  // self-made token carrying any genTime and move this check either way, so the
  // detail says so out loud rather than letting a reader take "evaluated against
  // the RFC 3161 genTime" for a trusted timestamp.
  const reference = result.timestamp.genTime ? new Date(result.timestamp.genTime) : new Date();
  const notBefore = new Date(result.signer.notBefore);
  const notAfter = new Date(result.signer.notAfter);
  result.certWindowOk = reference >= notBefore && reference <= notAfter;
  checks.push({
    id: "cert-window",
    pass: result.certWindowOk,
    detail: `${result.certWindowOk ? "signing time falls inside" : "signing time falls OUTSIDE"} the certificate window ${result.signer.notBefore} … ${result.signer.notAfter} (informational — evaluated against ${result.timestamp.genTime ? "the RFC 3161 genTime, which is UNVERIFIED: this profile checks the token's messageImprint binding, not the TSA's own signature, so the time is self-asserted" : "verification time (no timestamp token present)"})`,
  });

  result.ok =
    result.byteRangeOk && result.contentsDerOk && result.digestValid && result.signatureValid && result.timestamp.bindingOk;
  return result;
}

// ── ESigPQSeal ───────────────────────────────────────────────────────────────

const SEAL_RE = new RegExp(`/Type\\s*/${PQ_SEAL_OBJECT_TYPE}/V\\s+1/Seal\\(([A-Za-z0-9+/=]+)\\)`);

/**
 * How much of a seal's `uuaid` field is ever carried out of this module. Comfortably
 * above the 255-character well-formedness bound, so it never changes a verdict — it only
 * stops a hostile document from choosing the size of a public API response.
 */
export const MAX_REPORTED_UUAID_LEN = 300;

/** ASCII control characters — never allowed to reach a rendered check detail. */
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/g;

/**
 * Total, never-throwing rendering of a seal's `uuaid` field for reporting.
 *
 * `String(value)` is NOT total over JSON. `{"uuaid":{"toString":null,"valueOf":null}}`
 * parses into an object whose own properties shadow both primitive-conversion methods
 * with non-callables, so coercing it throws `TypeError: Cannot convert object to
 * primitive value` — an exception that escaped `verifyPdfSignatures` entirely and turned
 * a ~1KB hostile PDF into an HTTP 500 on the public, unauthenticated `/verify-pdf` route.
 * That breaks the contract every consumer here relies on: hostile input must always
 * produce a VERDICT, never an exception.
 *
 * `JSON.stringify` is total over `JSON.parse` output — that output can contain no
 * functions, so no `toJSON` can ever be invoked — and it renders the value's real JSON
 * shape rather than a flattened coercion: `["uuaid:a:b:c"]` reports as `["uuaid:a:b:c"]`
 * instead of a bare, well-formed-LOOKING identifier. The final fallback keeps the
 * function total even for a value that never came from `JSON.parse`.
 */
function assertionText(raw: unknown): string {
  if (typeof raw === "string") return raw;
  try {
    const rendered = JSON.stringify(raw);
    if (typeof rendered === "string") return rendered;
  } catch {
    /* falls through to the type-only rendering */
  }
  return `<unrenderable ${typeof raw} assertion>`;
}

/** Printable, bounded rendering of an asserted identity, safe to put in a check detail. */
function displayAssertion(value: string): string {
  const shown = value.length > 96 ? `${value.slice(0, 96)}\u2026` : value;
  // Quoted and control-stripped: the value is attacker-chosen text about to be printed
  // next to a verdict, and a raw newline in it would let it forge a line of its own.
  return JSON.stringify(shown.replace(CONTROL_CHARS_RE, "\uFFFD"));
}

/**
 * The FIRST seal, deliberately: the genuine seal is embedded BEFORE the classical
 * signature, so it sits at the lowest offset and is covered by that signature. A
 * seal appended after signing lands higher and is not covered — taking the first
 * match ignores it.
 */
function verifyEmbeddedSeal(
  bytes: Uint8Array,
  signatures: PdfSignatureResult[],
  latin1?: string,
): PqSealResult | undefined {
  const text = latin1 ?? toLatin1(bytes);
  const match = SEAL_RE.exec(text);
  if (!match || match.index === undefined) return undefined;

  const failures: string[] = [];
  const result: PqSealResult = {
    present: true,
    ok: false,
    digestBinds: false,
    ed25519: false,
    mldsa65: false,
    fingerprintOk: false,
    keyIdOk: false,
    coveredBySignature: false,
    // Fail-closed default: if `evaluateSeal` throws before reaching the scope test, the
    // document is out of scope and nothing may be attributed from it.
    attributionScopeOk: false,
    attributionScopeDetail: "attribution scope was not evaluated",
    failures,
  };

  // Fail-closed boundary. Everything past this point runs on attacker-authored JSON, and
  // every consumer of this module — apps/api's public, unauthenticated `/verify-pdf`
  // route, the CLI, the web verifier — is documented to rely on it answering with a
  // VERDICT rather than throwing; an exception there becomes an HTTP 500 that reports
  // nothing at all about the document. A seal that cannot be evaluated is therefore
  // reported as a seal that did not verify, with the reason in `failures`, and it carries
  // no identity forward. The known instance of this class (a `uuaid` field that cannot be
  // coerced to a primitive) is fixed at its own root in `assertionText`; this boundary
  // exists so the next one is a failed check rather than an outage.
  try {
    evaluateSeal(bytes, text, signatures, match, result, failures);
  } catch (e) {
    failures.push(`seal could not be evaluated: ${(e as Error)?.message ?? "unknown error"}`);
    result.ok = false;
    result.assertedUuaid = undefined;
    result.attributionScopeOk = false;
    result.attributionScopeDetail = "the seal could not be evaluated — nothing is in scope for attribution";
  }
  return result;
}

/**
 * The seal evaluation proper, mutating `result` / `failures` in place. Split out of
 * {@link verifyEmbeddedSeal} for one reason only: so the caller can wrap all of it in a
 * single fail-closed boundary.
 */
function evaluateSeal(
  bytes: Uint8Array,
  text: string,
  signatures: PdfSignatureResult[],
  match: RegExpExecArray,
  result: PqSealResult,
  failures: string[],
): void {
  let seal: EsigPqSeal;
  try {
    seal = JSON.parse(new TextDecoder("utf-8").decode(fromBase64(match[1]))) as EsigPqSeal;
  } catch (e) {
    failures.push(`seal payload is not valid JSON: ${(e as Error).message}`);
    return;
  }

  const structureErrors = sealStructureErrors(seal);
  if (structureErrors.length) {
    failures.push(...structureErrors);
    return;
  }
  result.alg = seal.alg;
  result.keyId = seal.keyId;
  result.ed25519PublicKeyHex = sealEd25519PublicKeyHex(seal);
  result.mldsa65Fpr = seal.keys.mldsa65Fpr;
  result.signedAt = seal.signedAt;
  result.coveredBytes = seal.coveredBytes;

  // The optional signer-asserted identity. Recorded here as a raw CLAIM only — whether
  // the seal that carries it actually verifies is settled below, and `assertedUuaid` is
  // populated from it afterwards so no unverified seal can hand an identity onward.
  // A field absent from the payload leaves BOTH properties unset, which is what keeps a
  // seal that asserts nothing reported exactly as it was before this existed.
  const rawAssertion = (seal as { uuaid?: unknown }).uuaid;
  if (rawAssertion !== undefined) {
    const asText = assertionText(rawAssertion);
    result.uuaidAssertion = asText.length > MAX_REPORTED_UUAID_LEN ? asText.slice(0, MAX_REPORTED_UUAID_LEN) : asText;
    result.uuaidAssertionWellFormed = isWellFormedUuaidAssertion(rawAssertion);
  }

  if (seal.coveredBytes > bytes.length) {
    failures.push(`seal coveredBytes (${seal.coveredBytes}) is out of range for a ${bytes.length}-byte file`);
  } else {
    result.digestBinds = bytesToHex(sha256(bytes.subarray(0, seal.coveredBytes))) === seal.digest;
    if (!result.digestBinds) failures.push("post-quantum digest does not match the document — content altered");
  }

  const verdict = verifyPqSealSignatures(seal);
  result.ed25519 = verdict.ed25519;
  result.mldsa65 = verdict.mldsa65;
  result.fingerprintOk = verdict.fingerprintOk;
  result.keyIdOk = verdict.keyIdOk;
  if (!verdict.ed25519) failures.push("Ed25519 seal signature invalid");
  if (!verdict.mldsa65) failures.push("ML-DSA-65 seal signature invalid");
  if (!verdict.fingerprintOk) failures.push("ML-DSA-65 fingerprint inconsistent with its public key");
  if (!verdict.keyIdOk) failures.push("seal keyId inconsistent with its public keys");

  // The whole seal object — and the prefix its digest covers — must sit inside a
  // signature's first signed chunk, or the classical signature does not protect it.
  const sealEnd = match.index + match[0].length;
  result.coveredBySignature = signatures.some(
    (s) => s.byteRangeOk && sealEnd <= s.byteRange[0] + s.byteRange[1] && seal.coveredBytes <= s.byteRange[0] + s.byteRange[1],
  );
  if (!result.coveredBySignature) {
    failures.push("seal lies outside every signed byte range — it is not protected by a classical signature");
  }

  // ATTRIBUTION SCOPE. Reported alongside the seal, never folded into `ok`: a document
  // that grew a revision after its sealed ceremony is not a broken document — its
  // signatures and its seal are exactly as valid as they were — it is a document whose
  // signer never saw all of it. Only attribution is refused (see the field's own note).
  const scope = evaluateAttributionScope(text, signatures, match, sealEnd, seal.coveredBytes, bytes.length);
  result.attributionScopeOk = scope.ok;
  result.attributionScopeDetail = scope.detail;

  // `ok` deliberately does NOT include the shape of the identity assertion. A malformed
  // `uuaid` is a bad CLAIM inside an otherwise sound seal: the document is still provably
  // unaltered and still provably signed by the seal key, and collapsing the two would
  // report a math-valid document as structurally broken. The claim gets its own failing
  // check (`pq-seal-uuaid-format`), which is what actually sinks the consumer's verdict —
  // so this is fail-closed on attribution without lying about the signature.
  result.ok = result.digestBinds && verdict.ok && result.coveredBySignature;

  // Only a fully-verified seal may carry an identity forward. Anything less — a broken
  // signature, a digest that no longer binds, a seal appended outside every signed range —
  // means whoever wrote that name did not demonstrably author this document.
  if (result.ok && result.uuaidAssertionWellFormed && result.uuaidAssertion !== undefined) {
    result.assertedUuaid = result.uuaidAssertion;
  }
}

// ── Attribution scope (IAASO-0004 §6.2 — whitelist v3, ratified 2026-08-11) ──
//
// THE PROPERTY THIS SECTION ESTABLISHES, stated once so the rules below can be read
// against it:
//
//     Every byte of the file is either (1) inside the prefix the seal's own digest
//     binds, (2) examined here and admitted as PDF signature machinery, or (3) inside
//     the covering signature's /Contents hole — which is CONSTRAINED, not trusted, to
//     one hex string holding the CMS blob and nothing but zero padding after it.
//
// The file is `[0, P) ‖ [P, a) ‖ [a, b) ‖ [b, e)` where P is `seal.coveredBytes`,
// `[a, b)` is the /Contents hole of the covering signature G, and e == filesize (R1).
// [0, P) is category 1 — a single byte changed there breaks `digestBinds`. [P, a) and
// [b, e) are category 2, examined byte-for-byte by the whitelist below. [a, b) is
// category 3, checked by `holeDeny` below.
//
// v1 examined only `[sealObjectEnd, a)` and was fully bypassable three ways, all
// reproduced: content before the seal object ([P, sealStart) was unexamined), content
// after the /Contents hole ([b, e) was unexamined), and `/A#50` — the hex escape a
// conforming reader decodes to `/AP` — walking past a raw-byte name ban.
//
// v2 closed those, then called `[a, b)` "the CMS blob, verified cryptographically rather
// than parsed" and did not look at it. That was wrong, and the exploit was demonstrated
// end to end: the hole is the ONE region neither the classical digest (which tiles around
// it) nor the seal digest (which stops at P) covers, so an attacker-authored document can
// declare an oversized hole, put a real CMS at the front of it, and park a whole
// renderable `4 0 obj … stream … endobj` in the padding — then point a signed xref entry
// in `[b, e)` at it. Every cryptographic check stays green because every byte the crypto
// covers really is intact; the RENDERED document is the attacker's. v3 therefore adds:
//
//   H1 — the hole is exactly `<hex>`, even-length, and every hex pair beyond the CMS's
//        own DER-declared length is `00`. Nothing else may live there.
//   M2 — every `n` xref entry in the examined regions must resolve: the bytes at its
//        offset declare that very object, and that declaration is either in the sealed
//        prefix or one this walk itself admitted. Offsets into the hole, into a
//        mismatched header, or at any non-declaration byte are refused.

/**
 * Hard cap on the COMBINED size of the two examined regions.
 *
 * Measured on real @e-sig/core@0.6.0 output (both its own vendored pqSeal path and a
 * seal spliced in ahead of it): region1 = 10,413 bytes, of which 10,158 is the seal
 * object's own base64 payload, and region2 = 787 bytes — 11,200 together. 128 KiB
 * leaves an order of magnitude of headroom for a larger seal while keeping this
 * parser's work bounded on a hostile 20 MB upload.
 */
export const MAX_ATTRIBUTION_REGION_BYTES = 131_072;

/**
 * Most `N G obj` declarations indexed out of the sealed prefix. The index is what lets
 * an object in the examined regions be classified as a REWRITE of something the victim
 * signed rather than as a new one, so it has to cover the whole prefix — and therefore
 * has to be bounded. Beyond this the document is refused rather than half-indexed,
 * because a missing entry silently downgrades a rewrite into a "new object".
 */
const MAX_PREFIX_OBJECTS = 100_000;

// PDF whitespace is exactly these six bytes (ISO 32000-1 §7.2.2). Spelled out rather than
// written `\s`, which over a latin1 view would also swallow 0xA0 and friends as "space".
const PDF_WS = "\\0\\t\\n\\f\\r ";
const RE_TOK_WS = new RegExp(`[${PDF_WS}]+`, "y");
const RE_TOK_COMMENT = /%[^\r\n]*/y;
const RE_TOK_OBJ_HEADER = new RegExp(`(\\d{1,10})[${PDF_WS}]+(\\d{1,10})[${PDF_WS}]+obj(?![A-Za-z0-9])`, "y");
const RE_TOK_ENDOBJ = /endobj(?![A-Za-z0-9])/y;
const RE_TOK_XREF = /xref(?![A-Za-z0-9])/y;
const RE_TOK_XREF_SUB = new RegExp(`[${PDF_WS}]*(\\d{1,10})[${PDF_WS}]+(\\d{1,10})[${PDF_WS}]*`, "y");
const RE_TOK_XREF_ENTRY = new RegExp(`(\\d{10})[${PDF_WS}]+(\\d{5})[${PDF_WS}]+([nf])[${PDF_WS}]{0,2}`, "y");
const RE_TOK_TRAILER = /trailer(?![A-Za-z0-9])/y;
const RE_TOK_STARTXREF = new RegExp(`startxref[${PDF_WS}]+\\d{1,20}`, "y");

// A PDF name ends at a delimiter, so `/APartial` is NOT `/AP` — the negative lookahead is
// what keeps the ban from being a substring match on unrelated names. `#` is excluded from
// the lookahead only so `/AP#20` still reads as `/AP`; the escape ban below is what makes
// the whole `#`-spelling class unreachable, in either direction.
const RE_KEY_AP = /\/AP(?![A-Za-z0-9#])/;

const RE_PDF_NUMBER = /^[+-]?(?:\d{1,20}(?:\.\d{0,20})?|\.\d{1,20})$/;
const RE_INDIRECT_REF = new RegExp(`^\\d{1,10} \\d{1,10} R$`);
const RE_REF_ARRAY = new RegExp(`^\\[ ?(?:\\d{1,10} \\d{1,10} R ?)*\\]$`);
const RE_INTEGER = /^[+-]?\d{1,10}$/;
const RE_VALUE_REF = new RegExp(`\\d{1,10}[${PDF_WS}]+\\d{1,10}[${PDF_WS}]+R(?![A-Za-z0-9])`, "y");
const RE_VALUE_NUMBER = /[+-]?(?:\d{1,20}(?:\.\d{0,20})?|\.\d{1,20})(?![A-Za-z0-9])/y;
const RE_VALUE_KEYWORD = /(?:true|false|null)(?![A-Za-z0-9])/y;

const RE_PREFIX_OBJ = new RegExp(`(?:^|[${PDF_WS}])(\\d{1,10})[${PDF_WS}]+\\d{1,10}[${PDF_WS}]+obj(?![A-Za-z0-9])`, "g");

/**
 * The /Contents hole, whole: `<` ‖ hex ‖ `>` and nothing else. Anchored at both ends, so
 * a byte before the `<` or after the `>` (other than PDF whitespace, which a reader
 * discards) is a denial rather than a skip.
 */
const RE_HOLE = new RegExp(`^<([0-9A-Fa-f]+)>[${PDF_WS}]*$`);

/** Verbatim, for every way the hole can carry something the signature does not: H1. */
const HOLE_DENY = "signature container carries bytes beyond the cryptographic signature";

/**
 * A deny reason, or null: does the covering signature's /Contents hole `[a, b)` hold ONLY
 * the CMS blob and zero padding?
 *
 * This is the one region of the file no digest covers — the classical signature tiles
 * around it by construction and the seal's digest stops at P — so "it is the signature, so
 * it needs no parsing" is exactly the assumption an attacker writes into. A hole is a hex
 * string whose value a reader never renders; anything that is NOT that (raw object syntax
 * after the `>`, a second string, or PDF written into the padding as hex and pointed at by
 * a signed xref entry) is refused here rather than trusted for being "inside the signature".
 *
 * Total: bounded by the cap, no recursion, every branch returns.
 */
function holeDeny(hole: string): string | null {
  if (hole.length > MAX_ATTRIBUTION_REGION_BYTES) {
    return `a ${hole.length}-byte /Contents hole, past the ${MAX_ATTRIBUTION_REGION_BYTES}-byte signature-container cap`;
  }
  const m = RE_HOLE.exec(hole);
  if (!m) return HOLE_DENY;
  const hex = m[1];
  // An odd nibble count means the last pair is half a byte: a reader that pads it and one
  // that drops it disagree about the bytes, so there is no single document to attribute.
  if (hex.length % 2 !== 0) return HOLE_DENY;
  const der = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < der.length; i++) {
    der[i] = (HEX_NIBBLE[hex.charCodeAt(2 * i)] << 4) | HEX_NIBBLE[hex.charCodeAt(2 * i + 1)];
  }
  const declared = derTotalLength(der);
  if (declared === null || declared > der.length) return "a /Contents hole that does not hold a well-formed CMS blob";
  // Past the CMS's OWN declared length, the only byte a signer writes is the placeholder
  // zero it reserved. `00` renders as nothing in every syntax; any other value is content.
  for (let i = declared; i < der.length; i++) if (der[i] !== 0) return HOLE_DENY;
  return null;
}

/**
 * The seal object, in the ONE shape this ecosystem writes it: `/Type`, `/V 1`, `/Seal`
 * and NOTHING else, with a base64 payload. Admitted as an exact shape rather than as a
 * whitelisted dictionary because the seal is the only object in the examined regions that
 * legitimately carries kilobytes of opaque data — so it is also the obvious place to hide
 * something, and a key-set check alone would let `/Seal(…)/OpenAction 9 0 R` through.
 */
const SEAL_DICT_RE = new RegExp(
  `^<<[${PDF_WS}]*/Type[${PDF_WS}]*/${PQ_SEAL_OBJECT_TYPE}[${PDF_WS}]*/V[${PDF_WS}]+1[${PDF_WS}]*/Seal[${PDF_WS}]*\\([A-Za-z0-9+/=]*\\)[${PDF_WS}]*>>$`,
);

// CLOSED key allowsets. Every one is the exact set @e-sig/core@0.6.0 emits, verified by
// dumping the real bytes of both examined regions (see the fixtures' quoted machinery).
// A key outside the set is a denial — never "unknown, therefore harmless".
const SIG_KEYS: ReadonlySet<string> = new Set([
  "Type", "Filter", "SubFilter", "Contents", "ByteRange", "Reason", "M", "ContactInfo", "Location", "Name", "Prop_Build",
]);
/** `/Prop_Build <</Filter <</Name /Adobe.PPKLite>>>>` — the only inline dictionary the signer emits. */
const SIG_NESTED_KEYS: ReadonlySet<string> = new Set(["Filter", "Name"]);
const WIDGET_KEYS: ReadonlySet<string> = new Set(["Type", "Subtype", "FT", "Rect", "V", "T", "F", "P"]);
const ACROFORM_KEYS: ReadonlySet<string> = new Set(["Type", "Fields", "SigFlags"]);
const TRAILER_KEYS: ReadonlySet<string> = new Set(["Size", "Root", "Prev", "Info", "ID"]);

/**
 * The ONLY keys a signing revision may add to or change on an object the sealed prefix
 * already defines, by that object's own `/Type`. Everything else about a rewritten object
 * must be byte-identical (modulo whitespace) to the version the seal's digest covers.
 *
 * This is what makes the catalog and page rewrites safe to admit at all: `/Root`-carrying
 * and `/Type/Page` dictionaries are exactly the shapes a reader follows to decide what to
 * render, and v1's "the dict mentions /Root, therefore it is machinery" test admitted any
 * of them. Anchoring the rewrite to what the VICTIM signed removes the whole class: the
 * signer may point the catalog at its new AcroForm and add its widget to a page's /Annots,
 * and may do nothing else.
 */
const INTRODUCIBLE_KEYS: Readonly<Record<string, ReadonlySet<string>>> = {
  "/Catalog": new Set(["AcroForm"]),
  "/Page": new Set(["Annots"]),
  "/AcroForm": new Set(["Fields", "SigFlags"]),
};
const NOTHING_INTRODUCIBLE: ReadonlySet<string> = new Set<string>();

function stickyExec(re: RegExp, text: string, at: number): RegExpExecArray | null {
  re.lastIndex = at;
  return re.exec(text);
}

/** Sticky match that must also finish inside `end` — sticky alone only pins the START. */
function boundedExec(re: RegExp, text: string, at: number, end: number): RegExpExecArray | null {
  re.lastIndex = at;
  const m = re.exec(text);
  return m && re.lastIndex <= end ? m : null;
}

function isDelimiterOrWs(c: string): boolean {
  return (
    c === "\0" || c === "\t" || c === "\n" || c === "\f" || c === "\r" || c === " " ||
    c === "(" || c === ")" || c === "<" || c === ">" || c === "[" || c === "]" ||
    c === "{" || c === "}" || c === "/" || c === "%"
  );
}

/** Whitespace and `%` comments, which a PDF tokenizer treats identically. */
function skipTrivia(text: string, at: number, end: number): number {
  let i = at;
  while (i < end) {
    const c = text[i];
    if (c === "\0" || c === "\t" || c === "\n" || c === "\f" || c === "\r" || c === " ") {
      i++;
      continue;
    }
    if (c === "%") {
      while (i < end && text[i] !== "\r" && text[i] !== "\n") i++;
      continue;
    }
    break;
  }
  return i;
}

/**
 * End offset (exclusive) of the `<< … >>` dictionary starting at `at`, or null when it is
 * not terminated before `end`.
 *
 * Balanced over nested dictionaries and aware of `( … )` literal strings (with escapes and
 * nesting) and `< … >` hex strings, so a `>>` inside a string cannot close it early. Total
 * by construction: hostile bytes make it return null, never throw, and every branch
 * advances `i`.
 */
function dictEnd(text: string, at: number, end: number): number | null {
  if (text[at] !== "<" || text[at + 1] !== "<") return null;
  let depth = 0;
  let i = at;
  while (i < end) {
    const c = text[i];
    if (c === "<" && text[i + 1] === "<") {
      depth++;
      i += 2;
      continue;
    }
    if (c === ">" && text[i + 1] === ">") {
      depth--;
      i += 2;
      if (depth <= 0) return depth === 0 ? i : null;
      continue;
    }
    if (c === "(") {
      let nest = 1;
      i++;
      while (i < end && nest > 0) {
        const s = text[i];
        if (s === "\\") {
          i += 2;
          continue;
        }
        if (s === "(") nest++;
        else if (s === ")") nest--;
        i++;
      }
      continue;
    }
    if (c === "<") {
      const close = text.indexOf(">", i + 1);
      if (close < 0 || close >= end) return null;
      i = close + 1;
      continue;
    }
    i++;
  }
  return null;
}

/**
 * A dictionary parsed into its TOP-LEVEL key/value pairs, plus the key names of every
 * inline dictionary nested inside it at any depth.
 *
 * Real parsing, not pattern matching: v1 asked "does this dictionary CONTAIN the token
 * /Root?" and so admitted `<</Type/Attack/Note(…)/Root 1 0 R>>`. Key SETS can only be
 * checked against an allowset once the keys are actually known, which means knowing where
 * each value ends — `/V 7 0 R` is one value spanning three tokens, and `/Filter /X` is a
 * key whose value is a name that must not be mistaken for the next key.
 */
interface ParsedDict {
  /** Top-level key names in document order; duplicates preserved so they can be refused. */
  readonly keys: string[];
  /** Last value per key, whitespace-normalized, WITHOUT the leading `/`-name delimiter. */
  readonly values: Map<string, string>;
  /** Key names one or more levels down, for allowsets that reach into inline dictionaries. */
  readonly nestedKeys: string[];
}

function normalizeValue(raw: string): string {
  return raw.replace(/[\0\t\n\f\r ]+/g, " ").trim();
}

function readName(text: string, at: number, end: number): { name: string; next: number } | null {
  if (text[at] !== "/") return null;
  let j = at + 1;
  while (j < end && !isDelimiterOrWs(text[j])) j++;
  return { name: text.slice(at + 1, j), next: j };
}

/** Offset after the `( … )` literal string starting at `at`, or -1. */
function skipLiteralString(text: string, at: number, end: number): number {
  let nest = 1;
  let i = at + 1;
  while (i < end) {
    const c = text[i];
    if (c === "\\") {
      i += 2;
      continue;
    }
    if (c === "(") nest++;
    else if (c === ")" && --nest === 0) return i + 1;
    i++;
  }
  return -1;
}

/** Offset after the `[ … ]` array starting at `at`, or -1. Elements are values, recursively. */
function skipArray(text: string, at: number, end: number, nestedKeys: string[], depth: number): number {
  if (text[at] !== "[") return -1;
  let i = at + 1;
  for (;;) {
    i = skipTrivia(text, i, end);
    if (i >= end) return -1;
    if (text[i] === "]") return i + 1;
    const next = readValue(text, i, end, nestedKeys, depth);
    if (next < 0) return -1;
    i = next;
  }
}

/**
 * Offset after ONE complete PDF value starting at `at`, or -1 when the bytes are not a
 * value this profile understands. Unknown syntax is a denial, not a skip.
 */
function readValue(text: string, at: number, end: number, nestedKeys: string[], depth: number): number {
  if (at >= end || depth > 8) return -1;
  const c = text[at];
  if (c === "/") return readName(text, at, end)?.next ?? -1;
  if (c === "(") return skipLiteralString(text, at, end);
  if (c === "<" && text[at + 1] === "<") {
    const close = dictEnd(text, at, end);
    if (close === null) return -1;
    return parseDictInto(text.slice(at, close), null, nestedKeys, depth + 1) ? close : -1;
  }
  if (c === "<") {
    const close = text.indexOf(">", at + 1);
    return close < 0 || close >= end ? -1 : close + 1;
  }
  if (c === "[") return skipArray(text, at, end, nestedKeys, depth + 1);
  // `N G R` before a bare number: an indirect reference starts with a number too, and
  // taking the number alone would leave `G R` to be mis-read as the next key.
  const ref = boundedExec(RE_VALUE_REF, text, at, end);
  if (ref) return RE_VALUE_REF.lastIndex;
  const keyword = boundedExec(RE_VALUE_KEYWORD, text, at, end);
  if (keyword) return RE_VALUE_KEYWORD.lastIndex;
  const num = boundedExec(RE_VALUE_NUMBER, text, at, end);
  if (num) return RE_VALUE_NUMBER.lastIndex;
  return -1;
}

/**
 * Parse `<< … >>` into `top` (when given) and push every nested key name into `nestedKeys`.
 * Returns false on anything it cannot account for — a parse failure is a denial.
 */
function parseDictInto(
  dict: string,
  top: { keys: string[]; values: Map<string, string> } | null,
  nestedKeys: string[],
  depth: number,
): boolean {
  if (depth > 8) return false;
  if (!dict.startsWith("<<") || !dict.endsWith(">>")) return false;
  const end = dict.length - 2;
  let i = 2;
  for (;;) {
    i = skipTrivia(dict, i, end);
    if (i >= end) return true;
    const key = readName(dict, i, end);
    if (!key) return false;
    i = skipTrivia(dict, key.next, end);
    const valueStart = i;
    const next = readValue(dict, i, end, nestedKeys, depth);
    if (next < 0) return false;
    if (top) {
      top.keys.push(key.name);
      top.values.set(key.name, normalizeValue(dict.slice(valueStart, next)));
    } else {
      nestedKeys.push(key.name);
    }
    i = next;
  }
}

function parseDict(dict: string): ParsedDict | null {
  const top = { keys: [] as string[], values: new Map<string, string>() };
  const nestedKeys: string[] = [];
  return parseDictInto(dict, top, nestedKeys, 0) ? { keys: top.keys, values: top.values, nestedKeys } : null;
}

/** The first key outside `allowed`, rendered for a deny message — or null. */
function keyOutside(keys: readonly string[], allowed: ReadonlySet<string>): string | null {
  for (const k of keys) if (!allowed.has(k)) return `/${k}`;
  return null;
}

function repeatedKey(keys: readonly string[]): string | null {
  const seen = new Set<string>();
  for (const k of keys) {
    if (seen.has(k)) return `/${k}`;
    seen.add(k);
  }
  return null;
}

function isZeroRect(value: string): boolean {
  if (!value.startsWith("[") || !value.endsWith("]")) return false;
  const parts = value.slice(1, -1).trim().split(" ").filter(Boolean);
  return parts.length === 4 && parts.every((p) => RE_PDF_NUMBER.test(p) && Number(p) === 0);
}

/**
 * A deny reason, or null: is this a dictionary a signing revision may INTRODUCE?
 *
 * Three closed shapes, each selected by `/Type` and then checked as a key SET — never by
 * "the dictionary contains this token", which is what let v1 through.
 */
function newObjectDeny(d: ParsedDict): string | null {
  const type = d.values.get("Type");
  if (type === "/Sig") {
    const extra = keyOutside(d.keys, SIG_KEYS);
    if (extra) return `a signature dictionary carrying ${extra}`;
    const nested = keyOutside(d.nestedKeys, SIG_NESTED_KEYS);
    if (nested) return `a signature dictionary whose inline dictionaries carry ${nested}`;
    return null;
  }
  if (type === "/Annot") {
    const subtype = d.values.get("Subtype");
    if (subtype !== "/Widget") return `an annotation of subtype ${subtype ?? "(none)"}`;
    const extra = keyOutside(d.keys, WIDGET_KEYS);
    if (extra) return `a signature widget carrying ${extra}`;
    if (d.nestedKeys.length) return "a signature widget carrying an inline dictionary";
    const rect = d.values.get("Rect");
    // A widget rectangle is the one place in the whitelist where geometry is visible to a
    // reader, so it must be the invisible [0 0 0 0] a signature field declares — and it
    // must SAY so: a missing /Rect is refused rather than assumed to be all-zero.
    if (rect === undefined) return "a signature widget with no /Rect";
    if (!isZeroRect(rect)) return `a non-zero /Rect ${rect}`;
    const ft = d.values.get("FT");
    if (ft !== undefined && ft !== "/Sig") return `a form field of type ${ft}`;
    return null;
  }
  if (type === "/AcroForm") {
    const extra = keyOutside(d.keys, ACROFORM_KEYS);
    if (extra) return `an AcroForm dictionary carrying ${extra}`;
    if (!d.values.has("Fields")) return "an AcroForm dictionary with no /Fields";
    if (d.nestedKeys.length) return "an AcroForm dictionary carrying an inline dictionary";
    return null;
  }
  return `an object of type ${type ?? "(untyped)"} that is not signature machinery`;
}

/**
 * A deny reason, or null: is this a legal REWRITE of an object the sealed prefix already
 * defines? Everything must be identical to the version the seal's digest covers, except
 * the one or two keys signature machinery legitimately introduces for that `/Type`.
 */
function rewriteDeny(d: ParsedDict, prior: ParsedDict, objNum: number): string | null {
  const type = prior.values.get("Type");
  const label = `a rewritten object ${objNum}${type ? ` (${type})` : ""}`;
  const introducible = (type && INTRODUCIBLE_KEYS[type]) || NOTHING_INTRODUCIBLE;
  for (const k of prior.keys) {
    if (!d.values.has(k)) return `${label} that DROPS /${k}`;
  }
  for (const k of d.keys) {
    const after = d.values.get(k)!;
    if (prior.values.get(k) === after) continue;
    if (!introducible.has(k)) {
      return prior.values.has(k) ? `${label} whose /${k} changed` : `${label} carrying a new /${k}`;
    }
    // The introduced value may only POINT at objects — never inline new content, which is
    // what keeps a rewritten page from carrying its own appearance or annotation dictionary.
    if (!RE_INDIRECT_REF.test(after) && !RE_REF_ARRAY.test(after) && !RE_INTEGER.test(after)) {
      return `${label} whose /${k} is ${after.length > 40 ? "not a plain reference" : after}, not an indirect reference`;
    }
  }
  return null;
}

/** What the sealed prefix declares, indexed once per evaluation. */
interface PrefixIndex {
  /** `objectNumber → offset of the `<<` of its LAST dictionary declaration`. */
  readonly dicts: Map<number, number>;
  /**
   * `objectNumber → offset of the `N` of its LAST `N G obj` declaration`, dictionary or
   * not. Streams, numbers and strings are in here too: an xref entry may legitimately
   * point at a content stream the seal covers, and M2 has to be able to say so.
   */
  readonly lastDecl: Map<number, number>;
}

/**
 * Every `N G obj` declaration in the sealed prefix `[0, limit)`, indexed — or null when the
 * prefix declares more objects than this profile will index.
 *
 * Built once per evaluation rather than searched per object: the alternative is an
 * O(filesize) scan per object in the examined regions, which a hostile region full of
 * one-object updates turns into an amplifier on a public route.
 */
function indexPrefixObjects(text: string, limit: number): PrefixIndex | null {
  const dicts = new Map<number, number>();
  const lastDecl = new Map<number, number>();
  RE_PREFIX_OBJ.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = RE_PREFIX_OBJ.exec(text)) !== null) {
    if (m.index >= limit) break;
    const objNum = Number(m[1]);
    // `(?:^|WS)` consumes exactly one whitespace byte unless the match is at offset 0, so
    // this is where the object NUMBER starts — the offset an xref entry has to name.
    const headerAt = /\d/.test(m[0][0]) ? m.index : m.index + 1;
    if (lastDecl.size >= MAX_PREFIX_OBJECTS && !lastDecl.has(objNum)) return null;
    lastDecl.set(objNum, headerAt);
    const at = skipTrivia(text, m.index + m[0].length, limit);
    // Only a dictionary object can be a catalog/page/AcroForm, and requiring `<<` here is
    // what keeps a stray `3 0 obj` inside a compressed stream out of the index.
    if (text[at] === "<" && text[at + 1] === "<") {
      if (dicts.size >= MAX_PREFIX_OBJECTS && !dicts.has(objNum)) return null;
      dicts.set(objNum, at);
    }
    // Overlapping declarations are impossible, but a global regex that consumed the leading
    // whitespace would skip a declaration starting on the very next byte.
    RE_PREFIX_OBJ.lastIndex = m.index + m[0].length;
  }
  return { dicts, lastDecl };
}

/**
 * Most PRE-EXISTING objects one signing revision may rewrite. @e-sig/core rewrites exactly
 * two: the catalog, to point at its new AcroForm, and one page, to add its widget to
 * /Annots.
 *
 * This is a COST bound as much as a policy one. Classifying a rewrite means parsing the
 * object's definition out of the sealed prefix, which is O(prefix) — and in a transplant the
 * attacker authors that prefix too, so `1 0 obj <<` nested a thousand deep behind a 20 MB
 * dictionary, rewritten once per object in the examined region, is a request that costs
 * gigabytes of parsing. Distinct rewrites are capped here and repeated ones are memoized, so
 * the total is O(prefix) no matter what the region asks for.
 */
const MAX_REWRITTEN_OBJECTS = 8;

const PREFIX_TOO_LARGE = "a sealed prefix declaring more objects than this profile will index";

/**
 * Most xref entries one evaluation will resolve. Each costs ~18 bytes of region, so the
 * region cap already bounds this an order of magnitude below the limit — the explicit
 * number is here so the bound is stated rather than inferred from another constant.
 */
const MAX_XREF_ENTRIES = 16_384;

/** One `n` entry of a cross-reference table found inside an examined region. */
interface XrefEntry {
  readonly objNum: number;
  readonly gen: number;
  /** The 10-digit offset the entry names — where a reader will look for that object. */
  readonly offset: number;
}

/** A declaration this walk admitted, keyed by the offset an xref entry would name. */
interface AdmittedDecl {
  readonly objNum: number;
  readonly gen: number;
}

/** Everything one attribution-scope evaluation needs to classify what it walks. */
interface ScopeCtx {
  /** The whole document, latin1 — one char per byte, so index === offset. */
  readonly text: string;
  /** Absolute offset of the `/Type/ESigPQSeal` match: identifies the ONE admissible seal. */
  readonly sealMatchIndex: number;
  /** What the sealed prefix declares; null once the index overflowed. */
  readonly prefixObjects: PrefixIndex | null;
  /** End of the sealed prefix — the boundary between "the victim signed it" and "examined". */
  readonly coveredBytes: number;
  /** First byte of the covering signature's /Contents hole. */
  readonly holeStart: number;
  /** First byte after that hole — where the second signed chunk resumes. */
  readonly tailStart: number;
  /** Sealed definitions already parsed, so a repeated rewrite costs one Map hit. */
  readonly priorCache: Map<number, ParsedDict | null>;
  /** `header offset → what was admitted there`, filled as the regions are walked (M2). */
  readonly admitted: Map<number, AdmittedDecl>;
  /** Every `n` entry seen, resolved once BOTH regions are walked (M2). */
  readonly xrefEntries: XrefEntry[];
  /** Prefix declarations parsed to judge a redirect, capped and memoized by offset. */
  readonly redirectCache: Map<number, ParsedDict | null>;
}

/**
 * The sealed definition of object `objNum`, parsed and memoized — or a deny reason.
 * `undefined` means the object is NEW (the sealed prefix never declared it).
 */
function priorDefinition(ctx: ScopeCtx, objNum: number): ParsedDict | undefined | string {
  if (ctx.prefixObjects === null) return PREFIX_TOO_LARGE;
  const priorAt = ctx.prefixObjects.dicts.get(objNum);
  if (priorAt === undefined) return undefined;

  const cached = ctx.priorCache.get(objNum);
  if (cached !== undefined) return cached ?? `a rewrite of object ${objNum}, whose sealed definition cannot be parsed`;
  if (ctx.priorCache.size >= MAX_REWRITTEN_OBJECTS) {
    return `more than ${MAX_REWRITTEN_OBJECTS} rewrites of objects the sealed revision already defined`;
  }

  const priorClose = dictEnd(ctx.text, priorAt, ctx.coveredBytes);
  const parsed = priorClose === null ? null : parseDict(ctx.text.slice(priorAt, priorClose));
  ctx.priorCache.set(objNum, parsed);
  return parsed ?? `a rewrite of object ${objNum}, whose sealed definition cannot be read back`;
}

/** A deny reason, or null, for one `N G obj … endobj` inside an examined region. */
function objectDeny(ctx: ScopeCtx, dict: string, objNum: number, absStart: number, absEnd: number): string | null {
  // The seal itself, identified by POSITION rather than by type: a second object claiming
  // /Type/ESigPQSeal is not the seal this verdict is about and falls through to the shapes
  // below, where no `/Type` matches and it is denied.
  if (absStart <= ctx.sealMatchIndex && ctx.sealMatchIndex < absEnd) {
    return SEAL_DICT_RE.test(dict) ? null : "a post-quantum seal object carrying more than /Type, /V and /Seal";
  }
  const parsed = parseDict(dict);
  if (!parsed) return `an object dictionary that cannot be parsed (at offset ${absStart})`;
  const repeated = repeatedKey(parsed.keys);
  // A repeated key means two readers can disagree about this object's value — the exact
  // ambiguity an attribution must not be built on.
  if (repeated) return `an object dictionary repeating the key ${repeated}`;

  const prior = priorDefinition(ctx, objNum);
  if (typeof prior === "string") return prior;
  if (prior === undefined) return newObjectDeny(parsed);
  return rewriteDeny(parsed, prior, objNum);
}

interface WalkOutcome {
  /** The half-written dictionary the /Contents hole bisects, when the region ends inside one. */
  readonly truncatedHead: string | null;
  readonly truncatedObjNum: number;
  readonly truncatedGen: number;
  /** Absolute offset of that object's `N G obj`, so M2 can admit it once it is validated. */
  readonly truncatedHeaderAt: number;
}

/**
 * A deny reason, or a description of how the region ended: does `region` (whose first byte
 * sits at absolute offset `base`) hold nothing but PDF incremental-update machinery?
 *
 * TOTAL over hostile bytes — every path returns a string or an outcome, every branch
 * advances, and the caller has already capped the region.
 */
function walkRegion(ctx: ScopeCtx, region: string, base: number, allowTruncatedTail: boolean): string | WalkOutcome {
  let i = 0;
  while (i < region.length) {
    if (stickyExec(RE_TOK_WS, region, i)) {
      i = RE_TOK_WS.lastIndex;
      continue;
    }
    if (stickyExec(RE_TOK_COMMENT, region, i)) {
      i = RE_TOK_COMMENT.lastIndex; // covers %%EOF
      continue;
    }
    if (stickyExec(RE_TOK_STARTXREF, region, i)) {
      i = RE_TOK_STARTXREF.lastIndex;
      continue;
    }
    if (stickyExec(RE_TOK_XREF, region, i)) {
      i = RE_TOK_XREF.lastIndex;
      for (;;) {
        const sub = stickyExec(RE_TOK_XREF_SUB, region, i);
        if (!sub) break; // `trailer`, or anything else, is the outer loop's business
        const first = Number(sub[1]);
        const count = Number(sub[2]);
        // 20 bytes per entry, so the region cap already bounds this — the explicit test only
        // stops a declared count from spinning the loop before the entries run out.
        if (!Number.isSafeInteger(count) || count * 20 > region.length) {
          return "an xref subsection larger than the region holding it";
        }
        i = RE_TOK_XREF_SUB.lastIndex;
        for (let k = 0; k < count; k++) {
          const entry = stickyExec(RE_TOK_XREF_ENTRY, region, i);
          if (!entry) return "a malformed xref entry";
          i = RE_TOK_XREF_ENTRY.lastIndex;
          // A `f` entry names no offset: it says the object is FREE, so no reader follows
          // it anywhere. Only `n` entries have a target to resolve, and they are resolved
          // after both regions are walked — an entry may legitimately name an object this
          // walk has not reached yet.
          if (entry[3] !== "n") continue;
          if (ctx.xrefEntries.length >= MAX_XREF_ENTRIES) return "more cross-reference entries than this profile will resolve";
          ctx.xrefEntries.push({ objNum: first + k, gen: Number(entry[2]), offset: Number(entry[1]) });
        }
      }
      continue;
    }
    if (stickyExec(RE_TOK_TRAILER, region, i)) {
      i = skipTrivia(region, RE_TOK_TRAILER.lastIndex, region.length);
      const close = dictEnd(region, i, region.length);
      if (close === null) return "an unterminated trailer dictionary";
      const trailer = parseDict(region.slice(i, close));
      if (!trailer) return "a trailer dictionary that cannot be parsed";
      const extra = keyOutside(trailer.keys, TRAILER_KEYS);
      if (extra) return `a trailer dictionary carrying ${extra}`;
      if (trailer.nestedKeys.length) return "a trailer dictionary carrying an inline dictionary";
      i = close;
      continue;
    }
    const header = stickyExec(RE_TOK_OBJ_HEADER, region, i);
    if (header) {
      const objNum = Number(header[1]);
      const gen = Number(header[2]);
      const headerAt = base + i;
      i = skipTrivia(region, RE_TOK_OBJ_HEADER.lastIndex, region.length);
      const close = dictEnd(region, i, region.length);
      if (close === null) {
        // Unterminated: it can only be the signature dictionary the /Contents hole bisects,
        // and nothing can follow it, since the hole starts where this region ends.
        if (!allowTruncatedTail) return `an object declaration that never ends (at offset ${base + i})`;
        return { truncatedHead: region.slice(i), truncatedObjNum: objNum, truncatedGen: gen, truncatedHeaderAt: headerAt };
      }
      const reason = objectDeny(ctx, region.slice(i, close), objNum, base + i, base + close);
      if (reason) return reason;
      i = skipTrivia(region, close, region.length);
      if (!stickyExec(RE_TOK_ENDOBJ, region, i)) return "an object declaration not terminated by endobj";
      i = RE_TOK_ENDOBJ.lastIndex;
      // Admitted, and therefore a legal target for an xref entry — recorded at the offset a
      // reader would be sent to, which is the object NUMBER, not its dictionary.
      ctx.admitted.set(headerAt, { objNum, gen });
      continue;
    }
    return `bytes that are not part of any signature revision (at offset ${base + i})`;
  }
  return { truncatedHead: null, truncatedObjNum: -1, truncatedGen: -1, truncatedHeaderAt: -1 };
}

/**
 * The dictionary of the sealed-prefix declaration whose `N G obj` sits at `headerAt`,
 * parsed and memoized — null when it cannot be read as one, `undefined` once this
 * evaluation has already parsed as many distinct declarations as it will.
 *
 * The cap is what keeps M2 cheap: parsing a declaration out of the prefix is O(prefix),
 * the attacker authors the prefix in a transplant, and an examined region can hold
 * thousands of xref entries — so without a bound, one request buys gigabytes of parsing.
 */
function prefixDictAt(ctx: ScopeCtx, headerAt: number): ParsedDict | null | undefined {
  if (ctx.redirectCache.has(headerAt)) return ctx.redirectCache.get(headerAt) ?? null;
  if (ctx.redirectCache.size >= MAX_REWRITTEN_OBJECTS) return undefined;
  const header = stickyExec(RE_TOK_OBJ_HEADER, ctx.text, headerAt);
  const at = header ? skipTrivia(ctx.text, RE_TOK_OBJ_HEADER.lastIndex, ctx.coveredBytes) : -1;
  const close = at < 0 ? null : dictEnd(ctx.text, at, ctx.coveredBytes);
  const parsed = close === null ? null : parseDict(ctx.text.slice(at, close));
  ctx.redirectCache.set(headerAt, parsed);
  return parsed;
}

/**
 * A deny reason, or null: does every `n` cross-reference entry in the examined regions
 * point at a declaration of the object it names, in a place this profile accounts for?
 *
 * An xref entry is not decoration — it is the ONLY thing that tells a reader where object
 * N lives, so a signed table can re-point a live object anywhere in the file without
 * touching a byte of the object itself. v2 validated these entries as FORMAT
 * (`\d{10} \d{5} [nf]`) and never asked where the offset landed, which is what let a
 * signed table in `[b, e)` redirect the page's content stream into the /Contents hole.
 *
 * So each `n` entry must resolve to one of exactly two things:
 *   (i)  a declaration inside the sealed prefix — bytes the seal's own digest binds; or
 *   (ii) a declaration this walk admitted as signature machinery (the seal object and the
 *        signer's own new objects included).
 * Anything else — the hole, past EOF, a mid-object byte, a header for a different object
 * or generation, a header inside a comment the walk skipped — is refused.
 *
 * Deliberately run AFTER both regions are walked: a table may name an object declared
 * later in the same revision, and denying that ordering would refuse honest documents.
 */
function xrefTargetDeny(ctx: ScopeCtx, filesize: number): string | null {
  for (const e of ctx.xrefEntries) {
    const where = `object ${e.objNum} at offset ${e.offset}`;
    if (e.offset >= filesize) return `an xref entry pointing ${where}, past the end of the file`;
    if (e.offset >= ctx.holeStart && e.offset < ctx.tailStart) {
      return `an xref entry pointing ${where}, inside the signature's /Contents hole`;
    }
    if (e.offset >= ctx.coveredBytes) {
      const admitted = ctx.admitted.get(e.offset);
      if (!admitted || admitted.objNum !== e.objNum || admitted.gen !== e.gen) {
        return `an xref entry pointing ${where}, which is not a declaration of that object this revision added`;
      }
      // Admitted region objects have already faced the new-object / rewrite rules, so a
      // pointer at one cannot redirect a live object at anything the walk did not allow.
      continue;
    }
    if (ctx.prefixObjects === null) return PREFIX_TOO_LARGE;
    const header = stickyExec(RE_TOK_OBJ_HEADER, ctx.text, e.offset);
    const declares =
      header !== null &&
      RE_TOK_OBJ_HEADER.lastIndex <= ctx.coveredBytes &&
      Number(header[1]) === e.objNum &&
      Number(header[2]) === e.gen;
    const last = ctx.prefixObjects.lastDecl.get(e.objNum);
    if (!declares || last === undefined) {
      return `an xref entry pointing ${where}, where the sealed document declares no such object`;
    }
    if (last === e.offset) continue;
    // A REDIRECT: the entry sends a reader to a declaration of object N other than the one
    // the sealed revision itself resolved to. Every byte is sealed, so no digest can catch
    // it, and the rendered document still changes — a superseded clause brought back, say.
    // Admissible only when the target is what the rewrite rule would have allowed anyway.
    const target = prefixDictAt(ctx, e.offset);
    const prior = prefixDictAt(ctx, last);
    if (target === undefined || prior === undefined) {
      return `more than ${MAX_REWRITTEN_OBJECTS} xref entries redirecting into the sealed revision`;
    }
    if (target === null || prior === null) {
      return `an xref entry redirecting object ${e.objNum} to a declaration that cannot be read back`;
    }
    const why = rewriteDeny(target, prior, e.objNum);
    if (why) return `an xref entry redirecting object ${e.objNum} inside the sealed revision — ${why}`;
  }
  return null;
}

/**
 * A deny reason, or null: does any PDF NAME in `region` use a `#xx` escape?
 *
 * PDF 32000-1 §7.3.5 makes `#xx` a legal spelling of any character in a name, so `/A#50`
 * IS `/AP` to every conforming reader while matching no raw-byte ban — that is how the v1
 * `/AP` ban was walked past to stamp a visible appearance stream on a signature widget.
 * Refusing the escape outright kills the whole class without a decoder (and therefore
 * without a decoder's own edge cases); no legitimate signature machinery needs one, since
 * every name it writes is plain ASCII.
 *
 * String-aware, because `#` is ordinary inside a `( … )` literal and inside the seal's own
 * base64 — flagging those would refuse honest documents for a character in their data.
 */
function escapedNameIn(region: string): boolean {
  let i = 0;
  while (i < region.length) {
    const c = region[i];
    if (c === "(") {
      const next = skipLiteralString(region, i, region.length);
      i = next < 0 ? region.length : next;
      continue;
    }
    if (c === "%") {
      while (i < region.length && region[i] !== "\r" && region[i] !== "\n") i++;
      continue;
    }
    if (c === "<") {
      if (region[i + 1] === "<") {
        i += 2;
        continue;
      }
      const close = region.indexOf(">", i + 1);
      i = close < 0 ? region.length : close + 1;
      continue;
    }
    if (c === "/") {
      i++;
      while (i < region.length && !isDelimiterOrWs(region[i])) {
        if (region[i] === "#") return true;
        i++;
      }
      continue;
    }
    i++;
  }
  return false;
}

/**
 * ⚠ NOT WIRED TO ANY TRUST DECISION IN THIS RELEASE (ratified SCOPE DECISION, 2026-08-11).
 *
 * PDF identity attribution is shipped OFF. apps/api's `/verify-pdf` route treats ALL PDF
 * attribution as NON-CORROBORATED: it never consumes `attributionScopeOk`, never binds a
 * seal key to a registry row, never sets a `subject`, and caps a PDF at `level: "L1-signed"`.
 * A signer-asserted `uuaid` is surfaced only as informational, self-asserted data. This
 * function and the whole allowlist below are RETAINED and still exercised by the unit tests
 * (they document the analysis and are the basis for a future re-enable), but their verdict
 * is DORMANT — no trust decision flows through it today.
 *
 * RE-ENABLING requires, in order: (1) closing the residual round-4 findings this allowlist
 * still has — `/Prev` revision re-chaining, free-entry deletion, and orphan activation —
 * and (2) a fresh RedTeam pass over the re-wired `/verify-pdf` path. Do not route any
 * verified/level/subject decision through this result until both are done.
 *
 * Decide {@link PqSealResult.attributionScopeOk}: is this document exactly the sealed
 * signing ceremony, with no later revision and no smuggled content inside it?
 *
 * R1 — the COVERING signature G is the FIRST one (in document order) whose signed prefix
 * contains the seal: the ceremony the seal was embedded for. Deliberately not "any
 * signature that covers it", because every later countersignature covers the seal too, so
 * picking one of those would attribute the victim's identity to a revision the victim
 * never saw. G must then be the LAST signature and must reach EOF.
 *
 * R2 — every byte G signs beyond the sealed prefix is accounted for: `[P, a)` and `[b, e)`
 * both hold nothing but signature machinery, with the seal object admitted inside `[P, a)`
 * as an exact shape. The `[a, b)` hole between them is the CMS blob, which is verified
 * cryptographically rather than parsed.
 */
function evaluateAttributionScope(
  text: string,
  signatures: PdfSignatureResult[],
  match: RegExpExecArray,
  sealEnd: number,
  coveredBytes: number,
  filesize: number,
): { ok: boolean; detail: string } {
  const deny = (reason: string) => ({
    ok: false,
    detail: `document extends beyond the attributed revision — ${reason}`,
  });

  const covering = signatures.findIndex(
    (s) => s.byteRangeOk && sealEnd <= s.byteRange[0] + s.byteRange[1] && coveredBytes <= s.byteRange[0] + s.byteRange[1],
  );
  if (covering < 0) {
    return { ok: false, detail: "the seal lies outside every signed byte range — no signing ceremony to attribute" };
  }
  const sig = signatures[covering];
  if (covering !== signatures.length - 1 || !sig.coversToEof || sig.byteRange[2] + sig.byteRange[3] !== filesize) {
    return {
      ok: false,
      detail: `later revision(s) exist beyond the attributed, sealed revision — signature ${covering + 1} of ${signatures.length} is the one that seals this document, and the file continues past the bytes it signed`,
    };
  }

  const holeStart = sig.byteRange[0] + sig.byteRange[1];
  const tailStart = sig.byteRange[2];
  const tailEnd = tailStart + sig.byteRange[3];
  if (coveredBytes > holeStart || tailEnd > text.length || tailStart > tailEnd) {
    return deny("a signed byte range that does not enclose the sealed prefix");
  }
  const examined = holeStart - coveredBytes + (tailEnd - tailStart);
  if (examined > MAX_ATTRIBUTION_REGION_BYTES) {
    return deny(`a ${examined}-byte signed region, past the ${MAX_ATTRIBUTION_REGION_BYTES}-byte signature-machinery cap`);
  }
  // H1 — the hole itself, the one stretch no digest covers.
  const hole = holeDeny(text.slice(holeStart, tailStart));
  if (hole) return deny(hole);
  // The seal must sit in the bytes THIS signature adds. Anywhere else and either the
  // signer did not add it, or the region between the sealed prefix and the seal object —
  // 100% attacker-authored in a transplant — would go unexamined.
  const sealStart = match.index;
  if (sealStart < coveredBytes || sealEnd > holeStart) {
    return deny("a seal object that does not lie inside the bytes the covering signature adds");
  }

  const region1 = text.slice(coveredBytes, holeStart);
  const region2 = text.slice(tailStart, tailEnd);
  // The seal's base64 payload is masked out of the RAW bans below, and only out of those:
  // `SEAL_RE` already proved it is `[A-Za-z0-9+/=]*` inside a literal string, so it cannot
  // spell a PDF construct — while a chance `stream` or `/AP+` inside 10 KB of base64 would
  // otherwise refuse an honest document roughly once in a million.
  const b64Start = sealEnd - 1 - match[1].length - coveredBytes;
  const scanned =
    region1.slice(0, b64Start) + "A".repeat(match[1].length) + region1.slice(b64Start + match[1].length) + "\n" + region2;
  // Two bans applied before anything is parsed, because both are rendered content no matter
  // which dictionary they hide in: a stream is arbitrary bytes a reader may display, and an
  // /AP appearance stream is a visual overlay on a signature field — "sign this, see that".
  if (scanned.includes("stream")) return deny("a stream object");
  if (RE_KEY_AP.test(scanned)) return deny("an /AP appearance stream");
  if (escapedNameIn(scanned)) return deny("a PDF name spelled with a #xx escape, which a reader decodes to something else");

  const ctx: ScopeCtx = {
    text,
    sealMatchIndex: sealStart,
    prefixObjects: indexPrefixObjects(text, coveredBytes),
    coveredBytes,
    holeStart,
    tailStart,
    priorCache: new Map(),
    admitted: new Map(),
    xrefEntries: [],
    redirectCache: new Map(),
  };

  const first = walkRegion(ctx, region1, coveredBytes, true);
  if (typeof first === "string") return deny(first);
  if (first.truncatedHead === null) {
    return deny("a /Contents hole that does not lie inside a signature dictionary");
  }

  // The signature dictionary is the one construct the hole bisects, so it is validated as
  // ONE dictionary reassembled across the hole — head from region 1, tail from region 2,
  // with the hex string itself standing in as the empty `<>` it would otherwise be. A
  // per-region check could not see the key SET at all: `/Type/Sig` is in the head and
  // `/Reason`, `/Name` and `/Prop_Build` are in the tail.
  const head = first.truncatedHead;
  const combined = `${head}<>${region2}`;
  const close = dictEnd(combined, 0, combined.length);
  if (close === null) return deny("a signature dictionary that never closes");
  const sigDict = parseDict(combined.slice(0, close));
  if (!sigDict) return deny("a signature dictionary that cannot be parsed");
  const repeated = repeatedKey(sigDict.keys);
  if (repeated) return deny(`a signature dictionary repeating the key ${repeated}`);
  const sigReason = objectDenyForReassembled(ctx, sigDict, first.truncatedObjNum);
  if (sigReason) return deny(sigReason);
  // The one object whose declaration the hole bisects is still a declaration a reader is
  // sent to by xref — @e-sig/core's own table names it — so it joins the admitted set.
  ctx.admitted.set(first.truncatedHeaderAt, { objNum: first.truncatedObjNum, gen: first.truncatedGen });

  // Resume in region 2 at the byte after the reassembled dictionary. `head` and the two
  // bytes standing in for the hex string are region-1 and synthetic respectively, so the
  // offset shifts by exactly that much.
  let resume = close - (head.length + 2);
  if (resume < 0) return deny("a signature dictionary that closes before the /Contents hole");
  resume = skipTrivia(region2, resume, region2.length);
  if (!stickyExec(RE_TOK_ENDOBJ, region2, resume)) return deny("a signature dictionary not terminated by endobj");
  const second = walkRegion(ctx, region2.slice(RE_TOK_ENDOBJ.lastIndex), tailStart + RE_TOK_ENDOBJ.lastIndex, false);
  if (typeof second === "string") return deny(second);

  // M2 — resolved last, when every declaration either region admits is known.
  const dangling = xrefTargetDeny(ctx, filesize);
  if (dangling) return deny(dangling);

  return {
    ok: true,
    detail:
      "the sealed signing ceremony is this document's final revision, and every byte the signer added beyond the sealed prefix is signature machinery",
  };
}

/**
 * The signature dictionary, already parsed from its two halves, run through the same
 * new-object / rewrite decision every other object faces. Split out only because it is the
 * one dictionary whose text does not exist contiguously in the file.
 */
function objectDenyForReassembled(ctx: ScopeCtx, parsed: ParsedDict, objNum: number): string | null {
  const prior = priorDefinition(ctx, objNum);
  if (typeof prior === "string") return prior;
  if (prior === undefined) return newObjectDeny(parsed);
  // A signature that overwrites an object the victim signed is not signature machinery,
  // whatever it calls itself.
  return `a rewrite of object ${objNum} as the signature dictionary`;
}

// ── Entry point ──────────────────────────────────────────────────────────────

/**
 * Verify every signature in a PDF plus any embedded ESigPQSeal.
 *
 * `ok` requires: at least one signature, every signature structurally sound with a
 * valid digest and signature, no unbound RFC 3161 token, the latest signature
 * reaching EOF, and — when a post-quantum seal is present — that seal valid and
 * covered. `cert-window` is reported but never gates the verdict.
 */
export async function verifyPdfSignatures(bytes: Uint8Array): Promise<PdfVerifyResult> {
  ensureEngine();

  // A verifier on a public route runs on hostile bytes. Reject anything that is not
  // even a PDF before scanning it: `/ByteRange` declarations are just text, so without
  // this gate any blob at all enters the (now bounded) signature loop.
  if (!looksLikePdf(bytes)) {
    return {
      ok: false,
      signatures: [],
      checks: [{ id: "byte-range", pass: false, detail: "not a PDF — no %PDF- header in the first 1024 bytes" }],
    };
  }

  // ONE latin1 view for the whole call. Both text scans (the /ByteRange sweep and
  // the ESigPQSeal lookup) used to build their own full one-char-per-byte copy of
  // the document; a 20MB PDF therefore cost two 20MB string allocations per
  // request on a public, unauthenticated route.
  const latin1 = toLatin1(bytes);

  const ranges = scanByteRanges(bytes, MAX_BYTE_RANGES + 1, latin1);
  if (ranges.length > MAX_BYTE_RANGES) {
    return {
      ok: false,
      signatures: [],
      checks: [
        {
          id: "byte-range",
          pass: false,
          detail: `more than ${MAX_BYTE_RANGES} distinct /ByteRange declarations — refusing to verify (no legitimate document signs itself that many times)`,
        },
      ],
    };
  }

  const deadline = Date.now() + VERIFY_BUDGET_MS;
  const signatures: PdfSignatureResult[] = [];
  let budgetExhausted = false;
  for (let i = 0; i < ranges.length; i++) {
    if (Date.now() > deadline) {
      budgetExhausted = true;
      break;
    }
    signatures.push(await verifyOneSignature(bytes, ranges[i], i));
  }
  if (budgetExhausted) {
    return {
      ok: false,
      signatures,
      checks: [
        {
          id: "byte-range",
          pass: false,
          detail: `verification exceeded its ${VERIFY_BUDGET_MS} ms budget after ${signatures.length}/${ranges.length} signature(s) — document rejected`,
        },
      ],
    };
  }

  const checks: Check[] = [];
  if (!signatures.length) {
    checks.push({ id: "byte-range", pass: false, detail: "no signed /ByteRange found — the PDF carries no signature" });
    const pqSealOnly = verifyEmbeddedSeal(bytes, signatures, latin1);
    if (pqSealOnly) pushSealChecks(checks, pqSealOnly);
    return { ok: false, signatures, pqSeal: pqSealOnly, checks };
  }

  const all = (pick: (s: PdfSignatureResult) => boolean) => signatures.every(pick);
  // Folded, not spread: `Math.max(...array)` passes one argument per element and
  // throws `RangeError: Maximum call stack size exceeded` past ~200k of them. The
  // MAX_BYTE_RANGES gate above already keeps this array at 32 or fewer, so the
  // spread is no longer reachable — but a function whose whole job is surviving
  // hostile input should not depend on a bound declared 60 lines away.
  const maxEnd = signatures.reduce((m, s) => Math.max(m, s.byteRange[2] + s.byteRange[3]), 0);
  const coverage = maxEnd === bytes.length;

  checks.push({
    id: "byte-range",
    pass: all((s) => s.byteRangeOk),
    detail: `${signatures.length} signature(s); ${signatures.filter((s) => s.byteRangeOk).length} with a well-formed /ByteRange`,
  });
  checks.push({
    id: "coverage",
    pass: coverage,
    detail: coverage
      ? "the latest signature covers the file through EOF"
      : `${bytes.length - maxEnd} byte(s) were appended after the last signed range — appended-content attack`,
  });
  checks.push({
    id: "contents-der",
    pass: all((s) => s.contentsDerOk),
    detail: `${signatures.filter((s) => s.contentsDerOk).length}/${signatures.length} /Contents parsed as CMS SignedData`,
  });
  checks.push({
    id: "digest",
    pass: all((s) => s.digestValid),
    detail: `${signatures.filter((s) => s.digestValid).length}/${signatures.length} signature digest(s) match the signed bytes`,
  });
  checks.push({
    id: "signature",
    pass: all((s) => s.signatureValid),
    detail: `${signatures.filter((s) => s.signatureValid).length}/${signatures.length} signature(s) verify against their embedded certificate — MATH ONLY, trust in those certificates is out of band`,
  });
  const timestamped = signatures.filter((s) => s.timestamp.present);
  checks.push({
    id: "timestamp-binding",
    pass: all((s) => s.timestamp.bindingOk),
    detail: timestamped.length
      ? `${timestamped.filter((s) => s.timestamp.bindingOk).length}/${timestamped.length} RFC 3161 token(s) bind their signature`
      : "no RFC 3161 timestamp token present",
  });
  // Informational, and the ONLY check here that never gates `ok` (IAASO-0004 §6.1) —
  // so the roll-up detail has to carry the outcome in words: a consumer that demotes
  // this check to a non-gating tri-state (apps/api's `INFORMATIONAL_CHECK_IDS`) drops
  // the boolean, and a bare "informational — signing time vs …" would then say nothing
  // at all about whether the window held.
  const outsideWindow = signatures.filter((s) => s.certWindowOk === false).length;
  checks.push({
    id: "cert-window",
    pass: all((s) => s.certWindowOk !== false),
    detail:
      (outsideWindow
        ? `${outsideWindow}/${signatures.length} signing time(s) fall OUTSIDE`
        : `${signatures.length}/${signatures.length} signing time(s) fall inside`) +
      " the embedded certificate's validity window — INFORMATIONAL, never gates the verdict (IAASO-0004 §6.1); referenced to " +
      (timestamped.length ? "an UNVERIFIED (self-asserted) RFC 3161 genTime" : "verification time"),
  });

  const pqSeal = verifyEmbeddedSeal(bytes, signatures, latin1);
  if (pqSeal) pushSealChecks(checks, pqSeal);

  const ok =
    signatures.length > 0 && all((s) => s.ok) && coverage && (!pqSeal || pqSeal.ok);
  return { ok, signatures, pqSeal, checks };
}

function pushSealChecks(checks: Check[], seal: PqSealResult): void {
  const structureOk = seal.fingerprintOk && seal.keyIdOk && !!seal.alg;
  checks.push({
    id: "pq-seal-structure",
    pass: structureOk,
    detail: structureOk
      ? `ESigPQSeal v1 (${seal.alg}), keyId ${seal.keyId}, ML-DSA-65 fingerprint ${seal.mldsa65Fpr}`
      : `ESigPQSeal present but structurally inconsistent: ${seal.failures.join("; ")}`,
  });
  checks.push({
    id: "pq-seal-signature",
    pass: seal.ed25519 && seal.mldsa65,
    detail:
      seal.ed25519 && seal.mldsa65
        ? "both the Ed25519 and the ML-DSA-65 (FIPS 204) seal signatures verify"
        : `seal signature failure: ${seal.failures.join("; ") || "unknown"}`,
  });
  checks.push({
    id: "pq-seal-covered",
    pass: seal.digestBinds && seal.coveredBySignature,
    detail:
      seal.digestBinds && seal.coveredBySignature
        ? `seal digest binds the first ${seal.coveredBytes} bytes and the seal itself lies inside a signed byte range`
        : `seal binding failure: ${seal.failures.join("; ") || "unknown"}`,
  });
  // Emitted ONLY when the seal actually asserts an identity. A seal that asserts nothing
  // is not deficient — the field is optional and most seals omit it — so a check reported
  // unconditionally would print a permanent failure (or a permanent "n/a") on every
  // ordinary document and train readers to ignore the one case that matters.
  if (seal.uuaidAssertion !== undefined) {
    checks.push({
      id: "pq-seal-uuaid-format",
      pass: seal.uuaidAssertionWellFormed === true,
      detail:
        seal.uuaidAssertionWellFormed === true
          ? `the seal asserts signer UUAID ${displayAssertion(seal.uuaidAssertion)} — SHAPE ONLY, this is the signer naming itself and is not an attribution until a registry corroborates it`
          : `the seal asserts a signer UUAID that is not well-formed: ${displayAssertion(seal.uuaidAssertion)} — expected "uuaid:" followed by three or four [A-Za-z0-9_-] segments, at most 255 characters; nothing is attributed`,
    });
  }
}
