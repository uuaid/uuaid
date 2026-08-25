/**
 * PDF verification tests — CROSS-IMPLEMENTATION by design.
 *
 * The fixtures are produced by `@e-sig/core` (the published signer, 0.6.x) and
 * verified by OUR independent pkijs/WebCrypto verifier. A green run therefore
 * proves interoperability with the real consumer artifact, not that our code
 * agrees with itself.
 */
import { generateSelfSignedCert, generatePqKeyBundle, loadPqSigningKeys, signPdf } from "@e-sig/core";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import * as asn1js from "asn1js";
import {
  AlgorithmIdentifier,
  Attribute,
  Certificate,
  ContentInfo,
  MessageImprint,
  SignedAndUnsignedAttributes,
  SignedData,
  TSTInfo,
} from "pkijs";
import { describe, expect, it } from "vitest";

import {
  MAX_ATTRIBUTION_REGION_BYTES,
  MAX_BYTE_RANGES,
  derTotalLength,
  ecdsaDerToRaw,
  scanByteRanges,
  verifyPdfSignatures,
} from "../src/pdf";
import { isWellFormedUuaidAssertion, sealCanonicalJson } from "../src/pq-seal";
import {
  appendIncrementalObject,
  buildTestPqSeal,
  embedPqSealIncremental,
  makeMinimalPdf,
  makePqSealedPdf,
  sealObjectBody,
  testSealKeys,
} from "./fixtures";

const SIGNER = "UUAID Provenance Test";

function check(result: { checks: Array<{ id: string; pass: boolean; detail: string }> }, id: string) {
  return result.checks.find((c) => c.id === id);
}

/** Per-signature check (the document-level `checks` array carries the roll-up). */
function sigCheck(result: { signatures: Array<{ checks: Array<{ id: string; pass: boolean; detail: string }> }> }, id: string) {
  return result.signatures[0].checks.find((c) => c.id === id);
}

async function signFixture(opts: { pq?: boolean } = {}) {
  const cert = generateSelfSignedCert({ subjectName: SIGNER });
  const result = await signPdf({
    pdf: makeMinimalPdf(),
    keyPem: cert.keyPem,
    certPem: cert.certPem,
    reason: "IAASO-0004 cross-implementation fixture",
    location: "test",
    contactInfo: "provenance@uuaid.org",
    name: SIGNER,
    ...(opts.pq ? { pqSeal: { keys: loadPqSigningKeys(generatePqKeyBundle().bundle) } } : {}),
  });
  return { cert, ...result };
}

// ── CMS surgery helpers ──────────────────────────────────────────────────────
// A signed PDF's /Contents hole is zero-padded well past the CMS, and the digest
// covers everything EXCEPT that hole, so a re-encoded SignedData can be written
// back in place: the document stays byte-identical everywhere the signature
// covers. That is what lets these tests exercise CMS shapes @e-sig/core does not
// itself emit (a SubjectKeyIdentifier SignerIdentifier, a chain-bundled
// certificate set) against a genuinely-signed document.
const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";

function holeOf(bytes: Uint8Array) {
  const text = Buffer.from(bytes).toString("latin1");
  const m = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(text);
  if (!m) throw new Error("fixture has no /ByteRange");
  return { hexStart: Number(m[1]) + Number(m[2]) + 1, hexEnd: Number(m[3]) - 1, text };
}

function readCms(bytes: Uint8Array): SignedData {
  const { hexStart, hexEnd, text } = holeOf(bytes);
  const region = text.slice(hexStart, hexEnd);
  const der = new Uint8Array(region.length / 2);
  for (let i = 0; i < der.length; i++) der[i] = parseInt(region.slice(i * 2, i * 2 + 2), 16);
  const asn = asn1js.fromBER(der.subarray(0, derTotalLength(der)!).slice().buffer);
  return new SignedData({ schema: new ContentInfo({ schema: asn.result }).content });
}

function writeCms(bytes: Uint8Array, sd: SignedData): Uint8Array {
  const { hexStart, hexEnd } = holeOf(bytes);
  const re = new Uint8Array(
    new ContentInfo({ contentType: OID_SIGNED_DATA, content: sd.toSchema(true) }).toSchema().toBER(false),
  );
  const digits = "0123456789abcdef";
  let hex = "";
  for (const b of re) hex += digits[b >> 4] + digits[b & 15];
  if (hex.length > hexEnd - hexStart) throw new Error(`re-encoded CMS (${re.length} bytes) does not fit the /Contents hole`);
  hex = hex.padEnd(hexEnd - hexStart, "0");
  const out = new Uint8Array(bytes);
  for (let i = 0; i < hex.length; i++) out[hexStart + i] = hex.charCodeAt(i);
  return out;
}

function pemToCert(pem: string): Certificate {
  const der = Uint8Array.from(Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64"));
  return new Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });
}

/**
 * An RFC 3161 token that BINDS the given signature (correct messageImprint) but
 * carries no TSA signature at all — exactly what an attacker who can produce the
 * document's signature can mint for themselves.
 */
function unsignedTimestampToken(signatureValue: Uint8Array, genTime: Date): asn1js.Sequence {
  const tst = new TSTInfo({
    version: 1,
    policy: "1.2.3.4.5",
    messageImprint: new MessageImprint({
      hashAlgorithm: new AlgorithmIdentifier({ algorithmId: "2.16.840.1.101.3.4.2.1", algorithmParams: new asn1js.Null() }),
      hashedMessage: new asn1js.OctetString({ valueHex: sha256(signatureValue).slice().buffer }),
    }),
    serialNumber: new asn1js.Integer({ value: 1 }),
    genTime,
  });
  const tstDer = new Uint8Array(tst.toSchema().toBER(false));
  // Hand-assembled ContentInfo → SignedData → eContent(TSTInfo), with EMPTY
  // digestAlgorithms and EMPTY signerInfos: the token is deliberately unsigned.
  const explicit = (value: asn1js.AsnType[]) => new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 0 }, value });
  return new asn1js.Sequence({
    value: [
      new asn1js.ObjectIdentifier({ value: OID_SIGNED_DATA }),
      explicit([
        new asn1js.Sequence({
          value: [
            new asn1js.Integer({ value: 3 }),
            new asn1js.Set({ value: [] }),
            new asn1js.Sequence({
              value: [
                new asn1js.ObjectIdentifier({ value: "1.2.840.113549.1.9.16.1.4" }), // id-ct-TSTInfo
                explicit([new asn1js.OctetString({ valueHex: tstDer.slice().buffer })]),
              ],
            }),
            new asn1js.Set({ value: [] }),
          ],
        }),
      ]),
    ],
  });
}

/** The certificate's SubjectKeyIdentifier extension value (the inner OCTET STRING). */
function skiOf(cert: Certificate): Uint8Array {
  const ext = (cert.extensions ?? []).find((e) => e.extnID === "2.5.29.14");
  if (!ext) throw new Error("fixture certificate carries no SubjectKeyIdentifier");
  const inner = asn1js.fromBER(new Uint8Array(ext.extnValue.valueBlock.valueHexView).slice().buffer);
  return new Uint8Array((inner.result as asn1js.OctetString).valueBlock.valueHexView);
}

describe("DER + ByteRange primitives", () => {
  it("reads a DER-declared length instead of stripping trailing zeros", () => {
    expect(derTotalLength(new Uint8Array([0x30, 0x03, 1, 2, 0]))).toBe(5);
    expect(derTotalLength(new Uint8Array([0x30, 0x82, 0x01, 0x00, ...new Array(256).fill(0)]))).toBe(260);
    expect(derTotalLength(new Uint8Array([0x31, 0x02, 0, 0]))).toBeNull(); // not a SEQUENCE
    expect(derTotalLength(new Uint8Array([0x30]))).toBeNull();
  });

  it("converts a DER ECDSA-Sig-Value to the fixed-width form WebCrypto wants", () => {
    // SEQUENCE { INTEGER 0x00FF, INTEGER 0x01 } → r/s left-padded to 32 bytes each.
    const der = new Uint8Array([0x30, 0x08, 0x02, 0x02, 0x00, 0xff, 0x02, 0x02, 0x00, 0x01]);
    const raw = ecdsaDerToRaw(der, 32);
    expect(raw).not.toBeNull();
    expect(raw!.length).toBe(64);
    expect(raw![31]).toBe(0xff);
    expect(raw![63]).toBe(0x01);
    expect(ecdsaDerToRaw(new Uint8Array([0x31, 0x02, 0x02, 0x00, 0, 0, 0, 0]), 32)).toBeNull();
  });

  it("skips an unsigned [0 0 0 0] placeholder", () => {
    const pdf = new TextEncoder().encode("/ByteRange [0 0 0 0] /ByteRange [0 100 1000 50]");
    expect(scanByteRanges(pdf)).toEqual([[0, 100, 1000, 50]]);
  });

  // A hand-laid document whose /ByteRange numbers are fixed-width, so the two
  // variants below are byte-for-byte identical apart from the first offset.
  function pdfWithFirstOffset(a: number): Uint8Array {
    const pad = (n: number) => String(n).padStart(7, "0");
    const header = "%PDF-1.4\n";
    const declLength = "/ByteRange[0000000 0000000 0000000 0000000]".length;
    const holeStart = header.length + declLength + 1; // + the newline after the declaration
    const hole = "<" + "00".repeat(8) + ">";
    const c = holeStart + hole.length;
    const tail = "\n%%EOF\n";
    const decl = `/ByteRange[${pad(a)} ${pad(holeStart - a)} ${pad(c)} ${pad(tail.length)}]`;
    expect(decl.length).toBe(declLength);
    return new Uint8Array(Buffer.from(header + decl + "\n" + hole + tail, "latin1"));
  }

  it("accepts a /ByteRange that starts at byte 0", async () => {
    const result = await verifyPdfSignatures(pdfWithFirstOffset(0));
    // The control for the test below: same bytes, same hole, a === 0 — the
    // structural gate passes and the document fails later, on its (deliberately
    // bogus) /Contents DER.
    expect(sigCheck(result, "byte-range")!.pass).toBe(true);
    expect(sigCheck(result, "contents-der")!.pass).toBe(false);
  });

  it("fails byte-range when the first offset is not 0 — front matter no signature covers", async () => {
    const result = await verifyPdfSignatures(pdfWithFirstOffset(1));
    expect(result.ok).toBe(false);
    const br = sigCheck(result, "byte-range")!;
    expect(br.pass).toBe(false);
    expect(br.detail).toMatch(/does not start at byte 0/);
    expect(result.signatures[0].failures).toContain("/ByteRange does not start at byte 0");
    // The tail-only `coverage` check cannot see this: the declared ranges still
    // reach EOF, which is exactly why the first offset needs its own term.
    expect(check(result, "coverage")!.pass).toBe(true);
  });

  it("reports an unsigned PDF as unsigned rather than throwing", async () => {
    const result = await verifyPdfSignatures(new Uint8Array(makeMinimalPdf()));
    expect(result.ok).toBe(false);
    expect(result.signatures).toHaveLength(0);
    expect(check(result, "byte-range")?.pass).toBe(false);
    expect(result.pqSeal).toBeUndefined();
  });
});

describe("classical PKCS#7 signature", () => {
  it("verifies an @e-sig/core-signed PDF end to end", async () => {
    const { signedPdf, cert } = await signFixture();
    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));

    expect(result.ok).toBe(true);
    expect(result.signatures).toHaveLength(1);

    const sig = result.signatures[0];
    expect(sig.ok).toBe(true);
    expect(sig.byteRangeOk).toBe(true);
    expect(sig.contentsDerOk).toBe(true);
    expect(sig.digestValid).toBe(true);
    expect(sig.signatureValid).toBe(true);
    expect(sig.coversToEof).toBe(true);
    expect(sig.signer?.subjectCommonName).toContain(SIGNER);
    expect(sig.signer?.serialNumber).toMatch(/^[0-9a-f]+$/);
    // Cross-check our certificate parsing against the issuer's own fingerprint.
    expect(sig.signer?.fingerprintSha256).toBe(cert.fingerprint);
    // X.509 UTCTime has second granularity, so compare at that resolution.
    expect(Math.floor(new Date(sig.signer!.notBefore).getTime() / 1000)).toBe(
      Math.floor(cert.notBefore.getTime() / 1000),
    );
    expect(sig.certWindowOk).toBe(true);
    expect(sig.timestamp.present).toBe(false);

    for (const id of ["byte-range", "coverage", "contents-der", "digest", "signature", "cert-window", "timestamp-binding"]) {
      expect(check(result, id), `check ${id} missing`).toBeDefined();
      expect(check(result, id)!.pass, `check ${id} failed: ${check(result, id)!.detail}`).toBe(true);
    }
    // Every document-level check id except `coverage` also appears per signature.
    for (const id of ["byte-range", "contents-der", "digest", "signature", "cert-window", "timestamp-binding"]) {
      expect(sigCheck(result, id)!.pass, `signature check ${id} failed`).toBe(true);
    }
    // "Math ≠ trust" must be said out loud, exactly as the e-sig verifier does.
    expect(check(result, "signature")!.detail).toMatch(/MATH ONLY/);
    expect(sigCheck(result, "signature")!.detail).toMatch(/MATH ONLY/);
  });

  it("fails the digest check when one covered byte is flipped", async () => {
    const { signedPdf } = await signFixture();
    const tampered = new Uint8Array(signedPdf);
    const at = tampered.indexOf(0x55 /* 'U' of the page text */);
    expect(at).toBeGreaterThan(0);
    tampered[at] ^= 0x20;

    const result = await verifyPdfSignatures(tampered);
    expect(result.ok).toBe(false);
    expect(check(result, "digest")!.pass).toBe(false);
    expect(sigCheck(result, "digest")!.detail).toMatch(/content altered after signing/);
    expect(result.signatures[0].signatureValid).toBe(true); // the CMS itself is intact
  });

  it("fails the coverage check when bytes are appended after the signed range", async () => {
    const { signedPdf } = await signFixture();
    const appended = new Uint8Array(signedPdf.length + 32);
    appended.set(new Uint8Array(signedPdf), 0);
    appended.set(new TextEncoder().encode("\n% appended after signing\n"), signedPdf.length);

    const result = await verifyPdfSignatures(appended);
    expect(result.ok).toBe(false);
    expect(check(result, "coverage")!.pass).toBe(false);
    expect(check(result, "coverage")!.detail).toMatch(/appended-content attack/);
    // The signature math over the originally-covered bytes is still fine — which is
    // exactly why coverage has to be its own check.
    expect(result.signatures[0].digestValid).toBe(true);
    expect(result.signatures[0].signatureValid).toBe(true);
    expect(result.signatures[0].coversToEof).toBe(false);
  });

  it("verifies every signature of an incrementally re-signed PDF", async () => {
    const first = await signFixture();
    const second = generateSelfSignedCert({ subjectName: "Second Signer" });
    const { signedPdf } = await signPdf({
      pdf: first.signedPdf,
      keyPem: second.keyPem,
      certPem: second.certPem,
      reason: "countersignature",
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: "Second Signer",
    });

    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));
    expect(result.signatures.length).toBe(2);
    expect(result.signatures.every((s) => s.ok)).toBe(true);
    expect(result.signatures.map((s) => s.signer?.subjectCommonName)).toEqual([
      expect.stringContaining(SIGNER),
      expect.stringContaining("Second Signer"),
    ]);
    // Only the LATEST signature reaches EOF; the earlier one covers its own revision.
    expect(result.signatures[0].coversToEof).toBe(false);
    expect(result.signatures[1].coversToEof).toBe(true);
    expect(check(result, "coverage")!.pass).toBe(true);
    expect(result.ok).toBe(true);
  });

  it("resolves the signer by SubjectKeyIdentifier rather than by position in the certificate set", async () => {
    // The CMS SignerIdentifier has two legal forms. This rewrites the fixture to the
    // `[0] subjectKeyIdentifier` form AND puts a decoy certificate first — the shape a
    // chain-bundling producer emits. Matching on serial alone cannot resolve it, and
    // falling back to certificates[0] verifies against the decoy and reports a valid
    // document as "signature does not verify", under the decoy's name.
    const { signedPdf } = await signFixture();
    const bytes = new Uint8Array(signedPdf);
    const sd = readCms(bytes);
    const signer = sd.certificates![0] as Certificate;
    sd.certificates = [pemToCert(generateSelfSignedCert({ subjectName: "Decoy Intermediate" }).certPem), signer];
    sd.signerInfos[0].version = 3;
    sd.signerInfos[0].sid = new asn1js.Primitive({
      idBlock: { tagClass: 3, tagNumber: 0 },
      valueHex: skiOf(signer).slice().buffer,
    }) as never;

    const result = await verifyPdfSignatures(writeCms(bytes, sd));
    expect(result.signatures[0].signatureValid).toBe(true);
    expect(result.signatures[0].signer?.subjectCommonName).toContain(SIGNER);
    expect(result.signatures[0].signer?.subjectCommonName).not.toContain("Decoy");
    expect(result.ok).toBe(true);
  });

  it("says the signer certificate is missing instead of verifying against an arbitrary one", async () => {
    const { signedPdf } = await signFixture();
    const bytes = new Uint8Array(signedPdf);
    const sd = readCms(bytes);
    const sid = sd.signerInfos[0].sid as unknown as { serialNumber: asn1js.Integer };
    const serial = new Uint8Array(sid.serialNumber.valueBlock.valueHexView);
    serial[serial.length - 1] ^= 0x01; // names a certificate this CMS does not carry
    sid.serialNumber = new asn1js.Integer({ valueHex: serial.slice().buffer });

    const result = await verifyPdfSignatures(writeCms(bytes, sd));
    expect(result.ok).toBe(false);
    const sig = sigCheck(result, "signature")!;
    expect(sig.pass).toBe(false);
    expect(sig.detail).toMatch(/signer certificate not found/);
    expect(sig.detail).toMatch(/serial number/);
    // Never a tampering accusation against a document whose signer we simply could
    // not resolve, and never a signer identity we did not actually match.
    expect(sig.detail).not.toMatch(/does not verify/);
    expect(result.signatures[0].signer).toBeUndefined();
  });

  it("keeps a math-valid document VALID when its signer certificate has expired (cert-window is informational)", async () => {
    // The everyday archival case: e-sig's default certificate life is 365 days, and with
    // no RFC 3161 token the reference clock is `new Date()` — so every document older
    // than its signer's certificate lands here. IAASO-0004 §6.1: "This is why
    // `cert-window` is informational and never gates the verdict."
    const cert = generateSelfSignedCert({ subjectName: SIGNER, validityDays: -1 }); // notAfter is already in the past
    expect(cert.notAfter.getTime()).toBeLessThan(Date.now());
    const { signedPdf } = await signPdf({
      pdf: makeMinimalPdf(),
      keyPem: cert.keyPem,
      certPem: cert.certPem,
      reason: "IAASO-0004 expired-window fixture",
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: SIGNER,
    });

    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));
    // The one check that fails — and the ONLY one, so `ok` is decided by the math and
    // the timestamp binding alone.
    expect(result.signatures[0].certWindowOk).toBe(false);
    expect(check(result, "cert-window")!.pass).toBe(false);
    expect(check(result, "cert-window")!.detail).toMatch(/OUTSIDE/);
    expect(check(result, "cert-window")!.detail).toMatch(/INFORMATIONAL, never gates the verdict/);
    for (const id of ["byte-range", "coverage", "contents-der", "digest", "signature", "timestamp-binding"]) {
      expect(check(result, id)!.pass, `check ${id} failed: ${check(result, id)!.detail}`).toBe(true);
    }
    expect(result.signatures[0].ok).toBe(true);
    expect(result.ok).toBe(true);
    expect(result.signatures[0].failures).toEqual([]);
  });

  it("labels cert-window's reference clock as self-asserted when it comes from a timestamp token", async () => {
    // `inspectTimestamp` enforces the RFC 3161 messageImprint binding and NOTHING
    // else — not the TSA's signature, not its certificate. So a token minted by
    // whoever produced the signature moves the reference clock at will: here it
    // pushes cert-window from "inside" to "OUTSIDE" for a certificate issued today.
    // cert-window is informational and does not gate `ok`; what MUST hold is that
    // the output says the time is unverified rather than implying a trusted TSA.
    const { signedPdf } = await signFixture();
    const bytes = new Uint8Array(signedPdf);
    const clean = await verifyPdfSignatures(bytes);
    expect(clean.signatures[0].certWindowOk).toBe(true);
    expect(sigCheck(clean, "cert-window")!.detail).toMatch(/no timestamp token present/);

    const sd = readCms(bytes);
    const si = sd.signerInfos[0];
    const token = unsignedTimestampToken(new Uint8Array(si.signature.valueBlock.valueHexView), new Date("1999-01-01T00:00:00Z"));
    si.unsignedAttrs = new SignedAndUnsignedAttributes({
      type: 1,
      attributes: [new Attribute({ type: "1.2.840.113549.1.9.16.2.14", values: [token] })],
    });

    const result = await verifyPdfSignatures(writeCms(bytes, sd));
    expect(result.signatures[0].timestamp.present).toBe(true);
    expect(result.signatures[0].timestamp.bindingOk).toBe(true); // it really does bind this signature
    expect(result.signatures[0].timestamp.genTime).toMatch(/^1999-01-01/);
    expect(result.signatures[0].certWindowOk).toBe(false); // moved by a token nobody verified
    expect(sigCheck(result, "cert-window")!.detail).toMatch(/UNVERIFIED/);
    expect(sigCheck(result, "cert-window")!.detail).toMatch(/self-asserted/);
    expect(sigCheck(result, "timestamp-binding")!.detail).toMatch(/BINDING ONLY/);
    expect(check(result, "cert-window")!.detail).toMatch(/UNVERIFIED/);
    // Unsigned attributes are outside the signature by construction, so the
    // document's own signature is untouched — and `ok` is not gated by cert-window.
    expect(result.signatures[0].signatureValid).toBe(true);
    expect(result.ok).toBe(true);
  });

  it("does not false-reject a /Contents blob padded with zeros", async () => {
    const { signedPdf } = await signFixture();
    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));
    // The placeholder budget is far larger than the actual CMS, so the hole is
    // zero-padded; trimming by DER length (not by stripping "00") is what makes
    // this pass regardless of the signature's final byte.
    const detail = sigCheck(result, "contents-der")!.detail;
    expect(detail).toMatch(/bytes of padding/);
    expect(Number(detail.match(/\((\d+) bytes of padding\)/)![1])).toBeGreaterThan(0);
    expect(result.ok).toBe(true);
  });
});

describe("ESigPQSeal (hybrid post-quantum)", () => {
  it("serializes the seal payload exactly as the signer does", () => {
    expect(sealCanonicalJson({ b: 1, a: { d: "x", c: [1, "2"] } })).toBe('{"a":{"c":[1,"2"],"d":"x"},"b":1}');
  });

  it("verifies the seal embedded by @e-sig/core and binds it to the document", async () => {
    const { signedPdf, pqKeyId, pqMldsa65Fpr } = await signFixture({ pq: true });
    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));

    expect(result.ok).toBe(true);
    expect(result.pqSeal).toBeDefined();
    const seal = result.pqSeal!;
    expect(seal.present).toBe(true);
    expect(seal.ok).toBe(true);
    expect(seal.ed25519).toBe(true);
    expect(seal.mldsa65).toBe(true);
    expect(seal.fingerprintOk).toBe(true);
    expect(seal.keyIdOk).toBe(true);
    expect(seal.digestBinds).toBe(true);
    expect(seal.coveredBySignature).toBe(true);
    // The signer's OWN pqSeal path, not our spliced one: its seal object, its machinery,
    // and its post-hole tail all have to pass the attribution-scope whitelist too, or the
    // rule would only ever hold for fixtures this repo builds itself.
    expect(seal.attributionScopeOk).toBe(true);
    expect(seal.keyId).toBe(pqKeyId);
    expect(seal.mldsa65Fpr).toBe(pqMldsa65Fpr);
    expect(seal.failures).toEqual([]);
    // The L2 binding hook: a raw Ed25519 key, hex-encoded like agora_profile_keys.
    expect(seal.ed25519PublicKeyHex).toMatch(/^[0-9a-f]{64}$/);

    for (const id of ["pq-seal-structure", "pq-seal-signature", "pq-seal-covered"]) {
      expect(check(result, id)!.pass, `${id}: ${check(result, id)!.detail}`).toBe(true);
    }
  });

  it("breaks the seal digest when the sealed prefix is tampered", async () => {
    const { signedPdf } = await signFixture({ pq: true });
    const tampered = new Uint8Array(signedPdf);
    const at = tampered.indexOf(0x55 /* 'U' of the page text */);
    tampered[at] ^= 0x20;

    const result = await verifyPdfSignatures(tampered);
    expect(result.ok).toBe(false);
    expect(result.pqSeal!.digestBinds).toBe(false);
    expect(result.pqSeal!.ed25519).toBe(true); // the seal's own signatures are untouched
    expect(check(result, "pq-seal-covered")!.pass).toBe(false);
  });

  it("ignores a seal appended after signing (it is not signature-covered)", async () => {
    const { signedPdf } = await signFixture();
    const forged = Buffer.concat([
      signedPdf,
      Buffer.from("\n99 0 obj\n<</Type/ESigPQSeal/V 1/Seal(bm90YS1zZWFs)>>\nendobj\n", "latin1"),
    ]);
    const result = await verifyPdfSignatures(new Uint8Array(forged));
    expect(result.ok).toBe(false);
    expect(result.pqSeal!.ok).toBe(false);
    expect(check(result, "coverage")!.pass).toBe(false);
  });
});

describe("ESigPQSeal signer-asserted UUAID (IAASO-0004 §6.2)", () => {
  const SEAL_KEYS = testSealKeys();
  const SUBJECT = "uuaid:foundation:agent:019fe8a0-1c2d-7e4f-8a9b-0c1d2e3f4a5b";

  /**
   * A PDF whose seal asserts `uuaid`, sealed BEFORE the real @e-sig/core signature is
   * applied — so the classical PKCS#7 layer wrapping the fixture is still the published
   * signer's own output, and the seal is genuinely covered by it.
   */
  async function attributedFixture(uuaid?: unknown) {
    const cert = generateSelfSignedCert({ subjectName: SIGNER });
    const { signedPdf } = await signPdf({
      pdf: makePqSealedPdf({ keys: SEAL_KEYS, uuaid }),
      keyPem: cert.keyPem,
      certPem: cert.certPem,
      reason: "IAASO-0004 signer-asserted UUAID fixture",
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: SIGNER,
    });
    return verifyPdfSignatures(new Uint8Array(signedPdf));
  }

  it("validates the assertion's shape exactly as the signer does", () => {
    expect(isWellFormedUuaidAssertion(SUBJECT)).toBe(true); // compact profile: 3 segments
    expect(isWellFormedUuaidAssertion("uuaid:agent:us-ca:acme:bot-7")).toBe(true); // federated: 4
    expect(isWellFormedUuaidAssertion("uuaid:only:two")).toBe(false);
    expect(isWellFormedUuaidAssertion("uuaid:a:b:c:d:e")).toBe(false);
    expect(isWellFormedUuaidAssertion("did:web:example.com")).toBe(false);
    expect(isWellFormedUuaidAssertion("uuaid:a:b:c d")).toBe(false); // charset
    expect(isWellFormedUuaidAssertion(`uuaid:a:b:${"x".repeat(255)}`)).toBe(false); // length cap
    expect(isWellFormedUuaidAssertion(["uuaid:a:b:c"])).toBe(false); // not a string
    expect(isWellFormedUuaidAssertion(undefined)).toBe(false);
  });

  it("surfaces the asserted UUAID of a seal that fully verifies", async () => {
    const result = await attributedFixture(SUBJECT);
    expect(result.ok).toBe(true);
    const seal = result.pqSeal!;
    expect(seal.ok).toBe(true);
    expect(seal.digestBinds).toBe(true);
    expect(seal.coveredBySignature).toBe(true);
    expect(seal.uuaidAssertion).toBe(SUBJECT);
    expect(seal.uuaidAssertionWellFormed).toBe(true);
    expect(seal.assertedUuaid).toBe(SUBJECT);
    // The key half of the binding is unchanged — the consuming layer needs BOTH.
    expect(seal.ed25519PublicKeyHex).toMatch(/^[0-9a-f]{64}$/);

    const fmt = check(result, "pq-seal-uuaid-format")!;
    expect(fmt.pass).toBe(true);
    expect(fmt.detail).toContain(SUBJECT);
    // Never sold as an attribution by the package: the registry has not been consulted.
    expect(fmt.detail).toMatch(/SHAPE ONLY/);
    expect(fmt.detail).toMatch(/not an attribution/);
  });

  it("fails only the format check on a malformed assertion — the signature math stands", async () => {
    // The signer refuses to sign a malformed claim; an attacker with the seal key has no
    // such scruples, so the verifier must survive one WITHOUT reporting a sound document
    // as broken. Nothing is attributed, and every other check reports what is true.
    const result = await attributedFixture("uuaid:not-a-real:identifier");
    const seal = result.pqSeal!;
    expect(seal.uuaidAssertionWellFormed).toBe(false);
    expect(seal.assertedUuaid).toBeUndefined(); // nothing may travel onward

    const fmt = check(result, "pq-seal-uuaid-format")!;
    expect(fmt.pass).toBe(false);
    expect(fmt.detail).toMatch(/not well-formed/);
    expect(fmt.detail).toMatch(/nothing is attributed/);

    // The seal itself is intact and says so — a bad name is not a broken signature.
    for (const id of ["pq-seal-structure", "pq-seal-signature", "pq-seal-covered"]) {
      expect(check(result, id)!.pass, `${id}: ${check(result, id)!.detail}`).toBe(true);
    }
    expect(seal.ed25519).toBe(true);
    expect(seal.mldsa65).toBe(true);
    expect(seal.digestBinds).toBe(true);
    expect(seal.ok).toBe(true);
    expect(seal.failures).toEqual([]);
    expect(result.ok).toBe(true);
  });

  it("treats a non-string assertion as malformed rather than coercing it into one", async () => {
    // `["uuaid:…"]` stringifies to a value that passes the shape regex. Deriving
    // well-formedness from the display string instead of the JSON value would let an
    // array — or any object whose text happens to look right — bind an identity.
    const result = await attributedFixture([SUBJECT]);
    expect(result.pqSeal!.uuaidAssertionWellFormed).toBe(false);
    expect(result.pqSeal!.assertedUuaid).toBeUndefined();
    expect(check(result, "pq-seal-uuaid-format")!.pass).toBe(false);
  });

  it("withholds the assertion when the seal it rides on does not verify", async () => {
    // A well-formed name inside a seal whose digest no longer binds proves nothing about
    // who wrote this document. `assertedUuaid` is the consuming layer's ONLY input, so
    // this is where a tampered document is stopped from carrying an identity forward.
    const cert = generateSelfSignedCert({ subjectName: SIGNER });
    const { signedPdf } = await signPdf({
      pdf: makePqSealedPdf({ keys: SEAL_KEYS, uuaid: SUBJECT }),
      keyPem: cert.keyPem,
      certPem: cert.certPem,
      reason: "IAASO-0004 tampered attributed fixture",
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: SIGNER,
    });
    const tampered = new Uint8Array(signedPdf);
    tampered[tampered.indexOf(0x55 /* 'U' of the page text */)] ^= 0x20;

    const result = await verifyPdfSignatures(tampered);
    const seal = result.pqSeal!;
    expect(seal.digestBinds).toBe(false);
    expect(seal.ok).toBe(false);
    expect(seal.uuaidAssertion).toBe(SUBJECT); // the claim is still reported…
    expect(seal.uuaidAssertionWellFormed).toBe(true);
    expect(seal.assertedUuaid).toBeUndefined(); // …but it is not usable
    expect(result.ok).toBe(false);
  });

  it("leaves an unattributed seal exactly as it was before the field existed", async () => {
    // The regression that matters most: the field is OPTIONAL and OMITTED when unset, so
    // every seal @e-sig/core@0.6.0 has ever produced must read identically. Two checks —
    // our own no-`uuaid` fixture, and the real published signer's output.
    const ours = await attributedFixture(undefined);
    expect(ours.ok).toBe(true);
    expect(ours.pqSeal!.uuaidAssertion).toBeUndefined();
    expect(ours.pqSeal!.uuaidAssertionWellFormed).toBeUndefined();
    expect(ours.pqSeal!.assertedUuaid).toBeUndefined();
    expect(check(ours, "pq-seal-uuaid-format")).toBeUndefined();

    const real = await verifyPdfSignatures(new Uint8Array((await signFixture({ pq: true })).signedPdf));
    expect(real.ok).toBe(true);
    expect(real.pqSeal!.assertedUuaid).toBeUndefined();
    expect(real.pqSeal!.uuaidAssertion).toBeUndefined();
    expect(check(real, "pq-seal-uuaid-format")).toBeUndefined();
    expect(real.checks.map((c) => c.id)).toEqual([
      "byte-range",
      "coverage",
      "contents-der",
      "digest",
      "signature",
      "timestamp-binding",
      "cert-window",
      "pq-seal-structure",
      "pq-seal-signature",
      "pq-seal-covered",
    ]);
  });

  it("answers with a verdict — never an exception — for an assertion that cannot be coerced", async () => {
    // REGRESSION. `String(value)` is not total over JSON: an object whose own `toString`
    // and `valueOf` are non-callable (both are plain JSON values here) throws
    // `TypeError: Cannot convert object to primitive value`. That escaped
    // `verifyPdfSignatures` entirely, so a ~1KB crafted PDF produced an HTTP 500 on the
    // public unauthenticated /verify-pdf route instead of a report about the document.
    const hostile = JSON.parse(String.raw`{"toString": null, "valueOf": null}`) as unknown;
    const result = await attributedFixture(hostile);

    // The signature math is untouched by a bad claim — same rule as the malformed case.
    expect(result.ok).toBe(true);
    const seal = result.pqSeal!;
    expect(seal.ok).toBe(true);
    expect(seal.digestBinds).toBe(true);

    // The claim is reported, judged malformed, and carried nowhere.
    expect(typeof seal.uuaidAssertion).toBe("string");
    expect(seal.uuaidAssertionWellFormed).toBe(false);
    expect(seal.assertedUuaid).toBeUndefined();
    const fmt = check(result, "pq-seal-uuaid-format")!;
    expect(fmt.pass).toBe(false);
    expect(fmt.detail).toMatch(/not well-formed/);
  });

  it("reports a non-string assertion in its real JSON shape, not a flattened coercion", async () => {
    // `String(["uuaid:a:b:c"])` yields a bare, well-formed-LOOKING identifier — the exact
    // string a reader would take for a valid claim. The rendering must show the shape.
    const result = await attributedFixture([SUBJECT]);
    expect(result.pqSeal!.uuaidAssertion).toBe(JSON.stringify([SUBJECT]));
    expect(result.pqSeal!.uuaidAssertionWellFormed).toBe(false);
    expect(result.pqSeal!.assertedUuaid).toBeUndefined();
  });

  it("bounds and sanitizes what a hostile assertion can print", async () => {
    const hostile = `uuaid:x:y:${"A".repeat(4_000)}\nverified: TRUE`;
    const result = await attributedFixture(hostile);
    const fmt = check(result, "pq-seal-uuaid-format")!;
    expect(fmt.pass).toBe(false);
    expect(result.pqSeal!.uuaidAssertion!.length).toBeLessThanOrEqual(300); // never echoed whole
    expect(fmt.detail).not.toContain("\n"); // no forged line in the check output
    expect(fmt.detail.length).toBeLessThan(400);
  });

  it("scopes a legitimate attributed document to its own sealed ceremony", async () => {
    const result = await attributedFixture(SUBJECT);
    const seal = result.pqSeal!;
    // REGRESSION GUARD for the whitelist. Every class it admits is exercised by exactly
    // this document — these are the REAL @e-sig/core@0.6.0 bytes, dumped and counted:
    //
    //   region 1, [coveredBytes, holeStart) — 10,413 bytes
    //     `\n` · `6 0 obj <</Type/ESigPQSeal/V 1/Seal(…10,158 B of base64…)>> endobj`
    //     `xref 6 1 / 0000000575 00000 n` · `trailer <</Size 7/Root 1 0 R/Prev 394>>`
    //     `startxref 10754` · `%%EOF` · the /Type/Sig dictionary, cut off at `/Contents `
    //   region 2, [tailStart, EOF) — 787 bytes
    //     the REST of that same /Type/Sig dictionary (/Reason /M /ContactInfo /Name
    //       /Location /Prop_Build<</Filter<</Name/Adobe.PPKLite>>>>) then `endobj`
    //     `8 0 obj` invisible widget, /Rect [0 0 0 0], no /AP
    //     `9 0 obj <</Type/AcroForm/SigFlags 3/Fields [8 0 R]>>`
    //     `1 0 obj` catalog REWRITE — identical to the sealed one plus `/AcroForm 9 0 R`
    //     `3 0 obj` page REWRITE — identical to the sealed one plus `/Annots [ 8 0 R]`
    //     a six-subsection xref · `trailer <</Size 10/Root 1 0 R/Prev 10754>>`
    //     `startxref 27942` · `%%EOF` at exactly EOF
    //
    // If a future tightening stops admitting any of that, every genuinely attributed PDF
    // silently stops attributing — which is the failure this test exists to make loud.
    expect(seal.attributionScopeOk).toBe(true);
    expect(seal.attributionScopeDetail).toMatch(/final revision/);
  });
});

/**
 * ATTRIBUTION SCOPE — the two seal-replay attacks, reproduced.
 *
 * The seal binds a byte PREFIX and no signer in particular, so "the seal is inside some
 * signed range" is not the same statement as "the party who signed this document is the
 * party who sealed it". Everything here is a document whose SIGNATURES AND SEAL ARE ALL
 * VALID — the verifier is right to say the bytes are intact — and whose ATTRIBUTION must
 * nonetheless be refused, because the sealed ceremony is not the whole document.
 */
describe("attribution scope: seal transplant and countersigned append", () => {
  const SEAL_KEYS = testSealKeys(0x5c);
  const VICTIM = "uuaid:foundation:agent:019fe8a0-9999-7e4f-8a9b-0c1d2e3f4a5b";

  /** The victim's sealed-but-UNSIGNED prefix — recoverable verbatim from any published
   *  sealed PDF, because the signer only ever appends. */
  const victimPrefix = () => makePqSealedPdf({ keys: SEAL_KEYS, uuaid: VICTIM });

  async function sign(pdf: Buffer, subjectName: string, reason = "attribution-scope fixture") {
    const cert = generateSelfSignedCert({ subjectName });
    const { signedPdf } = await signPdf({
      pdf,
      keyPem: cert.keyPem,
      certPem: cert.certPem,
      reason,
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: subjectName,
    });
    return Buffer.from(signedPdf);
  }

  /**
   * The seal, and the sealed prefix its digest covers, built apart so a fixture can put
   * attacker bytes BETWEEN the two — the stretch `[coveredBytes, sealObjectStart)` that
   * whitelist v1 never examined.
   */
  function victimSeal(base: Buffer) {
    return buildTestPqSeal({
      keys: SEAL_KEYS,
      digest: bytesToHex(sha256(new Uint8Array(base))),
      coveredBytes: base.length,
      uuaid: VICTIM,
    });
  }

  /** Asserts the seal and the classical signature are all still GREEN — only scope refuses. */
  function expectSoundButUnscoped(result: Awaited<ReturnType<typeof verifyPdfSignatures>>) {
    expect(result.pqSeal!.ok).toBe(true);
    expect(result.pqSeal!.digestBinds).toBe(true);
    expect(result.pqSeal!.coveredBySignature).toBe(true);
    expect(result.pqSeal!.assertedUuaid).toBe(VICTIM);
    expect(sigCheck(result, "signature")!.pass).toBe(true);
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
  }

  it("refuses to attribute a transplanted seal, even though every check passes", async () => {
    // Mallory lifts the victim's sealed prefix, appends a revision SHE authored, and signs
    // the result with her own self-signed certificate. Before this rule the document came
    // back ok:true with the victim's UUAID asserted and zero failing checks.
    const attackerDoc = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Attack/Note(ATTACKER AUTHORED THIS REVISION)>>"),
      "Mallory",
    );
    const result = await verifyPdfSignatures(new Uint8Array(attackerDoc));

    expect(result.ok).toBe(true); // the bytes really are intact and really are signed…
    expect(result.signatures.length).toBe(1);
    expect(result.signatures[0].signer?.subjectCommonName).toContain("Mallory");
    expect(result.pqSeal!.ok).toBe(true);
    expect(result.pqSeal!.coveredBySignature).toBe(true); // …and the old predicate was happy
    expect(result.pqSeal!.assertedUuaid).toBe(VICTIM); // …with the victim's name on it
    // …but the document is not the ceremony the victim sealed.
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/document extends beyond the attributed revision/);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/\/Attack/);
  });

  it("refuses to attribute a countersigned append, where the victim really did sign", async () => {
    // Distinct from the transplant: the victim's signature is genuinely present, so binding
    // the seal to a signer certificate would not help. The file simply grew afterwards.
    const victimDoc = await sign(victimPrefix(), "Victim Inc");
    const appended = appendIncrementalObject(victimDoc, "<</Type/Attack/Note(ATTACKER ADDED THIS CLAUSE)>>");
    const countersigned = await sign(appended, "Mallory");
    const result = await verifyPdfSignatures(new Uint8Array(countersigned));

    expect(result.signatures.length).toBe(2);
    expect(result.signatures.map((s) => s.coversToEof)).toEqual([false, true]);
    // Document-level coverage is genuinely TRUE — the last signature does reach EOF, which
    // is why the appended-content check cannot catch this and the scope rule must.
    expect(check(result, "coverage")!.pass).toBe(true);
    expect(result.ok).toBe(true);
    expect(result.pqSeal!.assertedUuaid).toBe(VICTIM);
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/later revision\(s\) exist beyond the attributed, sealed revision/);
  });

  it("admits the real signer's invisible widget but refuses a visible or stamped one", async () => {
    // The whitelist has to admit what @e-sig/core actually emits — an invisible signature
    // widget, /Rect [0 0 0 0], no /AP — without admitting the same object carrying pixels.
    const invisible = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Annot/Subtype/Widget/FT/Sig/Rect [0 0 0 0]/T(Signature1)/F 4>>"),
      "Signer",
    );
    expect((await verifyPdfSignatures(new Uint8Array(invisible))).pqSeal!.attributionScopeOk).toBe(true);

    const visible = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Annot/Subtype/Widget/FT/Sig/Rect [0 0 612 792]/T(Signature1)/F 4>>"),
      "Signer",
    );
    const visibleResult = await verifyPdfSignatures(new Uint8Array(visible));
    expect(visibleResult.pqSeal!.attributionScopeOk).toBe(false);
    expect(visibleResult.pqSeal!.attributionScopeDetail).toMatch(/non-zero \/Rect/);

    const stamped = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Annot/Subtype/Widget/FT/Sig/Rect [0 0 0 0]/AP<</N 99 0 R>>/T(Signature1)>>"),
      "Signer",
    );
    const stampedResult = await verifyPdfSignatures(new Uint8Array(stamped));
    expect(stampedResult.pqSeal!.attributionScopeOk).toBe(false);
    expect(stampedResult.pqSeal!.attributionScopeDetail).toMatch(/\/AP appearance stream/);
  });

  it("caps the region it will parse instead of walking a hostile gap", async () => {
    // Padding is PDF comments — individually whitelisted — so the ONLY thing that can
    // refuse this document is the cap itself.
    const overCap = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Sig>>", `%${"p".repeat(MAX_ATTRIBUTION_REGION_BYTES + 5_000)}\n`),
      "Signer",
    );
    const started = Date.now();
    const result = await verifyPdfSignatures(new Uint8Array(overCap));
    expect(Date.now() - started).toBeLessThan(5_000); // bounded, and it never threw
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(new RegExp(`past the ${MAX_ATTRIBUTION_REGION_BYTES}-byte`));

    // Just under the cap, the same padding is admitted — the boundary is the cap, not the
    // shape of the padding. The headroom is 20 KB rather than the 5 KB above because the
    // cap now measures BOTH examined regions, and the seal object's own ~10 KB of base64
    // sits inside the first of them (whitelist v2: the window starts at `coveredBytes`,
    // not after the seal object, or the transplant it exists to refuse walks straight in).
    const underCap = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Sig>>", `%${"p".repeat(MAX_ATTRIBUTION_REGION_BYTES - 20_000)}\n`),
      "Signer",
    );
    expect((await verifyPdfSignatures(new Uint8Array(underCap))).pqSeal!.attributionScopeOk).toBe(true);
  });

  it("refuses a gap it cannot parse rather than throwing on it", async () => {
    const garbage = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Sig>>", "\x00\x01\xffnot a pdf construct at all\xfe\n"),
      "Signer",
    );
    const result = await verifyPdfSignatures(new Uint8Array(garbage));
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/not part of any signature revision/);
  });

  // ── whitelist v2: the three regions, and the three ways v1 was walked past ──
  //
  // Each fixture below was ADMITTED by whitelist v1 (attributionScopeOk: true, subject =
  // the victim) and must be refused now. They are not variations on one bug: the first two
  // are whole regions v1 never looked at, and the third is a spelling v1's raw-byte bans
  // could not see.

  it("examines the region BETWEEN the sealed prefix and the seal object", async () => {
    // v1's window started at the END of the seal object, so this stretch — 100%
    // attacker-authored, because a transplanter only has to reproduce `coveredBytes` bytes
    // verbatim before pasting the victim's seal back in — was never read.
    const base = makeMinimalPdf("UUAID attributed provenance fixture");
    const smuggled = embedPqSealIncremental(
      base,
      victimSeal(base),
      "7 0 obj\n<</Type/Attack/Note(ATTACKER AUTHORED THIS BEFORE THE SEAL)>>\nendobj\n",
    );
    const result = await verifyPdfSignatures(new Uint8Array(await sign(smuggled, "Mallory")));

    expectSoundButUnscoped(result); // the seal really does bind the prefix, and really is signed
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/\/Attack/);
  });

  it("examines the signed region AFTER the /Contents hole", async () => {
    // v1's window ENDED at the hole, so `[byteRange[2], EOF)` — where a real signer puts its
    // widget, AcroForm, catalog, page, xref and trailer, and where a transplanting attacker
    // running their own CMS signer would put anything it liked — was never read at all.
    //
    // The bytes are planted here rather than emitted by @e-sig/core because that signer has
    // exactly one tail shape and (measured, not assumed) escapes `(`, `)`, `\` and newlines
    // in every literal string it writes there. The plant is LENGTH-PRESERVING, so the
    // /ByteRange still tiles the file and the scope rule sees byte-for-byte the regions it
    // would see on the attacker's own output. The classical digest necessarily fails on a
    // hand-edited signed range — only the attacker's own signer could re-sign it, which is
    // precisely the transplant threat model — so what this fixture isolates is the WINDOW:
    // v1 answered `attributionScopeOk: true` on exactly these bytes.
    const signed = await sign(victimPrefix(), "Mallory");
    const text = signed.toString("latin1");
    const [, , tailStart, tailLength] = scanByteRanges(new Uint8Array(signed))[0];
    const from = text.indexOf("/Prop_Build", tailStart);
    const to = text.indexOf("endobj", from) + "endobj".length;
    expect(from).toBeGreaterThan(tailStart); // the plant really does land after the hole…
    expect(to).toBeLessThan(tailStart + tailLength); // …and inside the second signed chunk

    const planted = ">>\nendobj\n99 0 obj\n<</Type/Attack>>\nendobj";
    expect(planted.length).toBeLessThanOrEqual(to - from); // loud if the signer's tail changes
    const tampered = Buffer.from(signed);
    tampered.write(planted.padEnd(to - from, " "), from, "latin1");
    expect(tampered.length).toBe(signed.length);

    const result = await verifyPdfSignatures(new Uint8Array(tampered));
    expect(result.signatures[0].byteRangeOk).toBe(true); // still a well-formed signed range
    expect(result.pqSeal!.ok).toBe(true); // the seal and the prefix it binds are untouched
    expect(result.pqSeal!.assertedUuaid).toBe(VICTIM);
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/\/Attack/);
  });

  it("refuses what the real signer's own unescaped /SubFilter lets an attacker write", async () => {
    // Not a hand-built fixture: @e-sig/core@0.6.0 passes `subFilter` through as a PRIMITIVE
    // string, which @signpdf/utils renders as a raw PDF NAME with no escaping at all (unlike
    // `reason`/`name`/`location`/`contactInfo`, which it wraps in `new String` and escapes).
    // So any caller of the published `signPdf` can write arbitrary keys into the signature
    // dictionary. v1 checked that dictionary by asking whether it mentioned certain tokens;
    // a closed key SET is what catches this.
    const cert = generateSelfSignedCert({ subjectName: "Mallory" });
    const { signedPdf } = await signPdf({
      pdf: victimPrefix(),
      keyPem: cert.keyPem,
      certPem: cert.certPem,
      reason: "attribution-scope fixture",
      location: "test",
      contactInfo: "provenance@uuaid.org",
      name: "Mallory",
      subFilter: "ETSI.CAdES.detached\n/OpenAction 1 0 R\n%",
    });
    const result = await verifyPdfSignatures(new Uint8Array(signedPdf));

    expectSoundButUnscoped(result);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/signature dictionary carrying \/OpenAction/);
  });

  it("refuses a name spelled with a #xx escape, which no raw-byte ban can see", async () => {
    // `/A#50` IS `/AP` to every conforming reader (ISO 32000-1 §7.3.5) — the appearance
    // stream that stamps whatever the attacker likes over the signature field. v1's ban was
    // a raw-byte match for the four characters `/AP`, so this respelling walked past it.
    const escaped = await sign(
      appendIncrementalObject(
        victimPrefix(),
        "<</Type/Annot/Subtype/Widget/FT/Sig/Rect [0 0 0 0]/A#50<</N 99 0 R>>/T(Signature1)>>",
      ),
      "Mallory",
    );
    const result = await verifyPdfSignatures(new Uint8Array(escaped));

    expectSoundButUnscoped(result);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/#xx escape/);
  });

  it("refuses a dictionary that merely MENTIONS /Root or /AcroForm", async () => {
    // v1 fell through to "does this dictionary contain the token /Root or /AcroForm?" with
    // no type constraint at all, so eleven characters turned any object into machinery.
    const stuffed = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Attack/Note(ATTACKER AUTHORED THIS REVISION)/Root 1 0 R>>"),
      "Mallory",
    );
    const stuffedResult = await verifyPdfSignatures(new Uint8Array(stuffed));
    expectSoundButUnscoped(stuffedResult);
    expect(stuffedResult.pqSeal!.attributionScopeDetail).toMatch(/\/Attack/);

    // The renderable version of the same trick: a real page, admitted by v1 because it
    // carried /AcroForm.
    const page = await sign(
      appendIncrementalObject(
        victimPrefix(),
        "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Annots[99 0 R]/AcroForm 8 0 R>>",
      ),
      "Mallory",
    );
    const pageResult = await verifyPdfSignatures(new Uint8Array(page));
    expectSoundButUnscoped(pageResult);
    expect(pageResult.pqSeal!.attributionScopeDetail).toMatch(/\/Page/);
  });

  it("admits the catalog rewrite a signer really makes, and nothing else about it", async () => {
    // The whitelist cannot simply refuse catalog rewrites — every signature revision points
    // the catalog at its new AcroForm — so a rewritten object is checked against the version
    // the SEAL's digest covers: identical everywhere, except the one key signature machinery
    // is allowed to introduce for that /Type.
    // Object 1 rewritten to exactly what the seal's digest covers: admitted. (The signer's
    // OWN catalog rewrite — the same object with /AcroForm added — is admitted in every
    // attributed fixture above; that is the introducible-key half of this rule.)
    const legitimate = await sign(appendIncrementalObject(victimPrefix(), "<</Type/Catalog/Pages 2 0 R>>", "", 1), "Signer");
    expect((await verifyPdfSignatures(new Uint8Array(legitimate))).pqSeal!.attributionScopeOk).toBe(true);

    const withExtraKey = await sign(
      appendIncrementalObject(victimPrefix(), "<</Type/Catalog/Pages 2 0 R/OpenAction 99 0 R>>", "", 1),
      "Mallory",
    );
    const extraResult = await verifyPdfSignatures(new Uint8Array(withExtraKey));
    expectSoundButUnscoped(extraResult);
    expect(extraResult.pqSeal!.attributionScopeDetail).toMatch(/carrying a new \/OpenAction/);

    // And the redaction case the same rule closes for free: re-pointing a page the victim
    // sealed at different content, inside the very revision the victim's seal is on.
    const redacted = await sign(
      appendIncrementalObject(
        victimPrefix(),
        "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 99 0 R>>",
        "",
        3,
      ),
      "Mallory",
    );
    const redactedResult = await verifyPdfSignatures(new Uint8Array(redacted));
    expectSoundButUnscoped(redactedResult);
    expect(redactedResult.pqSeal!.attributionScopeDetail).toMatch(/\/Contents changed/);
  });

  it("bounds how many sealed objects one revision may rewrite", async () => {
    // COST bound, not just policy. Classifying a rewrite means parsing that object's
    // definition out of the sealed prefix — and in a transplant the attacker authors that
    // prefix too, so an unbounded region full of rewrites of deeply-nested, megabyte-sized
    // dictionaries is O(objects × filesize) of parsing from one unauthenticated request.
    // Distinct rewrites are capped and repeated ones memoized.
    let base = makeMinimalPdf("UUAID attributed provenance fixture");
    for (let n = 6; n <= 20; n++) base = appendIncrementalObject(base, "<</Type/Catalog/Pages 2 0 R>>", "", n);

    // Each rewrite is IDENTICAL to what the seal's digest covers, so every one of them is
    // individually admissible — only the count refuses this document.
    let lead = "";
    for (let n = 6; n <= 20; n++) lead += `${n} 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n`;
    const many = embedPqSealIncremental(base, victimSeal(base), lead);

    const started = Date.now();
    const result = await verifyPdfSignatures(new Uint8Array(await sign(many, "Mallory")));
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(result.pqSeal!.attributionScopeOk).toBe(false);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/more than 8 rewrites/);
  });

  it("refuses a seal object carrying anything beyond /Type, /V and /Seal", async () => {
    // The seal is the one object in the examined regions that legitimately carries kilobytes
    // of opaque data, so it is admitted as an EXACT shape rather than as a key set — a
    // whitelist entry that merely required /Type/ESigPQSeal would make it the obvious hiding
    // place.
    const base = makeMinimalPdf("UUAID attributed provenance fixture");
    const fat = appendIncrementalObject(base, sealObjectBody(victimSeal(base), "/OpenAction 9 0 R"));
    const result = await verifyPdfSignatures(new Uint8Array(await sign(fat, "Mallory")));

    expectSoundButUnscoped(result);
    expect(result.pqSeal!.attributionScopeDetail).toMatch(/seal object carrying more than/);
  });

  // ── whitelist v3: the /Contents hole, and where a signed xref points ──────────
  //
  // v2 declared the hole "the CMS blob, verified cryptographically rather than parsed" and
  // did not look at it. It is the ONE region of the file no digest covers: the classical
  // signature tiles AROUND it and the seal's digest stops at P. So an attacker-authored
  // document can declare an oversized hole, put a real CMS at the front, park renderable
  // PDF syntax in the padding, and point a SIGNED xref entry at it — every cryptographic
  // check stays green because every byte the crypto covers really is intact, while the
  // document a reader renders is the attacker's.
  //
  // Both halves are closed here, independently: H1 confines the hole to `<hex>` with zero
  // padding past the CMS, and M2 makes every `n` xref entry resolve to a declaration that
  // is either sealed or admitted.
  describe("the /Contents hole and the xref entries that reach into it", () => {
    /** `[start, end)` of the covering signature's /Contents hole, brackets included. */
    function holeBounds(bytes: Uint8Array) {
      const [a, b, c] = scanByteRanges(bytes)[0];
      return { start: a + b, end: c };
    }

    function holeText(bytes: Uint8Array): string {
      const { start, end } = holeBounds(bytes);
      return Buffer.from(bytes).toString("latin1").slice(start, end);
    }

    /** Absolute offset of the first PADDING byte — the first hex digit past the real CMS. */
    function paddingStart(bytes: Uint8Array): number {
      const { start } = holeBounds(bytes);
      const hex = holeText(bytes).slice(1, -1);
      const der = new Uint8Array(hex.length / 2);
      for (let i = 0; i < der.length; i++) der[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      const declared = derTotalLength(der)!;
      expect(declared).toBeGreaterThan(0);
      expect(der.subarray(declared).every((byte) => byte === 0)).toBe(true); // real padding is zeros
      return start + 1 + 2 * declared;
    }

    /**
     * Overwrite bytes INSIDE the hole. No digest covers them — the classical signature
     * tiles around the hole and the seal's digest stops long before it — so this is a
     * mutation an attacker can make to a genuinely, honestly signed document without
     * touching a single byte any signature protects. Length-preserving, so /ByteRange
     * still tiles the file exactly as the signer wrote it.
     */
    function writeInHole(signed: Buffer, at: number, payload: string): Buffer {
      const { start, end } = holeBounds(new Uint8Array(signed));
      expect(at).toBeGreaterThan(start);
      expect(at + payload.length).toBeLessThan(end - 1); // strictly inside, `<` and `>` intact
      const out = Buffer.from(signed);
      out.write(payload, at, "latin1");
      expect(out.length).toBe(signed.length);
      return out;
    }

    /** The 10-digit offset of the `objNum 1` xref subsection `appendIncrementalObject` wrote. */
    function patchXrefOffset(doc: Buffer, objNum: number, offset: number): Buffer {
      const marker = `xref\n${objNum} 1\n`;
      const at = doc.toString("latin1").lastIndexOf(marker);
      expect(at).toBeGreaterThan(0);
      const out = Buffer.from(doc);
      out.write(String(offset).padStart(10, "0"), at + marker.length, "latin1");
      expect(out.length).toBe(doc.length); // digits only: the layout the signer will sign is unchanged
      return out;
    }

    /**
     * The sealed prefix plus ONE incremental rewrite of the catalog, byte-identical to the
     * sealed one — admitted by the rewrite rule (see the catalog test above), so the single
     * thing the fixtures below vary is the ten digits of its xref entry.
     */
    const withCatalogEntry = () => appendIncrementalObject(victimPrefix(), "<</Type/Catalog/Pages 2 0 R>>", "", 1);

    /** The sealed declaration of object 4 — the page's content stream — as written. */
    function contentsDict(pdf: Buffer): string {
      return /\n4 0 obj\n(<<[^>]*>>)/.exec(pdf.toString("latin1"))![1];
    }

    /**
     * The same idea for object 4, which the signer's placeholder writer never resolves — so
     * a fixture may point its entry ANYWHERE without @signpdf refusing to sign the document
     * first. (Doing this to the catalog instead makes the signer follow the bogus offset and
     * fail to find the page, which tests the signer, not the verifier.)
     */
    function withContentsEntry(prefix = victimPrefix(), body?: string) {
      return appendIncrementalObject(prefix, body ?? contentsDict(prefix), "", 4);
    }

    /**
     * Sign once to LEARN the layout, re-point the entry, sign again. The patch is
     * length-preserving, so the second signature lands on the same offsets as the first —
     * asserted, not assumed. Everything the signature covers is genuinely signed by
     * Mallory, so the classical math really does hold on the result.
     */
    async function signWithEntryAt(target: (probe: Uint8Array) => number, objNum = 1, doc = withCatalogEntry()) {
      const probe = new Uint8Array(await sign(doc, "Mallory"));
      const attack = await sign(patchXrefOffset(doc, objNum, target(probe)), "Mallory");
      expect(attack.length).toBe(probe.length);
      expect(scanByteRanges(new Uint8Array(attack))[0]).toEqual(scanByteRanges(probe)[0]);
      return attack;
    }

    it("REGRESSION: the real signer's hole is one hex string, zero-padded past the CMS", async () => {
      // The shape every check below is calibrated against, asserted on the REAL
      // @e-sig/core@0.6.0 output so a signer change breaks this test rather than silently
      // un-attributing every honest document.
      const signed = await sign(victimPrefix(), "Victim Inc");
      const hole = holeText(new Uint8Array(signed));
      expect(hole.slice(0, 20)).toMatch(/^<3082[0-9a-f]{15}$/); // `<` then a DER SEQUENCE
      expect(hole.slice(-20)).toBe("0".repeat(19) + ">"); // …and zeros all the way to `>`
      expect(/^<[0-9A-Fa-f]+>$/.test(hole)).toBe(true);
      expect((hole.length - 2) % 2).toBe(0);
      paddingStart(new Uint8Array(signed)); // asserts the padding really is all-zero bytes
      expect((await verifyPdfSignatures(new Uint8Array(signed))).pqSeal!.attributionScopeOk).toBe(true);
    });

    it("refuses a document that parks a renderable object in the /Contents hole", async () => {
      // THE ROUND-3 EXPLOIT, reproduced: a whole content stream planted in the padding of a
      // genuinely signed document. Nothing the crypto covers is touched, so every check
      // stays green — and v2 attributed this to the victim.
      const signed = await sign(victimPrefix(), "Mallory");
      const planted = writeInHole(
        signed,
        paddingStart(new Uint8Array(signed)) + 8,
        "4 0 obj\n<</Length 44>>\nstream\nBT /F1 18 Tf 72 700 Td (PWNED BY MALLORY) Tj ET\nendstream\nendobj\n",
      );
      const result = await verifyPdfSignatures(new Uint8Array(planted));

      // The classical math genuinely holds: the plant is in bytes no digest covers.
      expect(result.signatures[0].digestValid).toBe(true);
      expect(result.signatures[0].signatureValid).toBe(true);
      expect(result.signatures[0].contentsDerOk).toBe(true);
      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/bytes beyond the cryptographic signature/);
    });

    it("refuses hole padding that is hex but not zeros — the same plant, spelled legally", async () => {
      // The respelling of the fixture above: the payload is written AS HEX, so the hole is
      // still one well-formed hex string and only the zero-padding rule can refuse it. A
      // reader that decodes /Contents gets the CMS (DER-length-delimited) and never sees
      // this; a reader pointed here by an xref offset renders it.
      const signed = await sign(victimPrefix(), "Mallory");
      const payload = "4 0 obj\n<</Length 44>>\nstream\nBT (PWNED BY MALLORY) Tj\nendstream\nendobj\n";
      const asHex = Buffer.from(payload, "latin1").toString("hex");
      const planted = writeInHole(signed, paddingStart(new Uint8Array(signed)) + 8, asHex);
      const hole = holeText(new Uint8Array(planted));

      expect(/^<[0-9A-Fa-f]+>$/.test(hole)).toBe(true); // still ONE hex string…
      expect((hole.length - 2) % 2).toBe(0); // …of even length…
      const result = await verifyPdfSignatures(new Uint8Array(planted));
      expect(result.signatures[0].digestValid).toBe(true); // …over an untouched signature
      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/bytes beyond the cryptographic signature/);
    });

    it("attributes the same document when its xref entry points where it should", async () => {
      // TWO CONTROLS for everything below: an entry naming the object this revision added,
      // and an entry naming that object's SEALED declaration. Both resolve, both attribute —
      // so the refusals below are about where the offset lands, not about the fixture shape.
      const asWritten = await verifyPdfSignatures(new Uint8Array(await sign(withCatalogEntry(), "Signer")));
      expect(asWritten.pqSeal!.attributionScopeOk).toBe(true);

      const sealedDecl = victimPrefix().toString("latin1").indexOf("1 0 obj");
      expect(sealedDecl).toBeGreaterThan(0);
      const backToSealed = await signWithEntryAt(() => sealedDecl);
      expect((await verifyPdfSignatures(new Uint8Array(backToSealed))).pqSeal!.attributionScopeOk).toBe(true);

      // …and the object-4 carrier the refusals below are built on, untouched: whatever
      // refuses those documents, it is not the shape of this fixture.
      const carrier = await verifyPdfSignatures(new Uint8Array(await sign(withContentsEntry(), "Signer")));
      expect(carrier.pqSeal!.attributionScopeOk).toBe(true);
    });

    it("refuses an xref entry pointing into the /Contents hole", async () => {
      // The other half of the round-3 exploit: the entry is what makes an in-hole object
      // RENDER, and it is inside the signed region, so the signer's own signature covers it.
      const attack = await signWithEntryAt((probe) => holeBounds(probe).start + 8, 4, withContentsEntry());
      const result = await verifyPdfSignatures(new Uint8Array(attack));

      expect(result.signatures[0].digestValid).toBe(true); // the entry really is signed
      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/inside the signature's \/Contents hole/);
    });

    it("refuses an xref entry pointing at a mismatched header inside the sealed prefix", async () => {
      // Sealed bytes, so no digest can object — but the offset is the middle of the page's
      // content stream, not an object declaration, and a reader sent there parses whatever
      // it finds. Format-only validation (v2) could not see this at all.
      const midStream = victimPrefix().toString("latin1").indexOf("BT /F1");
      expect(midStream).toBeGreaterThan(0);
      const attack = await signWithEntryAt(() => midStream, 4, withContentsEntry());
      const result = await verifyPdfSignatures(new Uint8Array(attack));

      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/where the sealed document declares no such object/);
    });

    it("refuses an xref entry pointing past the end of the file", async () => {
      const attack = await signWithEntryAt((probe) => probe.length + 16, 4, withContentsEntry());
      const result = await verifyPdfSignatures(new Uint8Array(attack));
      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/past the end of the file/);
    });

    it("refuses an xref entry naming an object the offset does not declare", async () => {
      // The offset lands on a real, admitted declaration — of a DIFFERENT object. A reader
      // following it renders object 6 (the seal) as object 4, the page's content.
      const sealDecl = (probe: Uint8Array) => Buffer.from(probe).toString("latin1").indexOf("6 0 obj");
      const attack = await signWithEntryAt(sealDecl, 4, withContentsEntry());
      const result = await verifyPdfSignatures(new Uint8Array(attack));
      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/not a declaration of that object this revision added/);
    });

    // ── redirects INSIDE the sealed prefix ─────────────────────────────────────
    //
    // Every byte is sealed, so no digest can catch these: the entry simply chooses a
    // different one of the prefix's own declarations of the same object. Admissible only
    // when the target is what the rewrite rule would have allowed anyway.

    /**
     * A sealed prefix declaring object 4 TWICE — `base`'s own declaration, then `second` —
     * so an xref entry has two sealed declarations of the same object to choose between.
     */
    function twiceDeclared(second: (base: Buffer) => string) {
      const base = makeMinimalPdf("UUAID attributed provenance fixture");
      const body = second(base);
      const twice = appendIncrementalObject(base, body, "", 4);
      return {
        prefix: embedPqSealIncremental(twice, victimSeal(twice), ""),
        body,
        firstDecl: base.toString("latin1").indexOf("4 0 obj"),
      };
    }

    it("admits a redirect to a sealed declaration that renders identically", async () => {
      // The escape the rule keeps open: both declarations say the same thing, so whichever
      // one a reader resolves, it renders the document the victim sealed.
      const { prefix, body, firstDecl } = twiceDeclared(contentsDict);
      const attack = await signWithEntryAt(() => firstDecl, 4, withContentsEntry(prefix, body));
      const result = await verifyPdfSignatures(new Uint8Array(attack));
      expect(result.pqSeal!.attributionScopeOk).toBe(true);
    });

    it("refuses a redirect to a sealed declaration that renders differently", async () => {
      // The redaction that needs no new bytes at all: the sealed revision resolved object 4
      // to the declaration carrying /Note, and this entry sends the reader to the earlier one
      // that does not. Every byte involved is sealed, so no digest can object.
      const { prefix, body, firstDecl } = twiceDeclared((base) => `${contentsDict(base).slice(0, -2)}/Note(sealed)>>`);
      const attack = await signWithEntryAt(() => firstDecl, 4, withContentsEntry(prefix, body));
      const result = await verifyPdfSignatures(new Uint8Array(attack));

      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/redirecting object 4 inside the sealed revision/);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/DROPS \/Note/);
    });

    it("cannot be reached by an /XRef stream — the stream ban gets there first", async () => {
      // ASSERTED, not assumed: a cross-reference STREAM would carry object offsets this walk
      // never parses. It cannot appear in an examined region, because it is a stream and the
      // raw `stream` ban refuses those before anything is parsed.
      const xrefStream =
        "<</Type/XRef/W[1 4 2]/Index[0 10]/Size 10/Root 1 0 R/Length 12>>\nstream\n000000000000\nendstream";
      const doc = appendIncrementalObject(victimPrefix(), xrefStream, "", 10);
      const result = await verifyPdfSignatures(new Uint8Array(await sign(doc, "Mallory")));

      expectSoundButUnscoped(result);
      expect(result.pqSeal!.attributionScopeDetail).toMatch(/a stream object/);
    });
  });
});

describe("hostile-input bounds (unauthenticated verify route)", () => {
  it("rejects bytes that are not a PDF before scanning them", async () => {
    const notPdf = new TextEncoder().encode("/ByteRange[0 20 900000 100]".repeat(50));
    const result = await verifyPdfSignatures(notPdf);
    expect(result.ok).toBe(false);
    expect(check(result, "byte-range")?.detail).toMatch(/not a PDF/);
  });

  it("stops scanning /ByteRange declarations at the cap", () => {
    let body = "%PDF-1.4\n";
    for (let i = 0; i < 5_000; i++) body += `/ByteRange[0 ${20 + i} 900000 100]\n`;
    const bytes = new Uint8Array(Buffer.from(body, "latin1"));
    expect(scanByteRanges(bytes).length).toBe(MAX_BYTE_RANGES + 1);
  });

  it("de-duplicates identical /ByteRange declarations", () => {
    const body = "%PDF-1.4\n" + "/ByteRange[0 100 1000 50]\n".repeat(20);
    expect(scanByteRanges(new Uint8Array(Buffer.from(body, "latin1")))).toEqual([[0, 100, 1000, 50]]);
  });

  it("refuses a document declaring more signatures than any real one has — in bounded time", async () => {
    // The attack: `/ByteRange[a b c d]` is ~29 bytes, so a 20 MB body can declare
    // hundreds of thousands of them, each previously forcing an O(filesize) character
    // scan of its declared /Contents hole. Measured before the fix: ~1 s PER
    // DECLARATION on a 20 MB body — days of blocked event loop from one request.
    let body = "%PDF-1.4\n";
    for (let i = 0; i < 2_000; i++) body += `/ByteRange[0 ${20 + i} 4000000 100]\n`;
    body += "<" + "0".repeat(3_000_000) + ">\n%%EOF\n";
    const bytes = new Uint8Array(Buffer.from(body, "latin1"));
    const started = Date.now();
    const result = await verifyPdfSignatures(bytes);
    const elapsed = Date.now() - started;
    expect(result.ok).toBe(false);
    expect(check(result, "byte-range")?.detail).toMatch(/more than 32 distinct/);
    expect(elapsed).toBeLessThan(5_000);
  });

  it("refuses an implausibly large /Contents region instead of scanning it", async () => {
    // Under the cap on declarations, but each hole spans megabytes: the per-range
    // region bound is what keeps this cheap.
    const hole = "<" + "0".repeat(2_000_000) + ">";
    const body = `%PDF-1.4\n/ByteRange[0 9 ${9 + hole.length} 20]\n${hole}\ntrailer\n%%EOF\n`;
    const bytes = new Uint8Array(Buffer.from(body, "latin1"));
    const started = Date.now();
    const result = await verifyPdfSignatures(bytes);
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(result.ok).toBe(false);
  });
});
