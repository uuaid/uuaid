/**
 * Programmatic fixtures — every artifact these tests verify is built from bytes
 * here, not checked in as an opaque blob, so a reader can see exactly what is
 * being parsed.
 */
import { deflateSync } from "node:zlib";

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex } from "@noble/hashes/utils";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { crc32 } from "../src/crc32";
import { sealCanonicalJson } from "../src/pq-seal";

function u32be(value: number): Uint8Array {
  return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

function ascii(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Build a PNG chunk with a correct CRC-32 (length‖type‖data‖crc). */
export function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const t = ascii(type);
  return concat(u32be(data.length), t, data, u32be(crc32(t, data)));
}

const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/**
 * A genuinely valid 1×1 truecolour PNG: IHDR + a real zlib-deflated scanline
 * (filter byte 0 followed by one RGB pixel) + IEND.
 */
export function makePng(rgb: [number, number, number] = [255, 0, 0]): Uint8Array {
  const ihdr = concat(
    u32be(1), // width
    u32be(1), // height
    new Uint8Array([8, 2, 0, 0, 0]), // bit depth 8, colour type 2 (RGB), deflate, adaptive filter, no interlace
  );
  const raw = new Uint8Array([0, rgb[0], rgb[1], rgb[2]]);
  const idat = new Uint8Array(deflateSync(Buffer.from(raw)));
  return concat(PNG_MAGIC, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND", new Uint8Array(0)));
}

/** Standard JPEG luminance DC Huffman table (Annex K.3.3.1, Table K.3). */
const DC_COUNTS = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_SYMBOLS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

/** Standard JPEG luminance AC Huffman table (Annex K.3.3.2, Table K.5). */
const AC_COUNTS = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d];
// prettier-ignore
const AC_SYMBOLS = [
  0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
  0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
  0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
  0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
  0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
  0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
  0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
  0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
  0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
  0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
  0xf9, 0xfa,
];

export function jpegSegment(marker: number, payload: Uint8Array): Uint8Array {
  const length = payload.length + 2;
  return concat(new Uint8Array([0xff, marker, (length >> 8) & 0xff, length & 0xff]), payload);
}

/**
 * A genuinely decodable 1×1 baseline grayscale JPEG.
 *
 * Entropy data is one byte: the DC symbol 0 ("00", category 0 → no extra bits)
 * followed by the AC end-of-block symbol ("1010"), padded to a byte with 1s →
 * 0b00101011 = 0x2B.
 */
export function makeJpeg(quant = 0x10): Uint8Array {
  const jfif = concat(ascii("JFIF\0"), new Uint8Array([1, 1, 0, 0, 1, 0, 1, 0, 0]));
  const dqt = concat(new Uint8Array([0]), new Uint8Array(64).fill(quant));
  const sof0 = new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
  const dhtDc = concat(new Uint8Array([0x00]), new Uint8Array(DC_COUNTS), new Uint8Array(DC_SYMBOLS));
  const dhtAc = concat(new Uint8Array([0x10]), new Uint8Array(AC_COUNTS), new Uint8Array(AC_SYMBOLS));
  const sos = new Uint8Array([1, 1, 0x00, 0, 63, 0]);
  return concat(
    new Uint8Array([0xff, 0xd8]), // SOI
    jpegSegment(0xe0, jfif),
    jpegSegment(0xdb, dqt),
    jpegSegment(0xc0, sof0),
    jpegSegment(0xc4, dhtDc),
    jpegSegment(0xc4, dhtAc),
    jpegSegment(0xda, sos),
    new Uint8Array([0x2b]), // entropy-coded scan
    new Uint8Array([0xff, 0xd9]), // EOI
  );
}

/**
 * A synthetic APP11 JUMBF segment shaped like a C2PA manifest store: the JPEG XT
 * `JP` box wrapper, then a `jumb` superbox with a `c2pa` label. Detection-only
 * fixture — nothing here is a valid C2PA claim.
 */
export function makeC2paJpeg(): Uint8Array {
  const jumb = concat(
    ascii("jumb"),
    new Uint8Array([0x00, 0x00, 0x00, 0x19]), // DBox length
    ascii("jumd"),
    ascii("c2pa"),
  );
  const payload = concat(
    ascii("JP"),
    new Uint8Array([0x00, 0x01]), // box instance number
    new Uint8Array([0x00, 0x00, 0x00, 0x01]), // packet sequence number
    new Uint8Array([0x00, 0x00, 0x00, jumb.length + 4]), // LBox
    jumb,
  );
  const base = makeJpeg();
  return concat(base.subarray(0, 2), jpegSegment(0xeb, payload), base.subarray(2));
}

/** A PNG carrying a `caBX` chunk — the C2PA manifest-store chunk type. */
export function makeC2paPng(): Uint8Array {
  const base = makePng();
  const magicAndIhdr = 8 + 25; // signature + IHDR chunk (13-byte payload)
  return concat(
    base.subarray(0, magicAndIhdr),
    pngChunk("caBX", ascii("c2pa manifest store placeholder")),
    base.subarray(magicAndIhdr),
  );
}

// ── Minimal classic-xref PDF ─────────────────────────────────────────────────

/**
 * Hand-assembled single-page PDF with a classic cross-reference table. This is the
 * input @e-sig/core's signer expects (its vendored @signpdf/placeholder-plain
 * parses `trailer` / `startxref` / a 20-byte-per-entry xref and follows /Root →
 * /Pages → /Kids), which lets the PDF tests run without a headless browser.
 */
export function makeMinimalPdf(text = "UUAID provenance test"): Buffer {
  const stream = `BT /F1 18 Tf 72 720 Td (${text}) Tj ET\n`;
  const objects = [
    "<</Type/Catalog/Pages 2 0 R>>",
    "<</Type/Pages/Kids[3 0 R]/Count 1>>",
    "<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>",
    `<</Length ${stream.length}>>\nstream\n${stream}endstream`,
    "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
  ];

  let body = "%PDF-1.4\n";
  const offsets: number[] = [];
  objects.forEach((obj, i) => {
    offsets.push(body.length);
    body += `${i + 1} 0 obj\n${obj}\nendobj\n`;
  });

  const xrefOffset = body.length;
  let xref = `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) xref += `${String(off).padStart(10, "0")} 00000 n \n`;
  xref += `trailer\n<</Size ${objects.length + 1}/Root 1 0 R>>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.from(body + xref, "latin1");
}

// ── ESigPQSeal fixtures (signer-asserted UUAID) ──────────────────────────────
//
// @e-sig/core@0.6.0 — the published version this package pins as a devDependency —
// CANNOT emit a seal carrying the optional top-level `uuaid` field: that work is done
// on the signer's side but unpublished. So the attributed fixtures are built here, from
// the wire contract, with our own `sealCanonicalJson` and raw @noble keys.
//
// Building them ourselves is not a shortcut around cross-implementation testing; the
// classical PKCS#7 layer around them is still produced by the real published signer
// (`signPdf`), and the unattributed seal fixtures still come from @e-sig/core end to
// end. What is asserted here is only that a seal shaped exactly as the contract
// describes is read the way the contract says.

export interface TestSealKeys {
  ed25519Private: Uint8Array;
  ed25519Public: Uint8Array;
  mldsa65Secret: Uint8Array;
  mldsa65Public: Uint8Array;
}

/** Deterministic seal keys — same seed byte, same keys, so a failure is reproducible. */
export function testSealKeys(seedByte = 0x2a): TestSealKeys {
  const ed25519Private = new Uint8Array(32).fill(seedByte);
  const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(seedByte ^ 0xff));
  return {
    ed25519Private,
    ed25519Public: ed25519.getPublicKey(ed25519Private),
    mldsa65Secret: secretKey,
    mldsa65Public: publicKey,
  };
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

/**
 * A hybrid ESigPQSeal over `digest`/`coveredBytes`, signed with both schemes over the
 * key-sorted canonical payload — the signer's exact contract.
 *
 * `uuaid` is typed `unknown` and NOT validated, deliberately: the signer refuses to sign
 * a malformed assertion, but a verifier's job is to survive one, so the malformed cases
 * have to be constructible here. When it is `undefined` the key is ABSENT from the
 * payload (spread, not assigned), which is what keeps an unattributed seal byte-identical
 * to one built before the field existed.
 */
export function buildTestPqSeal(opts: {
  keys: TestSealKeys;
  digest: string;
  coveredBytes: number;
  uuaid?: unknown;
  signedAt?: string;
}): Record<string, unknown> {
  const keyId = bytesToHex(sha256(concat(opts.keys.ed25519Public, opts.keys.mldsa65Public))).slice(0, 32);
  const payload = {
    v: 1,
    alg: "hybrid-ed25519-ml-dsa-65",
    over: "sha256",
    digest: opts.digest,
    coveredBytes: opts.coveredBytes,
    signedAt: opts.signedAt ?? "2026-08-11T00:00:00.000Z",
    keyId,
    ...(opts.uuaid !== undefined ? { uuaid: opts.uuaid } : {}),
    keys: {
      ed25519: b64(opts.keys.ed25519Public),
      mldsa65: b64(opts.keys.mldsa65Public),
      mldsa65Fpr: bytesToHex(sha256(opts.keys.mldsa65Public)),
    },
  };
  const message = new TextEncoder().encode(sealCanonicalJson(payload));
  return {
    ...payload,
    sig: {
      ed25519: b64(ed25519.sign(message, opts.keys.ed25519Private)),
      mldsa65: b64(ml_dsa65.sign(message, opts.keys.mldsa65Secret)),
    },
  };
}

/**
 * Append a seal to a classic-xref PDF as an incremental update — the signer's layout,
 * reproduced: one new indirect object holding the base64 seal, a single-subsection xref,
 * a trailer carrying /Root (+ /Info) forward with /Prev pointing at the previous xref,
 * then `startxref … %%EOF`.
 *
 * APPEND-ONLY is what makes the fixture honest. The seal signs `coveredBytes` = the
 * length of the PDF as it was BEFORE the seal existed, and an incremental update never
 * rewrites earlier bytes — so in the final, later-signed file that prefix is still
 * byte-identical to what was digested. Rewriting the document instead would produce a
 * seal that only "verifies" because the test also computed the digest wrong.
 *
 * The exact byte layout matters beyond aesthetics: @signpdf/placeholder-plain (inside
 * @e-sig/core) parses this file afterwards to add the signature, and it reads a classic
 * 20-byte-per-entry xref plus a `trailer` dictionary.
 */
export function embedPqSealIncremental(pdf: Buffer, seal: Record<string, unknown>, lead = ""): Buffer {
  return appendIncrementalObject(pdf, sealObjectBody(seal), lead);
}

/** The seal object's dictionary, exactly as the signer writes it. */
export function sealObjectBody(seal: Record<string, unknown>, extraKeys = ""): string {
  const sealB64 = Buffer.from(JSON.stringify(seal), "utf8").toString("base64");
  return `<</Type/ESigPQSeal/V 1/Seal(${sealB64})${extraKeys}>>`;
}

/**
 * Append ONE indirect object to a classic-xref PDF as a well-formed incremental update —
 * the generalized form of {@link embedPqSealIncremental}, and the only place this shape is
 * written, so the seal fixtures and the attack fixtures cannot drift apart.
 *
 * `lead` is raw bytes inserted between the previous `%%EOF` and the new object (offsets are
 * computed after it, so the xref stays correct). It exists to build a document whose
 * signature machinery is separated from its seal by more bytes than the verifier will
 * examine — the attribution-region cap — and to place attacker-authored bytes BEFORE the
 * seal object, in the stretch of the file that whitelist v1 never looked at.
 *
 * `objNumber` overrides the object number, which is otherwise the next free one. Passing a
 * number the document already defines produces an incremental REWRITE of that object —
 * exactly what a signing revision does to the catalog and to one page, and exactly what an
 * attacker would do to redact a clause from a document someone else sealed.
 *
 * Every byte goes AFTER the input, never over it: an incremental update that rewrote
 * earlier bytes would invalidate the very seal digest these fixtures depend on, and would
 * also stop @signpdf/placeholder-plain (inside @e-sig/core) from parsing the result.
 */
export function appendIncrementalObject(pdf: Buffer, objectBody: string, lead = "", objNumber?: number): Buffer {
  const text = pdf.toString("latin1"); // 1 byte ↔ 1 char, so index === offset
  const sxIdx = text.lastIndexOf("startxref");
  const trIdx = text.lastIndexOf("trailer");
  if (sxIdx < 0 || trIdx < 0 || trIdx > sxIdx) throw new Error("fixture PDF has no classic trailer/startxref");
  const prevStartxref = Number(/\d+/.exec(text.slice(sxIdx + "startxref".length))![0]);
  const dict = text.slice(trIdx, sxIdx);
  const root = /\/Root\s+(\d+\s+\d+\s+R)/.exec(dict);
  const info = /\/Info\s+(\d+\s+\d+\s+R)/.exec(dict);
  const size = /\/Size\s+(\d+)/.exec(dict);
  if (!root || !size) throw new Error("fixture PDF trailer has no /Root or /Size");

  const nextFree = Number(size[1]);
  const objNum = objNumber ?? nextFree;
  const head = Buffer.concat([pdf, Buffer.from(`\n${lead}`, "latin1")]);
  const objOffset = head.length;
  const withObj = Buffer.concat([head, Buffer.from(`${objNum} 0 obj\n${objectBody}\nendobj\n`, "latin1")]);
  const xrefOffset = withObj.length;
  const xref =
    "xref\n" +
    `${objNum} 1\n` +
    `${String(objOffset).padStart(10, "0")} 00000 n \n` +
    "trailer\n<<\n" +
    // Never shrinks: rewriting an existing object must not renumber the free space, or the
    // next incremental update (including @e-sig/core's own signing pass) collides with it.
    `/Size ${Math.max(nextFree, objNum + 1)}\n` +
    `/Root ${root[1].replace(/\s+/g, " ")}\n` +
    (info ? `/Info ${info[1].replace(/\s+/g, " ")}\n` : "") +
    `/Prev ${prevStartxref}\n` +
    ">>\nstartxref\n" +
    `${xrefOffset}\n%%EOF\n`;
  return Buffer.concat([withObj, Buffer.from(xref, "latin1")]);
}

/**
 * A PDF carrying a hybrid seal, ready to be handed to the real signer. Unsigned on
 * purpose: the seal must be embedded BEFORE the classical signature, or it lands outside
 * every signed byte range and `pq-seal-covered` correctly refuses it.
 */
export function makePqSealedPdf(opts: {
  keys: TestSealKeys;
  uuaid?: unknown;
  text?: string;
  signedAt?: string;
  /**
   * Raw bytes placed BETWEEN the sealed prefix and the seal object — i.e. inside
   * `[coveredBytes, sealObjectStart)`, the stretch the seal's digest does NOT cover and
   * that attribution-scope whitelist v1 never examined.
   */
  lead?: string;
}): Buffer {
  const base = makeMinimalPdf(opts.text ?? "UUAID attributed provenance fixture");
  const seal = buildTestPqSeal({
    keys: opts.keys,
    digest: bytesToHex(sha256(new Uint8Array(base))),
    coveredBytes: base.length,
    uuaid: opts.uuaid,
    signedAt: opts.signedAt,
  });
  return embedPqSealIncremental(base, seal, opts.lead ?? "");
}
