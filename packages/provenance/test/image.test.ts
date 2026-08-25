import { generateEd25519, generateMlDsa65, type Signer } from "@uuaid/core";
import { describe, expect, it } from "vitest";

import {
  contentHashForFile,
  contentHashForImage,
  detectFormat,
  embedProvenance,
  extractProvenance,
  provenanceSlotCount,
  verifyImage,
} from "../src/image";
import { parseJpegSegments } from "../src/jpeg";
import { createManifest, sealManifest, type SealedProvenance } from "../src/manifest";
import { parsePngChunks } from "../src/png";
import { concat, jpegSegment, makeC2paJpeg, makeC2paPng, makeJpeg, makePng, pngChunk } from "./fixtures";

const SUBJECT = "uuaid:foundation:agent:018f9f7a-7b4c-7cc2-9b7f-7b7d6d16a001";

function signers(pq = false): Signer[] {
  const list: Signer[] = [{ key: generateEd25519(), keyId: "camera-key-1" }];
  if (pq) list.push({ key: generateMlDsa65(), keyId: "camera-pq-1" });
  return list;
}

function seal(hash: string, keys = signers(), subject = SUBJECT): SealedProvenance {
  return sealManifest(
    createManifest({ subject, contentHash: hash, generator: { type: "camera", name: "test-cam" }, claims: ["camera-capture"] }),
    keys,
  );
}

function check(result: { checks: Array<{ id: string; pass: boolean; detail: string }> }, id: string) {
  return result.checks.find((c) => c.id === id);
}

/** Flip one content byte and repair the chunk CRC, so the PNG stays well-formed. */
function tamperPngPixel(bytes: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [bytes.subarray(0, 8)];
  for (const chunk of parsePngChunks(bytes)) {
    if (chunk.type === "IDAT") {
      const data = new Uint8Array(chunk.data);
      data[data.length - 1] ^= 0xff;
      parts.push(pngChunk("IDAT", data));
    } else {
      parts.push(chunk.raw);
    }
  }
  return concat(...parts);
}

/** Flip one byte inside the quantization table — JPEG has no per-segment checksum. */
function tamperJpegQuant(bytes: Uint8Array): Uint8Array {
  const dqt = parseJpegSegments(bytes).find((s) => s.marker === 0xdb);
  if (!dqt?.payloadEnd) throw new Error("fixture has no DQT segment");
  const out = new Uint8Array(bytes);
  out[dqt.payloadEnd - 1] ^= 0xff;
  return out;
}

describe("format detection", () => {
  it("recognises PNG and JPEG by magic bytes and nothing else", () => {
    expect(detectFormat(makePng())).toBe("png");
    expect(detectFormat(makeJpeg())).toBe("jpeg");
    expect(detectFormat(new TextEncoder().encode("%PDF-1.4"))).toBe("unknown");
    expect(detectFormat(new Uint8Array(0))).toBe("unknown");
  });
});

describe.each([
  ["png", makePng, tamperPngPixel] as const,
  ["jpeg", makeJpeg, tamperJpegQuant] as const,
])("%s round-trip", (format, make, tamperContent) => {
  it("embeds, extracts and verifies to L1", () => {
    const original = make();
    const sealed = seal(contentHashForImage(original));
    const embedded = embedProvenance(original, sealed);

    expect(embedded.length).toBeGreaterThan(original.length);
    expect(detectFormat(embedded)).toBe(format);

    const extracted = extractProvenance(embedded);
    expect(extracted.format).toBe(format);
    expect(extracted.c2paDetected).toBe(false);
    expect(extracted.sealed).toEqual(sealed);

    const result = verifyImage(embedded);
    expect(result.ok).toBe(true);
    expect(result.level).toBe("L1-signed");
    expect(result.subject).toBe(SUBJECT);
    expect(result.format).toBe(format);
    expect(result.c2paDetected).toBe(false);
    expect(check(result, "structure")?.pass).toBe(true);
    expect(check(result, "content-hash")?.pass).toBe(true);
    expect(check(result, "signature")?.pass).toBe(true);
  });

  it("keeps the content hash stable across embedding (exclusion by identity)", () => {
    const original = make();
    const hash = contentHashForImage(original);
    const embedded = embedProvenance(original, seal(hash));
    expect(contentHashForImage(embedded)).toBe(hash);
  });

  it("is idempotent — re-embedding replaces the slot rather than stacking it", () => {
    const original = make();
    const hash = contentHashForImage(original);
    const once = embedProvenance(original, seal(hash));
    const twice = embedProvenance(once, seal(hash));
    expect(contentHashForImage(twice)).toBe(hash);
    expect(twice.length).toBe(once.length);
    expect(verifyImage(twice).ok).toBe(true);
  });

  it("fails the content-hash check when one content byte is tampered", () => {
    const original = make();
    const embedded = embedProvenance(original, seal(contentHashForImage(original)));
    const result = verifyImage(tamperContent(embedded));

    expect(result.ok).toBe(false);
    expect(result.level).toBe("L0-wellformed");
    expect(check(result, "structure")?.pass).toBe(true);
    expect(check(result, "content-hash")?.pass).toBe(false);
    expect(check(result, "signature")?.pass).toBe(true); // the manifest itself is intact
  });

  it("fails the signature check when the manifest is tampered", () => {
    const original = make();
    const hash = contentHashForImage(original);
    const sealed = seal(hash);
    const forged = JSON.parse(JSON.stringify(sealed));
    forged.payload.subject = "uuaid:foundation:agent:018f9f7a-7b4c-7cc2-9b7f-7b7d6d16a999";
    const result = verifyImage(embedProvenance(original, forged));

    expect(result.ok).toBe(false);
    expect(result.level).toBe("L0-wellformed");
    expect(check(result, "content-hash")?.pass).toBe(true);
    expect(check(result, "signature")?.pass).toBe(false);
    expect(check(result, "signature")?.detail).toMatch(/tampered/);
  });

  it("reports a missing manifest instead of throwing", () => {
    const result = verifyImage(make());
    expect(result.ok).toBe(false);
    expect(result.level).toBe("invalid");
    expect(check(result, "structure")?.pass).toBe(true);
    expect(check(result, "manifest-parse")?.pass).toBe(false);
  });

  it("carries a hybrid Ed25519 + ML-DSA-65 seal through the container", () => {
    const original = make();
    const embedded = embedProvenance(original, seal(contentHashForImage(original), signers(true)));
    const result = verifyImage(embedded);
    expect(result.ok).toBe(true);
    expect(result.pqProtected).toBe(true);
    expect(check(result, "pq-signature")?.pass).toBe(true);
  });
});

describe("sidecar mode", () => {
  it("verifies a detached manifest hashed over the entire unmodified file", () => {
    const png = makePng();
    const sidecar = seal(contentHashForFile(png));
    const result = verifyImage(png, { sidecar });
    expect(result.ok).toBe(true);
    expect(result.level).toBe("L1-signed");
    expect(check(result, "structure")?.detail).toMatch(/sidecar/);
  });

  it("works for a container this package cannot parse", () => {
    const blob = new TextEncoder().encode("%PDF-1.4\nnot an image at all\n");
    const result = verifyImage(blob, { sidecar: seal(contentHashForFile(blob)) });
    expect(result.ok).toBe(true);
    expect(result.format).toBe("unknown");
  });

  it("hashes the whole file, not the exclusion-normalized bytes", () => {
    const png = makePng();
    const embedded = embedProvenance(png, seal(contentHashForImage(png)));
    expect(contentHashForFile(embedded)).not.toBe(contentHashForImage(embedded));

    expect(verifyImage(embedded, { sidecar: seal(contentHashForFile(embedded)) }).ok).toBe(true);

    const wrong = verifyImage(embedded, { sidecar: seal(contentHashForImage(embedded)) });
    expect(wrong.ok).toBe(false);
    expect(check(wrong, "content-hash")?.pass).toBe(false);
  });
});

describe("size cap", () => {
  it("refuses to embed a manifest over the 60,000-byte cap", () => {
    const png = makePng();
    const oversize = sealManifest(
      createManifest({ subject: SUBJECT, contentHash: contentHashForImage(png), claims: ["x".repeat(61_000)] }),
      signers(),
    );
    expect(() => embedProvenance(png, oversize)).toThrow(/exceeds the 60000-byte cap/);
  });

  it("refuses to trust an over-cap manifest found in a file", () => {
    const png = makePng();
    const chunks = parsePngChunks(png);
    const payload = concat(
      new TextEncoder().encode("uuaidProvenance"),
      new Uint8Array([0, 0, 0, 0, 0]),
      new TextEncoder().encode(JSON.stringify({ payload: { pad: "x".repeat(61_000) }, payloadHash: "0x00", signatures: [] })),
    );
    const smuggled = concat(png.subarray(0, 8), chunks[0].raw, pngChunk("iTXt", payload), ...chunks.slice(1).map((c) => c.raw));
    const extracted = extractProvenance(smuggled);
    expect(extracted.sealed).toBeUndefined();
    expect(extracted.error).toMatch(/exceeds the 60000-byte cap/);
    expect(verifyImage(smuggled).level).toBe("invalid");
  });
});

describe("C2PA detection (informational only)", () => {
  it("detects a JUMBF APP11 payload in a JPEG", () => {
    const jpeg = makeC2paJpeg();
    expect(extractProvenance(jpeg).c2paDetected).toBe(true);
    expect(verifyImage(jpeg).c2paDetected).toBe(true);
  });

  it("detects a caBX chunk in a PNG", () => {
    const png = makeC2paPng();
    expect(extractProvenance(png).c2paDetected).toBe(true);
    expect(verifyImage(png).c2paDetected).toBe(true);
  });

  it("never mistakes our own provenance slot for C2PA", () => {
    const png = makePng();
    const jpeg = makeJpeg();
    expect(extractProvenance(embedProvenance(png, seal(contentHashForImage(png)))).c2paDetected).toBe(false);
    expect(extractProvenance(embedProvenance(jpeg, seal(contentHashForImage(jpeg)))).c2paDetected).toBe(false);
  });

  it("is not fooled by a manifest whose own text contains the JUMBF markers", () => {
    // Detection is a substring sniff over APP11 payloads, so a manifest that merely
    // MENTIONS c2pa/jumb would self-report as C2PA if the provenance segment were
    // not excluded first — a false "C2PA data detected" on a file that has none.
    const jpeg = makeJpeg();
    const claims = ["jumb", "jumd", "c2pa", "definitely-not-c2pa"];
    const sealed = sealManifest(
      createManifest({ subject: SUBJECT, contentHash: contentHashForImage(jpeg), claims }),
      signers(),
    );
    const embedded = embedProvenance(jpeg, sealed);
    expect(new TextDecoder().decode(embedded)).toContain("c2pa");
    expect(extractProvenance(embedded).c2paDetected).toBe(false);
    expect(verifyImage(embedded).c2paDetected).toBe(false);
    expect(verifyImage(embedded).ok).toBe(true);
  });

  it("coexists with a UUAID manifest in the same file", () => {
    const jpeg = makeC2paJpeg();
    const embedded = embedProvenance(jpeg, seal(contentHashForImage(jpeg)));
    const result = verifyImage(embedded);
    expect(result.ok).toBe(true);
    expect(result.c2paDetected).toBe(true);
  });
});

describe("second provenance slot (IAASO-0004 §4.2 — exactly one)", () => {
  // Exclusion is by IDENTITY, so EVERY slot is stripped before hashing, but only the
  // FIRST is ever read back. A second slot is therefore unbounded, unread,
  // attacker-controlled cargo that no signature covers, inside a file that would
  // otherwise report `L1-signed`.
  const CARGO = new Uint8Array(100_000).fill(0x41);

  function smuggleIntoPng(signed: Uint8Array): Uint8Array {
    const payload = concat(
      new TextEncoder().encode("uuaidProvenance"),
      new Uint8Array([0, 0, 0, 0, 0]),
      CARGO,
    );
    const parts: Uint8Array[] = [signed.subarray(0, 8)];
    for (const c of parsePngChunks(signed)) {
      if (c.type === "IEND") parts.push(pngChunk("iTXt", payload));
      parts.push(c.raw);
    }
    return concat(...parts);
  }

  function smuggleIntoJpeg(signed: Uint8Array): Uint8Array {
    const payload = concat(new TextEncoder().encode("UUAID-PROV\0"), CARGO.subarray(0, 60_000));
    return concat(signed.subarray(0, 2), jpegSegment(0xeb, payload), signed.subarray(2));
  }

  it("rejects a PNG carrying two provenance chunks", () => {
    const png = makePng();
    const signed = embedProvenance(png, seal(contentHashForImage(png)));
    expect(verifyImage(signed).ok).toBe(true);

    const smuggled = smuggleIntoPng(signed);
    expect(smuggled.length).toBeGreaterThan(signed.length + 100_000);
    const result = verifyImage(smuggled);
    expect(result.ok).toBe(false);
    expect(result.level).toBe("invalid");
    expect(check(result, "structure")?.pass).toBe(false);
    expect(check(result, "structure")?.detail).toMatch(/2 provenance slots/);
    expect(() => contentHashForImage(smuggled)).toThrow(/provenance slots/);
    expect(extractProvenance(smuggled).sealed).toBeUndefined();
  });

  it("rejects a JPEG carrying two provenance segments", () => {
    const jpeg = makeJpeg();
    const signed = embedProvenance(jpeg, seal(contentHashForImage(jpeg)));
    expect(verifyImage(signed).ok).toBe(true);

    const smuggled = smuggleIntoJpeg(signed);
    expect(smuggled.length).toBeGreaterThan(signed.length + 59_000);
    const result = verifyImage(smuggled);
    expect(result.ok).toBe(false);
    expect(result.level).toBe("invalid");
    expect(check(result, "structure")?.detail).toMatch(/2 provenance slots/);
    expect(() => contentHashForImage(smuggled)).toThrow(/provenance slots/);
  });

  it("still re-signs idempotently — embedding replaces the slot rather than adding one", () => {
    const png = makePng();
    const once = embedProvenance(png, seal(contentHashForImage(png)));
    const twice = embedProvenance(once, seal(contentHashForImage(once)));
    expect(provenanceSlotCount(twice)).toBe(1);
    expect(verifyImage(twice).ok).toBe(true);
  });
});

describe("PNG bytes after IEND", () => {
  // A PNG proper ends at IEND, but appending bytes is trivial and every viewer,
  // CDN and download passes them on as part of the file. If the content hash
  // stopped at IEND, an attacker could append arbitrary content to a SIGNED PNG
  // and it would still report `L1-signed` — the PNG twin of the appended-content
  // attack the PDF path fails on `coverage`. JPEG has always hashed its tail; the
  // two formats in one package must not offer different coverage guarantees.
  const TRAILER = new TextEncoder().encode("<?php system($_GET['c']); ?>");

  it("covers appended bytes with the content hash", () => {
    const png = makePng();
    const withTrailer = concat(png, TRAILER);
    expect(contentHashForImage(withTrailer)).not.toBe(contentHashForImage(png));

    const signed = embedProvenance(png, seal(contentHashForImage(png)));
    expect(verifyImage(signed).ok).toBe(true);

    const appended = concat(signed, TRAILER);
    const result = verifyImage(appended);
    expect(result.ok).toBe(false);
    expect(result.level).toBe("L0-wellformed");
    expect(check(result, "content-hash")?.pass).toBe(false);
    // Structure still parses — the file is a valid PNG plus a tail, and the tail
    // is announced rather than silently dropped.
    expect(check(result, "structure")?.pass).toBe(true);
    expect(check(result, "structure")?.detail).toMatch(/28 byte\(s\) trailing the last chunk/);
  });

  it("preserves the trailing bytes when embedding, instead of truncating the file", () => {
    const original = concat(makePng(), TRAILER);
    const embedded = embedProvenance(original, seal(contentHashForImage(original)));

    expect(embedded.subarray(embedded.length - TRAILER.length)).toEqual(TRAILER);
    // …and the tail still sits immediately after IEND, where it started.
    const chunks = parsePngChunks(embedded);
    expect(chunks[chunks.length - 1].type).toBe("IEND");
    expect(chunks[chunks.length - 1].offset + chunks[chunks.length - 1].raw.length).toBe(
      embedded.length - TRAILER.length,
    );
    // Signing must never mutate the input beyond inserting the slot: the CLI writes
    // this output back over the input file by default.
    expect(contentHashForImage(embedded)).toBe(contentHashForImage(original));
    const result = verifyImage(embedded);
    expect(result.ok).toBe(true);
    expect(result.level).toBe("L1-signed");
  });
});

describe("PNG chunk CRC-32 (reported, not enforced)", () => {
  it("names bad-CRC chunks in the structure detail rather than leaving crcOk unread", () => {
    const png = makePng();
    const corrupt = new Uint8Array(png);
    // The IHDR CRC is the last 4 bytes of the IHDR chunk: 8 (magic) + 4 + 4 + 13.
    corrupt[8 + 4 + 4 + 13] ^= 0xff;
    expect(parsePngChunks(corrupt).filter((c) => !c.crcOk)).toHaveLength(1);

    const signed = embedProvenance(corrupt, seal(contentHashForImage(corrupt)));
    const result = verifyImage(signed);
    // Deliberately still verifiable: the content hash is the meaningful tamper
    // signal (it commits to these exact bytes, bad CRC and all). What must not
    // happen is a `crcOk` field that looks like enforcement and is never read.
    expect(result.ok).toBe(true);
    expect(check(result, "structure")?.detail).toMatch(/1 chunk\(s\) with a bad CRC-32/);
    expect(check(result, "structure")?.pass).toBe(true);
  });
});
