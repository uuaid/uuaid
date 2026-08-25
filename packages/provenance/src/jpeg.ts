/**
 * JPEG segment walker — hand-rolled, zero dependencies, no entropy decoding.
 *
 * A provenance manifest lives in an APP11 (0xFFEB) segment whose payload begins
 * with the ASCII tag `UUAID-PROV\0`. The content hash covers the whole file with
 * every such segment removed, so the exclusion is by segment IDENTITY, not offset
 * (IAASO-0004 §4.2).
 *
 * The walker stops at SOS and treats the remainder as an opaque tail: entropy-coded
 * scan data legitimately contains 0xFF-prefixed byte pairs and must never be parsed
 * as markers.
 */
import { asciiBytes, concatBytes, indexOfAscii, startsWithAscii } from "./bytes";

export const JPEG_PROVENANCE_TAG = "UUAID-PROV\0";
const APP11 = 0xeb;
/** Max bytes in a segment payload: the 16-bit length field includes its own 2 bytes. */
export const JPEG_MAX_SEGMENT_PAYLOAD = 65_533;

export interface JpegSegment {
  /** Marker byte (the value after 0xFF), or -1 for the post-SOS entropy tail. */
  marker: number;
  /** Offset of the segment's first byte (including any 0xFF fill bytes). */
  start: number;
  /** Offset one past the segment's last byte. */
  end: number;
  /** Payload bounds for length-bearing segments (excludes marker + length field). */
  payloadStart?: number;
  payloadEnd?: number;
}

export function isJpeg(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8;
}

/** Walk the marker segments. Throws on structural damage. */
export function parseJpegSegments(bytes: Uint8Array): JpegSegment[] {
  if (!isJpeg(bytes)) throw new Error("jpeg: missing SOI marker");
  const segments: JpegSegment[] = [{ marker: 0xd8, start: 0, end: 2 }];
  let at = 2;
  while (at < bytes.length) {
    if (bytes[at] !== 0xff) throw new Error(`jpeg: expected a marker at offset ${at}`);
    let m = at;
    while (m < bytes.length && bytes[m] === 0xff) m++; // 0xFF fill bytes are legal padding
    if (m >= bytes.length) throw new Error("jpeg: file ends inside a marker");
    const marker = bytes[m];
    if (marker === 0xd9) {
      segments.push({ marker, start: at, end: m + 1 });
      at = m + 1;
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      segments.push({ marker, start: at, end: m + 1 }); // standalone, no length field
      at = m + 1;
      continue;
    }
    if (m + 2 >= bytes.length) throw new Error(`jpeg: truncated length field at offset ${m}`);
    const length = (bytes[m + 1] << 8) | bytes[m + 2];
    if (length < 2) throw new Error(`jpeg: invalid segment length ${length} at offset ${m}`);
    const end = m + 1 + length;
    if (end > bytes.length) throw new Error(`jpeg: segment at offset ${m} runs past end of file`);
    segments.push({ marker, start: at, end, payloadStart: m + 3, payloadEnd: end });
    at = end;
    if (marker === 0xda) {
      // SOS — everything after the header is entropy-coded scan data (plus EOI).
      if (at < bytes.length) segments.push({ marker: -1, start: at, end: bytes.length });
      at = bytes.length;
    }
  }
  return segments;
}

function isProvenanceSegment(bytes: Uint8Array, seg: JpegSegment): boolean {
  return (
    seg.marker === APP11 &&
    seg.payloadStart !== undefined &&
    startsWithAscii(bytes, seg.payloadStart, JPEG_PROVENANCE_TAG)
  );
}

/** Build the APP11 segment carrying a serialized sealed manifest. */
export function buildProvenanceSegment(manifestJson: Uint8Array): Uint8Array {
  const tag = asciiBytes(JPEG_PROVENANCE_TAG);
  const payloadLength = tag.length + manifestJson.length;
  if (payloadLength > JPEG_MAX_SEGMENT_PAYLOAD) {
    throw new Error(
      `jpeg: provenance payload is ${payloadLength} bytes — one APP11 segment holds at most ${JPEG_MAX_SEGMENT_PAYLOAD}`,
    );
  }
  const length = payloadLength + 2;
  return concatBytes(
    new Uint8Array([0xff, APP11, (length >> 8) & 0xff, length & 0xff]),
    tag,
    manifestJson,
  );
}

/**
 * Every provenance APP11 segment in the file. IAASO-0004 §4.2 permits EXACTLY ONE:
 * the hash excludes every match but only the first is ever read, so a second slot
 * would be unbounded attacker-controlled cargo that rides inside a file which still
 * verifies. Callers must reject a file whose count is not 0 or 1.
 *
 * `segments` optionally supplies an already-parsed segment list (from
 * {@link parseJpegSegments} over the SAME bytes) so a caller that has parsed
 * once — verifyImage does — never re-walks the file. Omitted, the function
 * parses for itself exactly as before.
 */
export function jpegProvenanceSegments(bytes: Uint8Array, segments: JpegSegment[] = parseJpegSegments(bytes)): JpegSegment[] {
  return segments.filter((s) => isProvenanceSegment(bytes, s));
}

/** Normalized bytes for hashing: the whole file minus every provenance APP11 segment. */
export function jpegNormalizedBytes(bytes: Uint8Array, segments: JpegSegment[] = parseJpegSegments(bytes)): Uint8Array {
  const excluded = segments.filter((s) => isProvenanceSegment(bytes, s));
  if (!excluded.length) return bytes;
  const kept: Uint8Array[] = [];
  let cursor = 0;
  for (const seg of excluded) {
    kept.push(bytes.subarray(cursor, seg.start));
    cursor = seg.end;
  }
  kept.push(bytes.subarray(cursor));
  return concatBytes(...kept);
}

/** The serialized manifest bytes carried in the file, or undefined. */
export function jpegExtractManifest(bytes: Uint8Array, segments?: JpegSegment[]): Uint8Array | undefined {
  const seg = jpegProvenanceSegments(bytes, segments)[0];
  if (!seg) return undefined;
  return bytes.subarray(seg.payloadStart! + JPEG_PROVENANCE_TAG.length, seg.payloadEnd!);
}

/**
 * Insert the manifest immediately after SOI, replacing any existing provenance
 * segment so re-signing is idempotent.
 */
export function jpegEmbedManifest(bytes: Uint8Array, manifestJson: Uint8Array): Uint8Array {
  const stripped = jpegNormalizedBytes(bytes);
  return concatBytes(
    stripped.subarray(0, 2),
    buildProvenanceSegment(manifestJson),
    stripped.subarray(2),
  );
}

/**
 * Informational C2PA presence check — detection only, never "validated".
 * C2PA rides in APP11 as a JUMBF box: the payload opens with the ASCII tag `JP`
 * (JPEG XT box wrapper) and carries a `jumb` superbox, typically labelled `c2pa`.
 * Our own provenance segments are excluded so they can never self-report as C2PA.
 */
export function jpegC2paDetected(bytes: Uint8Array, segments?: JpegSegment[]): boolean {
  let segs: JpegSegment[];
  try {
    segs = segments ?? parseJpegSegments(bytes);
  } catch {
    return false;
  }
  for (const seg of segs) {
    if (seg.marker !== APP11 || seg.payloadStart === undefined) continue;
    if (isProvenanceSegment(bytes, seg)) continue;
    const payload = bytes.subarray(seg.payloadStart, seg.payloadEnd);
    if (startsWithAscii(payload, 0, "JP")) return true;
    if (indexOfAscii(payload, "jumb") >= 0) return true;
    if (indexOfAscii(payload, "c2pa") >= 0) return true;
  }
  return false;
}
