/**
 * Format-dispatching image facade: detect PNG/JPEG by magic bytes, compute the
 * exclusion-normalized content hash, embed/extract a sealed manifest, and run the
 * full offline (L0/L1) verification.
 */
import { sha256Hex } from "@uuaid/core";

import {
  jpegC2paDetected,
  jpegEmbedManifest,
  jpegExtractManifest,
  jpegNormalizedBytes,
  jpegProvenanceSegments,
  isJpeg,
  parseJpegSegments,
  type JpegSegment,
} from "./jpeg";
import {
  MAX_MANIFEST_BYTES,
  parseSealed,
  serializeSealed,
  verifyManifest,
  type ManifestVerifyResult,
  type SealedProvenance,
} from "./manifest";
import {
  isPng,
  parsePngChunks,
  pngC2paDetected,
  pngEmbedManifest,
  pngExtractManifest,
  pngNormalizedBytes,
  pngProvenanceChunks,
  pngStructureNotes,
  type PngChunk,
} from "./png";
import type { Check, ImageFormat } from "./types";

export interface ExtractResult {
  sealed?: SealedProvenance;
  format: ImageFormat;
  c2paDetected: boolean;
  /** Why extraction produced no manifest (parse failure, over-cap, unknown format). */
  error?: string;
}

export interface VerifyImageOptions {
  /** Detached manifest. In sidecar mode the hash covers the ENTIRE file, unmodified. */
  sidecar?: SealedProvenance;
}

export type ImageVerifyResult = ManifestVerifyResult & {
  format: ImageFormat;
  c2paDetected: boolean;
};

export function detectFormat(bytes: Uint8Array): ImageFormat {
  if (isPng(bytes)) return "png";
  if (isJpeg(bytes)) return "jpeg";
  return "unknown";
}

/**
 * The container parsed exactly ONCE. Threaded through the internal helpers so
 * slot counting, exclusion-normalized hashing, manifest extraction, structure
 * notes and C2PA detection all reuse a single chunk/segment walk (and, for PNG,
 * a single CRC-32 pass) instead of each re-parsing the whole file.
 */
type ParsedContainer =
  | { format: "png"; chunks: PngChunk[] }
  | { format: "jpeg"; segments: JpegSegment[] };

/** One full parser walk. Throws exactly like the underlying codec parsers. */
function parseContainer(bytes: Uint8Array, format: "png" | "jpeg"): ParsedContainer {
  return format === "png"
    ? { format, chunks: parsePngChunks(bytes) }
    : { format, segments: parseJpegSegments(bytes) };
}

function slotCountParsed(bytes: Uint8Array, parsed: ParsedContainer): number {
  return parsed.format === "png"
    ? pngProvenanceChunks(bytes, parsed.chunks).length
    : jpegProvenanceSegments(bytes, parsed.segments).length;
}

function c2paDetectedParsed(bytes: Uint8Array, parsed: ParsedContainer): boolean {
  return parsed.format === "png"
    ? pngC2paDetected(bytes, parsed.chunks)
    : jpegC2paDetected(bytes, parsed.segments);
}

function contentHashParsed(bytes: Uint8Array, parsed: ParsedContainer): string {
  return parsed.format === "png"
    ? `0x${sha256Hex(pngNormalizedBytes(bytes, parsed.chunks))}`
    : `0x${sha256Hex(jpegNormalizedBytes(bytes, parsed.segments))}`;
}

/**
 * How many provenance slots the container carries. IAASO-0004 §4.2 permits at
 * most ONE — see {@link assertSingleSlot}.
 */
export function provenanceSlotCount(bytes: Uint8Array): number {
  const format = detectFormat(bytes);
  if (format !== "png" && format !== "jpeg") return 0;
  return slotCountParsed(bytes, parseContainer(bytes, format));
}

/**
 * Hash exclusion is by IDENTITY, so it removes EVERY provenance slot — but only the
 * first is ever read back. A second slot would therefore be unbounded, unread,
 * attacker-controlled cargo that the content hash does not commit to, inside a file
 * that still reports `L1-signed`. IAASO-0004 §4.2 permits exactly one slot; anything
 * more is rejected here, on every path that hashes or extracts.
 */
function assertSingleSlot(count: number, format: ImageFormat): void {
  if (count > 1) {
    throw new Error(
      `${format}: ${count} provenance slots present — IAASO-0004 §4.2 permits exactly one ` +
        "(extra slots are excluded from the content hash but never read)",
    );
  }
}

/**
 * sha256 over the file with the provenance slot removed — the value a manifest
 * commits to, so embedding the manifest cannot invalidate it.
 */
export function contentHashForImage(bytes: Uint8Array): string {
  const format = detectFormat(bytes);
  if (format !== "png" && format !== "jpeg") {
    throw new Error("contentHashForImage: unsupported format (expected PNG or JPEG)");
  }
  const parsed = parseContainer(bytes, format);
  assertSingleSlot(slotCountParsed(bytes, parsed), format);
  return contentHashParsed(bytes, parsed);
}

/** sha256 over the entire file, unmodified — the sidecar-mode content hash. */
export function contentHashForFile(bytes: Uint8Array): string {
  return `0x${sha256Hex(bytes)}`;
}

/** Informational C2PA presence check (detection only — never "validated"). */
export function detectC2pa(bytes: Uint8Array): boolean {
  const format = detectFormat(bytes);
  if (format === "png") return pngC2paDetected(bytes);
  if (format === "jpeg") return jpegC2paDetected(bytes);
  return false;
}

/**
 * Embed a sealed manifest, replacing any manifest already present.
 * Throws on an unknown format or a manifest over the {@link MAX_MANIFEST_BYTES} cap.
 */
export function embedProvenance(bytes: Uint8Array, sealed: SealedProvenance): Uint8Array {
  const json = serializeSealed(sealed);
  const format = detectFormat(bytes);
  if (format === "png") return pngEmbedManifest(bytes, json);
  if (format === "jpeg") return jpegEmbedManifest(bytes, json);
  throw new Error("embedProvenance: unsupported format (expected PNG or JPEG)");
}

/** Extract an embedded manifest. Never throws — hostile input fails closed. */
export function extractProvenance(bytes: Uint8Array): ExtractResult {
  const format = detectFormat(bytes);
  if (format === "unknown") {
    return { format, c2paDetected: false, error: "unrecognised container (expected PNG or JPEG)" };
  }
  let parsed: ParsedContainer;
  try {
    parsed = parseContainer(bytes, format);
  } catch (e) {
    // Unparseable container: C2PA detection would have failed closed too.
    return { format, c2paDetected: false, error: `container parse error: ${(e as Error).message}` };
  }
  return extractFromParsed(bytes, parsed, c2paDetectedParsed(bytes, parsed));
}

/** {@link extractProvenance} over an already-parsed container — no re-walk. */
function extractFromParsed(bytes: Uint8Array, parsed: ParsedContainer, c2paDetected: boolean): ExtractResult {
  const format: ImageFormat = parsed.format;
  let raw: Uint8Array | undefined;
  try {
    assertSingleSlot(slotCountParsed(bytes, parsed), format);
    raw =
      parsed.format === "png"
        ? pngExtractManifest(bytes, parsed.chunks)
        : jpegExtractManifest(bytes, parsed.segments);
  } catch (e) {
    return { format, c2paDetected, error: `container parse error: ${(e as Error).message}` };
  }
  if (!raw) return { format, c2paDetected, error: "no provenance slot present" };
  const sealed = parseSealed(raw);
  if (!sealed.sealed) return { format, c2paDetected, error: sealed.error };
  return { sealed: sealed.sealed, format, c2paDetected };
}

/**
 * Structural observations worth SAYING but not worth failing on: PNG chunks whose
 * CRC-32 does not match (tampering is caught by `content-hash`, the meaningful
 * signal — but `PngChunk.crcOk` must not look like enforcement it never was), and
 * bytes trailing the last chunk (legal in the wild, and hashed — see png.ts).
 */
function containerNotes(bytes: Uint8Array, parsed: ParsedContainer): string {
  if (parsed.format !== "png") return "";
  try {
    const notes = pngStructureNotes(bytes, parsed.chunks);
    const parts: string[] = [];
    if (notes.badCrcChunks) parts.push(`${notes.badCrcChunks} chunk(s) with a bad CRC-32`);
    if (notes.trailingBytes) parts.push(`${notes.trailingBytes} byte(s) trailing the last chunk (covered by the content hash)`);
    return parts.length ? ` — ${parts.join("; ")}` : "";
  } catch {
    return "";
  }
}

/**
 * Full offline verification of a media file (IAASO-0004 §5, levels L0/L1).
 *
 * Embedded mode hashes the exclusion-normalized bytes; sidecar mode hashes the
 * entire file unmodified and therefore works for any container, including formats
 * this package cannot parse.
 */
export function verifyImage(bytes: Uint8Array, opts: VerifyImageOptions = {}): ImageVerifyResult {
  const format = detectFormat(bytes);

  // Parse the container exactly ONCE. Everything below — C2PA detection, slot
  // counting, exclusion-normalized hashing, manifest extraction, structure
  // notes — reuses this walk instead of each re-parsing (and re-CRCing) the
  // whole file. An unparseable container is remembered, not thrown: sidecar
  // mode must still work for it, and the embedded path reports it as the same
  // `container parse error` structure failure as before.
  let parsed: ParsedContainer | undefined;
  let parseError: Error | undefined;
  if (format === "png" || format === "jpeg") {
    try {
      parsed = parseContainer(bytes, format);
    } catch (e) {
      parseError = e as Error;
    }
  }

  // Unknown or unparseable container ⇒ false, exactly as detectC2pa fails closed.
  const c2paDetected = parsed ? c2paDetectedParsed(bytes, parsed) : false;

  if (opts.sidecar) {
    const structure: Check = {
      id: "structure",
      pass: true,
      detail: `sidecar manifest over the whole file (${bytes.length} bytes, container=${format})`,
    };
    const result = verifyManifest(opts.sidecar, contentHashForFile(bytes));
    return { ...result, checks: [structure, ...result.checks], format, c2paDetected };
  }

  if (format === "unknown") {
    const structure: Check = {
      id: "structure",
      pass: false,
      detail: "unrecognised container — embedded provenance is defined for PNG and JPEG only",
    };
    return { ok: false, level: "invalid", checks: [structure], keys: [], pqProtected: false, format, c2paDetected };
  }

  if (!parsed) {
    const structure: Check = {
      id: "structure",
      pass: false,
      detail: `container parse error: ${(parseError as Error).message}`,
    };
    return { ok: false, level: "invalid", checks: [structure], keys: [], pqProtected: false, format, c2paDetected };
  }

  let expectedHash: string;
  try {
    const slots = slotCountParsed(bytes, parsed);
    if (slots > 1) {
      // Every slot is excluded from the hash, only the first is read: the rest would
      // be unhashed attacker cargo inside an otherwise valid file (IAASO-0004 §4.2).
      const structure: Check = {
        id: "structure",
        pass: false,
        detail: `${format.toUpperCase()} carries ${slots} provenance slots — exactly one is permitted (IAASO-0004 §4.2); the extra slots are excluded from the content hash but never verified`,
      };
      return { ok: false, level: "invalid", checks: [structure], keys: [], pqProtected: false, format, c2paDetected };
    }
    expectedHash = contentHashParsed(bytes, parsed);
  } catch (e) {
    const structure: Check = { id: "structure", pass: false, detail: `container parse error: ${(e as Error).message}` };
    return { ok: false, level: "invalid", checks: [structure], keys: [], pqProtected: false, format, c2paDetected };
  }

  const extracted = extractFromParsed(bytes, parsed, c2paDetected);
  const structure: Check = {
    id: "structure",
    pass: true,
    detail: `${format.toUpperCase()} parsed; provenance slot ${extracted.sealed ? "present" : "absent"}${
      extracted.sealed ? "" : ` (${extracted.error ?? "no manifest"})`
    }${containerNotes(bytes, parsed)}`,
  };
  const result = verifyManifest(extracted.sealed, expectedHash);
  return { ...result, checks: [structure, ...result.checks], format, c2paDetected };
}

export { MAX_MANIFEST_BYTES };
