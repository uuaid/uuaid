/**
 * PNG chunk codec — hand-rolled, zero dependencies, no pixel decoding.
 *
 * A provenance manifest lives in an `iTXt` chunk with keyword `uuaidProvenance`
 * (compressionFlag 0, empty language/translated fields). The content hash is
 * computed over the file with EVERY such chunk removed, so embedding a manifest
 * never invalidates the hash it carries, and the exclusion is by chunk IDENTITY
 * rather than by byte offset (position-independent — IAASO-0004 §4.2).
 *
 * Nothing here inflates image data: a verifier must not run a decompressor on
 * attacker-supplied pixels.
 */
import { asciiBytes, concatBytes, readU32BE, u32be } from "./bytes";
import { crc32 } from "./crc32";

export const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
/** Keyword that marks the provenance iTXt chunk. */
export const PNG_PROVENANCE_KEYWORD = "uuaidProvenance";
/** C2PA carries its JUMBF manifest store in a `caBX` chunk (detection only). */
const C2PA_CHUNK_TYPE = "caBX";

export interface PngChunk {
  /** 4-character ASCII chunk type, e.g. "IHDR", "iTXt". */
  type: string;
  /** Chunk payload (excludes length, type and CRC). */
  data: Uint8Array;
  /** The complete on-disk chunk: length‖type‖data‖crc. */
  raw: Uint8Array;
  /** Offset of the chunk's length field in the source file. */
  offset: number;
  crcOk: boolean;
}

export function isPng(bytes: Uint8Array): boolean {
  if (bytes.length < PNG_MAGIC.length) return false;
  for (let i = 0; i < PNG_MAGIC.length; i++) if (bytes[i] !== PNG_MAGIC[i]) return false;
  return true;
}

function typeString(bytes: Uint8Array, at: number): string {
  return String.fromCharCode(bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]);
}

/**
 * Walk every chunk. Throws on structural damage (truncation, absurd lengths) but
 * NOT on a bad CRC — a wrong checksum is recorded per chunk and left for the
 * content-hash check to catch, so a tampered file fails on `content-hash` (the
 * meaningful signal) rather than being rejected as unparseable.
 */
export function parsePngChunks(bytes: Uint8Array): PngChunk[] {
  if (!isPng(bytes)) throw new Error("png: bad signature");
  const chunks: PngChunk[] = [];
  let at = PNG_MAGIC.length;
  while (at < bytes.length) {
    if (at + 8 > bytes.length) throw new Error(`png: truncated chunk header at offset ${at}`);
    const len = readU32BE(bytes, at);
    if (len > 0x7fffffff) throw new Error(`png: chunk length ${len} exceeds the PNG limit`);
    const end = at + 12 + len;
    if (end > bytes.length) throw new Error(`png: chunk at offset ${at} runs past end of file`);
    const type = typeString(bytes, at + 4);
    const data = bytes.subarray(at + 8, at + 8 + len);
    const crc = readU32BE(bytes, at + 8 + len);
    chunks.push({
      type,
      data,
      raw: bytes.subarray(at, end),
      offset: at,
      crcOk: crc32(bytes.subarray(at + 4, at + 8 + len)) === crc,
    });
    at = end;
    if (type === "IEND") break;
  }
  if (!chunks.length || chunks[0].type !== "IHDR") throw new Error("png: first chunk is not IHDR");
  return chunks;
}

/**
 * Parse an iTXt payload far enough to read its keyword and text.
 * Layout: keyword\0 compressionFlag compressionMethod language\0 translated\0 text
 */
function parseITXt(data: Uint8Array): { keyword: string; compressed: boolean; text: Uint8Array } | null {
  const nul = data.indexOf(0);
  if (nul < 1 || nul > 79) return null;
  if (data.length < nul + 3) return null;
  let keyword = "";
  for (let i = 0; i < nul; i++) keyword += String.fromCharCode(data[i]);
  const compressed = data[nul + 1] !== 0;
  let at = nul + 3;
  const langEnd = data.indexOf(0, at);
  if (langEnd < 0) return null;
  at = langEnd + 1;
  const transEnd = data.indexOf(0, at);
  if (transEnd < 0) return null;
  return { keyword, compressed, text: data.subarray(transEnd + 1) };
}

function isProvenanceChunk(chunk: PngChunk): boolean {
  if (chunk.type !== "iTXt") return false;
  const parsed = parseITXt(chunk.data);
  return !!parsed && parsed.keyword === PNG_PROVENANCE_KEYWORD;
}

function buildChunk(type: string, data: Uint8Array): Uint8Array {
  const typeBytes = asciiBytes(type);
  return concatBytes(u32be(data.length), typeBytes, data, u32be(crc32(typeBytes, data)));
}

/** Build the iTXt chunk carrying a serialized sealed manifest. */
export function buildProvenanceChunk(manifestJson: Uint8Array): Uint8Array {
  const payload = concatBytes(
    asciiBytes(PNG_PROVENANCE_KEYWORD),
    new Uint8Array([0, 0, 0, 0, 0]), // keyword NUL, compressionFlag, compressionMethod, language NUL, translated NUL
    manifestJson,
  );
  return buildChunk("iTXt", payload);
}

/**
 * Every provenance iTXt chunk in the file. IAASO-0004 §4.2 permits EXACTLY ONE:
 * the hash excludes every match but only the first is ever read, so a second slot
 * would be unbounded attacker-controlled cargo that rides inside a file which
 * still verifies. Callers must reject a file whose count is not 0 or 1.
 *
 * `chunks` optionally supplies an already-parsed chunk list (from
 * {@link parsePngChunks} over the SAME bytes) so a caller that has parsed once
 * — verifyImage does — never re-walks (and re-CRCs) the file. Omitted, the
 * function parses for itself exactly as before.
 */
export function pngProvenanceChunks(bytes: Uint8Array, chunks: PngChunk[] = parsePngChunks(bytes)): PngChunk[] {
  return chunks.filter(isProvenanceChunk);
}

/**
 * Everything after the last parsed chunk (normally IEND).
 *
 * A PNG proper ends at IEND, but nothing stops a producer — or an attacker — from
 * appending bytes, and every viewer, CDN and download hands those bytes on as part
 * of the file. They are therefore HASHED. Excluding them would let content be
 * appended to a signed PNG while `content-hash` still passed — the PNG twin of the
 * appended-content attack `coverage` catches on the PDF path — and it would leave
 * the two image formats in one package with different coverage guarantees, since
 * jpeg.ts keeps its whole tail (jpeg.ts:119).
 */
function trailingBytes(bytes: Uint8Array, chunks: PngChunk[]): Uint8Array {
  const last = chunks[chunks.length - 1];
  return bytes.subarray(last.offset + last.raw.length);
}

export interface PngStructureNotes {
  /** Chunks whose stored CRC-32 does not match their content. */
  badCrcChunks: number;
  /** Bytes following the last chunk — part of the hashed content (see {@link trailingBytes}). */
  trailingBytes: number;
}

/**
 * Structural observations a verifier should SURFACE but not fail on: a bad CRC is
 * left to `content-hash` (a tampered file fails there, which is the meaningful
 * signal), and trailing bytes are legal-ish and hashed. Reported so that `crcOk`
 * cannot be mistaken for enforcement by a consumer of the exported parser.
 */
export function pngStructureNotes(bytes: Uint8Array, chunks: PngChunk[] = parsePngChunks(bytes)): PngStructureNotes {
  return {
    badCrcChunks: chunks.filter((c) => !c.crcOk).length,
    trailingBytes: trailingBytes(bytes, chunks).length,
  };
}

/**
 * Normalized bytes for hashing: the 8-byte signature plus every chunk verbatim,
 * EXCEPT any provenance iTXt chunk, plus any trailing bytes after the last chunk.
 * Order is preserved.
 */
export function pngNormalizedBytes(bytes: Uint8Array, chunks: PngChunk[] = parsePngChunks(bytes)): Uint8Array {
  const kept: Uint8Array[] = [PNG_MAGIC];
  for (const c of chunks) if (!isProvenanceChunk(c)) kept.push(c.raw);
  kept.push(trailingBytes(bytes, chunks));
  return concatBytes(...kept);
}

/** The serialized manifest bytes carried in the file, or undefined. */
export function pngExtractManifest(bytes: Uint8Array, chunks?: PngChunk[]): Uint8Array | undefined {
  const chunk = pngProvenanceChunks(bytes, chunks)[0];
  if (!chunk) return undefined;
  const parsed = parseITXt(chunk.data);
  // compressionFlag 0 is normative; a compressed slot is not honoured.
  return parsed && !parsed.compressed ? parsed.text : undefined;
}

/**
 * Insert the manifest immediately after IHDR, replacing any existing provenance
 * chunk so re-signing is idempotent.
 *
 * Anything after the last chunk is carried through verbatim: signing a file must
 * never silently mutate or truncate it, and the CLI writes this output over the
 * input by default (`--out` defaults to the input path).
 */
export function pngEmbedManifest(bytes: Uint8Array, manifestJson: Uint8Array): Uint8Array {
  const chunks = parsePngChunks(bytes);
  const parts: Uint8Array[] = [PNG_MAGIC];
  let inserted = false;
  for (const c of chunks) {
    if (isProvenanceChunk(c)) continue;
    parts.push(c.raw);
    if (!inserted && c.type === "IHDR") {
      parts.push(buildProvenanceChunk(manifestJson));
      inserted = true;
    }
  }
  if (!inserted) throw new Error("png: no IHDR chunk to anchor the provenance chunk to");
  parts.push(trailingBytes(bytes, chunks));
  return concatBytes(...parts);
}

/** Informational C2PA presence check — detection only, never "validated". */
export function pngC2paDetected(bytes: Uint8Array, chunks?: PngChunk[]): boolean {
  try {
    return (chunks ?? parsePngChunks(bytes)).some((c) => c.type === C2PA_CHUNK_TYPE);
  } catch {
    return false;
  }
}
