/**
 * Dependency-free byte plumbing shared by the PNG/JPEG codecs and the PDF walker.
 *
 * Deliberately free of `node:*` imports so the package stays usable in a browser
 * bundle (the drag-drop verifier) as well as under Node 22 — `btoa`/`atob` and
 * `TextEncoder` are standard globals in both.
 */

/** Chunk size for the fromCharCode/spread loops — well under any engine's arg limit. */
const CHUNK = 0x2000;

export function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes: Uint8Array): string {
  return new TextDecoder("utf-8").decode(bytes);
}

/**
 * Byte-exact latin1 view of a buffer: one char per byte, so a string index is
 * also a byte offset. `TextDecoder("latin1")` is NOT usable here — the Encoding
 * Standard aliases it to windows-1252, which remaps 0x80–0x9F.
 */
export function toLatin1(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += CHUNK) {
    out += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return out;
}

export function fromLatin1(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  return btoa(toLatin1(bytes));
}

export function fromBase64(b64: string): Uint8Array {
  return fromLatin1(atob(b64));
}

/** Unpadded base64url — the wire form used for public keys in verify results. */
export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** Length-independent equality (no early exit once both are the same length). */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function readU32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset] << 24) >>> 0) +
    (bytes[offset + 1] << 16) +
    (bytes[offset + 2] << 8) +
    bytes[offset + 3]
  );
}

export function u32be(value: number): Uint8Array {
  return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

export function asciiBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

/** True when `bytes` carries `text` (ASCII) starting at `offset`. */
export function startsWithAscii(bytes: Uint8Array, offset: number, text: string): boolean {
  if (offset + text.length > bytes.length) return false;
  for (let i = 0; i < text.length; i++) {
    if (bytes[offset + i] !== (text.charCodeAt(i) & 0xff)) return false;
  }
  return true;
}

/** Index of `text` (ASCII) inside `bytes`, or -1. Small-needle scan, no allocation. */
export function indexOfAscii(bytes: Uint8Array, text: string, from = 0): number {
  const needle = asciiBytes(text);
  if (needle.length === 0) return from;
  const last = bytes.length - needle.length;
  outer: for (let i = Math.max(0, from); i <= last; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (bytes[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}
