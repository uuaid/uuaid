/**
 * CRC-32 (ISO 3309 / ITU-T V.42, the reflected 0xEDB88320 polynomial) — exactly
 * the checksum PNG puts in every chunk trailer. Hand-rolled on purpose: a
 * verification library should not pull a dependency for 20 lines of table math.
 */

let TABLE: Uint32Array | null = null;

function crcTable(): Uint32Array {
  if (TABLE) return TABLE;
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  TABLE = t;
  return t;
}

/** CRC-32 over one or more byte runs, returned as an unsigned 32-bit number. */
export function crc32(...parts: Uint8Array[]): number {
  const t = crcTable();
  let c = 0xffffffff;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) c = t[(c ^ part[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}
