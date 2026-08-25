/**
 * `@uuaid/provenance` — IAASO-0004 media provenance and PDF signature verification.
 *
 * The registry VERIFIES; it never issues. Manifests are sealed client-side with the
 * subject's own key via `@uuaid/core`, embedded in PNG/JPEG (or carried as a
 * sidecar), and verified by anyone — offline for L0/L1, against the registry for
 * L2 (key bound to a UUAID) and L3 (subject live).
 */
export type { Check, ImageFormat } from "./types";

export {
  MAX_MANIFEST_BYTES,
  MAX_PAYLOAD_DEPTH,
  MAX_SIGNATURES,
  PROVENANCE_SPEC,
  createManifest,
  normalizeHash,
  parseSealed,
  sealManifest,
  serializeSealed,
  verifyManifest,
  type CreateManifestOptions,
  type GeneratorType,
  type ManifestKeyInfo,
  type ManifestVerifyResult,
  type ProvenanceManifest,
  type SealedProvenance,
} from "./manifest";

export {
  contentHashForFile,
  contentHashForImage,
  detectC2pa,
  detectFormat,
  embedProvenance,
  extractProvenance,
  provenanceSlotCount,
  verifyImage,
  type ExtractResult,
  type ImageVerifyResult,
  type VerifyImageOptions,
} from "./image";

export {
  PNG_MAGIC,
  PNG_PROVENANCE_KEYWORD,
  isPng,
  parsePngChunks,
  pngC2paDetected,
  pngEmbedManifest,
  pngExtractManifest,
  pngNormalizedBytes,
  pngProvenanceChunks,
  pngStructureNotes,
  type PngChunk,
  type PngStructureNotes,
} from "./png";

export {
  JPEG_MAX_SEGMENT_PAYLOAD,
  JPEG_PROVENANCE_TAG,
  isJpeg,
  jpegC2paDetected,
  jpegEmbedManifest,
  jpegExtractManifest,
  jpegNormalizedBytes,
  jpegProvenanceSegments,
  parseJpegSegments,
  type JpegSegment,
} from "./jpeg";

export {
  MAX_ATTRIBUTION_REGION_BYTES,
  MAX_BYTE_RANGES,
  MAX_CONTENTS_REGION_BYTES,
  MAX_REPORTED_UUAID_LEN,
  derTotalLength,
  ecdsaDerToRaw,
  looksLikePdf,
  scanByteRanges,
  verifyPdfSignatures,
  type PdfCertInfo,
  type PdfSignatureResult,
  type PdfTimestampInfo,
  type PdfVerifyResult,
  type PqSealResult,
} from "./pdf";

export {
  PQ_SEAL_ALG,
  PQ_SEAL_OBJECT_TYPE,
  PQ_SEAL_VERSION,
  UUAID_ASSERTION_MAX_LEN,
  isWellFormedUuaidAssertion,
  sealCanonicalJson,
  sealEd25519PublicKeyHex,
  sealStructureErrors,
  verifyPqSealSignatures,
  type EsigPqSeal,
  type PqSealSignatureVerdict,
} from "./pq-seal";

export { crc32 } from "./crc32";
