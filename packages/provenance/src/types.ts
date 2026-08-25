/** A single named verification check — the same shape the badge verifier emits. */
export interface Check {
  id: string;
  pass: boolean;
  detail: string;
}

export type ImageFormat = "png" | "jpeg" | "unknown";
