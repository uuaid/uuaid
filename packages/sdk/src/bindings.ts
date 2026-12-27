/**
 * POST /agents/bindings: bulk registry ↔ key bindings for agents a partner owns
 * (plan U5, Zilligon Z2). Types mirror apps/api/src/identity-bindings.ts.
 *
 * Each item is a uuaid.identity.binding.v1 signed by the Pillar key it names:
 *
 *     signature = Ed25519(publicKey) over UTF-8("uuaid.identity.binding.v1\n" + JCS(binding)), 128 hex
 *
 * For a platform-held key the platform signs with that same agent key. The partner
 * key authenticates the request; it never stands in for the agent's signature.
 */
import { isRecord, responseInvalid } from "./errors";

export const IDENTITY_BINDING_TYPE = "uuaid.identity.binding.v1";

export interface IdentityBinding {
  type: typeof IDENTITY_BINDING_TYPE;
  /** The registry's audience, e.g. "https://api.uuaid.org". */
  aud: string;
  /** The partner-minted registry agent. */
  registry_uuaid: string;
  /** The key-derived Pillar UUAID; `publicKey` must derive it. */
  pillar_uuaid: string;
  /** 64 lowercase hex, Ed25519. */
  publicKey: string;
  /** ISO 8601; must be within the server's window around its clock, and later than the binding it replaces. */
  issuedAt: string;
}

export interface SignedIdentityBinding {
  binding: IdentityBinding;
  /** 128 hex, Ed25519 by binding.publicKey. */
  signature: string;
}

/** Per-item refusal codes (identity-bindings.ts BINDING_REFUSALS). */
export const BINDING_REFUSAL_CODES = [
  "invalid_item",
  "wrong_type",
  "audience_mismatch",
  "invalid_uuaid",
  "same_identity",
  "retired_uuaid",
  "key_uuaid_mismatch",
  "weak_key",
  "bad_signature",
  "issued_at_out_of_window",
  "duplicate_in_request",
  "agent_not_found",
  "not_owner",
  "agent_inactive",
  "pillar_claimed",
  "moderated",
  "conflicting_binding",
  "binding_revoked",
  "stale_issued_at",
] as const;
export type BindingRefusalCode = (typeof BINDING_REFUSAL_CODES)[number];

export type BindingResult =
  | { index: number; registry_uuaid: string; pillar_uuaid: string; status: "bound" | "updated" | "unchanged" }
  | { index: number; registry_uuaid?: string; pillar_uuaid?: string; status: "refused"; code: BindingRefusalCode; message: string };

export interface BindingSubmitResult {
  /** One per submitted item, in order (`index` is its position). */
  results: BindingResult[];
  counts: { bound: number; updated: number; unchanged: number; refused: number };
}

const STATUSES: ReadonlySet<string> = new Set(["bound", "updated", "unchanged", "refused"]);

/**
 * Accept a 200 only when every submitted item has exactly one result, in order, and a
 * refused item carries a code. Anything else throws `response_invalid`: a result list
 * that does not account for every item is never read as bound.
 */
export function parseBindingSubmit(submitted: number, status: number, body: unknown): BindingSubmitResult {
  const path = "/agents/bindings";
  if (!isRecord(body) || !Array.isArray(body.results) || !isRecord(body.counts) || body.results.length !== submitted) {
    throw responseInvalid("POST", path, status, body);
  }
  body.results.forEach((r, i) => {
    if (!isRecord(r) || r.index !== i || typeof r.status !== "string" || !STATUSES.has(r.status)) throw responseInvalid("POST", path, status, body);
    if (r.status === "refused" && typeof r.code !== "string") throw responseInvalid("POST", path, status, body);
    if (r.status !== "refused" && (typeof r.registry_uuaid !== "string" || typeof r.pillar_uuaid !== "string")) throw responseInvalid("POST", path, status, body);
  });
  return body as unknown as BindingSubmitResult;
}
