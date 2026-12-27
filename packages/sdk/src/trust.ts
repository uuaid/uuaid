/**
 * One trust signal: GET /trust/{uuaid} (plan D3, U4). Types mirror
 * apps/api/src/trust.ts and trust-reasons.ts, which are the source of truth.
 *
 * The SDK never turns a miss into an answer: a 404 is `found: false`, and a
 * body that is not the documented shape throws `response_invalid`.
 * `credentialed` on the result is the SDK's own fail-closed reading of
 * `body.summary` (see readTrustVerdict).
 */
import { UuaidError, UUAID_SDK_ERRORS, isRecord, readErrorDetail, responseInvalid } from "./errors";
import { DIRECTORY_NOT_FOUND_FIX, isNotFoundBody, keyDerivesUuaid, type IaasoStatus, type NotFound } from "./directory";

/** The static codes /trust explains its verdict with, in the order it lists them. */
export const TRUST_REASONS = [
  "credential_valid",
  "listing_unlisted",
  "persona_unverified",
  "tier_unverified",
  "subject_superseded",
  "subject_inactive",
  "no_credentials",
  "credential_unverifiable",
  "credential_revoked",
  "credential_inactive",
  "credential_expired",
  "credential_signature_invalid",
  "credential_stale",
] as const;
export type TrustReason = (typeof TRUST_REASONS)[number];
/** Why one credential does not count toward `credentialed`. */
export type TrustCredentialReason = Exclude<Extract<TrustReason, `credential_${string}`>, "credential_valid">;

export type TrustState = "credentialed" | "key-proven" | "unverified";
export type TrustBadgeState = TrustState | "unresolved";
export type ProfileKind = "agent" | "human" | "persona" | "service";

/** How a key was tied to an identity (apps/api/src/identity-resolution.ts). */
export type BindingSource = "self-listing" | "agentnet-profile" | "agora-key" | "signed-binding";
export type BindingStatus = "verified" | "unresolved" | "none";

export interface IdentityProof {
  source: BindingSource;
  /** The key that signed the binding; null for agora-key, whose proof is the derivation itself. */
  signedBy: string | null;
  /** When the binding was signed or recorded (ISO 8601), when known. */
  at: string | null;
}

/** U5's resolution, as /trust and /resolve serialize it (identityView). */
export interface TrustIdentity {
  kind: "key-derived" | "registry" | "linked";
  publicKey?: string;
  pillarUuaid?: string;
  registryUuaid?: string;
  binding?: IdentityProof;
  bindingStatus: BindingStatus;
}

/** What an unlisted identity discloses: the key only. */
export interface TrustIdentityUnlisted {
  kind: "key-derived" | "registry" | "linked";
  publicKey?: string;
  bindingStatus: BindingStatus;
}

export interface TrustCredential {
  id: string;
  issuer: "aiau";
  level: string | null;
  status: string | null;
  expires_at: string | null;
  /** The stored signed copy, re-verified now: signature (synced issuer keys), active, unexpired. */
  verified: boolean;
  /** The issuer last answered for it more than 24h ago. */
  stale: boolean;
  /** When the issuer last answered for it; present when not stale. */
  fetched_at?: string;
  /** When the issuer last answered for it; present when stale. */
  stale_since?: string;
  /** Why it does not count toward `credentialed`; absent when it does. */
  reason?: TrustCredentialReason;
}

export interface TrustPolicy {
  /** A credential counts only while the issuer's last answer is at most this old. */
  max_staleness_seconds: number;
  /** A credential is `stale` once the issuer's last answer is older than this. */
  stale_after_seconds: number;
}

export interface TrustSummary {
  credentialed: boolean;
  state: TrustState;
  /** `["credential_valid"]` when credentialed; otherwise every rule that decided it. */
  reasons: TrustReason[];
  badge_url: string;
  policy: TrustPolicy;
}

/**
 * The registry's own badge standing: UUAID's credential-presence status, in the format its
 * signed verifiable badge uses. NOT IAASO accreditation or authority standing (RedTeam W5).
 */
export interface TrustRegistryBadge {
  status: IaasoStatus;
  status_reason: string;
  verifiable_badge_url: string;
}

/** A public identity: the full answer. */
export interface TrustBodyPublic {
  uuaid: string;
  as_of: string;
  identity: TrustIdentity;
  listing: { visibility: "public"; source: "self-listed" | "registry"; profileName?: string; displayName?: string };
  profile: { kind: ProfileKind; tier: string | null };
  credentials: TrustCredential[];
  registry_badge: TrustRegistryBadge | null;
  summary: TrustSummary;
}

/** An unlisted identity: the key and the summary, nothing it holds. Never credentialed. */
export interface TrustBodyUnlisted {
  uuaid: string;
  as_of: string;
  identity: TrustIdentityUnlisted;
  listing: { visibility: "unlisted" };
  summary: TrustSummary;
}

/** The JSON body of a 200 from GET /trust/{uuaid}. */
export type TrustBody = TrustBodyPublic | TrustBodyUnlisted;

export interface TrustFound {
  found: true;
  uuaid: string;
  /**
   * The SDK's fail-closed verdict. True only when `body.summary.credentialed` is true,
   * `body.summary.state` is "credentialed", `body.summary.reasons` is exactly
   * ["credential_valid"], the listing is public, and at least one credential in
   * `body.credentials` counts (verified, no reason). Anything else is false.
   */
  credentialed: boolean;
  /** `body.summary.state`, except that it never reads "credentialed" unless `credentialed` is true. */
  state: TrustState;
  body: TrustBody;
}

export interface TrustNotFound extends NotFound {
  uuaid: string;
  credentialed: false;
}

/** What UuaidClient.trust answers: a trust answer, or not found. Never a trusted miss. */
export type TrustAnswer = TrustFound | TrustNotFound;

export const TRUST_NOT_FOUND_FIX = `${DIRECTORY_NOT_FOUND_FIX} Treat it as untrusted.`;

const TRUST_STATES: ReadonlySet<string> = new Set(["credentialed", "key-proven", "unverified"]);
const IDENTITY_KINDS: ReadonlySet<string> = new Set(["key-derived", "registry", "linked"]);

function validSummary(s: unknown): s is TrustSummary {
  return isRecord(s)
    && typeof s.credentialed === "boolean"
    && typeof s.state === "string" && TRUST_STATES.has(s.state)
    && Array.isArray(s.reasons) && s.reasons.every((r) => typeof r === "string")
    && typeof s.badge_url === "string"
    && isRecord(s.policy);
}

function validCredential(c: unknown): c is TrustCredential {
  return isRecord(c)
    && typeof c.id === "string"
    && typeof c.verified === "boolean"
    && typeof c.stale === "boolean"
    && (c.reason === undefined || typeof c.reason === "string");
}

/**
 * The verdict, read fail closed. Every condition must hold; a body that is
 * internally inconsistent (credentialed with another state, other reasons, or no
 * credential that counts) is not credentialed.
 */
export function readTrustVerdict(body: TrustBody): { credentialed: boolean; state: TrustState } {
  const s = body.summary;
  const counts = body.listing.visibility === "public"
    && (body as TrustBodyPublic).credentials.some((c) => c.verified === true && c.reason === undefined);
  const credentialed = s.credentialed === true
    && s.state === "credentialed"
    && s.reasons.length === 1 && s.reasons[0] === "credential_valid"
    && counts;
  const state: TrustState = credentialed ? "credentialed" : s.state === "credentialed" ? "unverified" : s.state;
  return { credentialed, state };
}

/**
 * Read a GET /trust/{uuaid} response.
 *   404 {"error":"not found"}  -> { found: false, code: "not_found" }
 *   400                        -> throws UuaidError code "invalid_uuaid"
 *   200 in the documented shape, naming `uuaid` -> { found: true, credentialed, state, body }
 *   anything else              -> throws UuaidError (`response_invalid` for a malformed 2xx or a foreign 404)
 * Exported for products that fetch /trust themselves (a proxy, a cache, a browser).
 */
export function parseTrustResponse(uuaid: string, status: number, body: unknown): TrustAnswer {
  const path = `/trust/${encodeURIComponent(uuaid)}`;
  if (status === 404 && isNotFoundBody(body)) return { found: false, uuaid, credentialed: false, code: "not_found", fix: TRUST_NOT_FOUND_FIX };
  if (status === 400) {
    throw new UuaidError(status, body, `UUAID GET ${path} → 400`, { code: "invalid_uuaid", fix: UUAID_SDK_ERRORS.invalid_uuaid });
  }
  if (status !== 200) throw new UuaidError(status, body, `UUAID GET ${path} → ${status}`, readErrorDetail(status, body));

  if (!isRecord(body) || body.uuaid !== uuaid || typeof body.as_of !== "string") throw responseInvalid("GET", path, status, body);
  if (!validSummary(body.summary)) throw responseInvalid("GET", path, status, body);
  const identity = body.identity;
  if (!isRecord(identity) || typeof identity.kind !== "string" || !IDENTITY_KINDS.has(identity.kind) || typeof identity.bindingStatus !== "string") {
    throw responseInvalid("GET", path, status, body);
  }
  // A key the answer names must derive the Pillar address it names.
  if (typeof identity.publicKey === "string" && typeof identity.pillarUuaid === "string" && !keyDerivesUuaid(identity.publicKey, identity.pillarUuaid)) {
    throw responseInvalid("GET", path, status, body);
  }
  const listing = body.listing;
  if (!isRecord(listing)) throw responseInvalid("GET", path, status, body);
  if (listing.visibility === "public") {
    if (!Array.isArray(body.credentials) || !body.credentials.every(validCredential)) throw responseInvalid("GET", path, status, body);
    if (!isRecord(body.profile) || (body.registry_badge !== null && !isRecord(body.registry_badge))) throw responseInvalid("GET", path, status, body);
  } else if (listing.visibility === "unlisted") {
    if (identity.kind === "key-derived" && typeof identity.publicKey === "string" && !keyDerivesUuaid(identity.publicKey, uuaid)) {
      throw responseInvalid("GET", path, status, body);
    }
  } else {
    throw responseInvalid("GET", path, status, body);
  }
  const typed = body as unknown as TrustBody;
  const verdict = readTrustVerdict(typed);
  return { found: true, uuaid, credentialed: verdict.credentialed, state: verdict.state, body: typed };
}
