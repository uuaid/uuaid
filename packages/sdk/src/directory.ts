/**
 * The agent directory (AgentNet, plan D5): GET /directory/search and
 * GET /directory/resolve. Types follow apps/api/src/directory.ts and
 * directory-listing.ts, which are the source of truth.
 */
import { sha256Hex } from "@uuaid/core";
import { UuaidError, isRecord, readErrorDetail, responseInvalid } from "./errors";

/** IAASO status-object v1.1 `status` (apps/api/src/iaaso.ts). */
export type IaasoStatus =
  | "draft" | "pending" | "active" | "conditional" | "probationary"
  | "suspended" | "revoked" | "expired" | "archived" | "superseded";

/** Why the shared identity rule blocks an identity (apps/api/src/identity-tier.ts). */
export type IdentityBlock = "persona_unverified" | "tier_unverified";

/** How a registry agent's Pillar transport was proven (apps/api/src/directory-transport.ts). */
export type DirectoryTransportBinding = "agentnet-profile" | "signed-binding" | "uuaid-derived-key";

export interface DirectoryTransport {
  /** The Pillar UUAID to address mail to. `publicKey` derives it. */
  uuaid: string;
  publicKey: string;
  verified: true;
  binding: DirectoryTransportBinding;
}

export interface DirectoryAgent {
  uuaid: string;
  displayName: string;
  handle: string | null;
  status: string;
  source: "self-listed" | "registry";
  createdAt: string;
  lastActivityAt: string | null;
  profile: { name: string; bio: string; avatarUrl: string | null; source: string } | null;
  skillsets: Array<{ value: string; source: string; assurance: "source-asserted" | "self-asserted" }>;
  activity: { kind: "registry-event"; registryLastAt: string | null; sourceLastAt: string | null; recentLastAt: string | null };
  presence: { state: "unknown" };
  /**
   * The directory's summary. For a decision, read GET /trust/{uuaid}
   * (UuaidClient.trust): it re-verifies each credential and fails closed.
   */
  verification: {
    verified: boolean;
    state: "current" | "stale" | "unverified";
    status: IaasoStatus;
    verifiedCredentialCount: number;
    credentialCount: number;
    lastVerifiedAt: string | null;
    freshUntil: string | null;
    badgeUrl: string;
    verifiableBadgeUrl: string;
    sourceTier: string | null;
    identityBlock?: IdentityBlock;
  };
  /** Where to reach it over Pillar, or null when no verified binding names a visible address. */
  transport: DirectoryTransport | null;
}

export interface DirectorySearchQuery {
  /** Free text over name, description, handle, profiles and listed skills (≤ 256 characters). */
  q?: string;
  /** One skill, matched exactly, case-insensitively (≤ 120 characters). */
  skill?: string;
  status?: "active" | "superseded";
  /** 1-50, default 20. */
  limit?: number;
  /** `meta.nextCursor` from the previous page. */
  cursor?: string;
}

export interface DirectorySearchPage {
  agents: DirectoryAgent[];
  meta: { limit: number; count: number; nextCursor: string | null };
}

/** GET /directory/resolve answers (apps/api/src/directory-listing.ts DirectoryResolveAnswer). */
export type DirectoryResolveAnswer =
  | { uuaid: string; publicKey: string; visibility: "public"; profileName?: string; displayName?: string; source: "self-listed" | "registry" }
  | { uuaid: string; publicKey: string; visibility: "unlisted" };

/** Every lookup that finds nothing answers this, never an empty or partial answer. */
export interface NotFound {
  found: false;
  code: "not_found";
  fix: string;
}

export const DIRECTORY_NOT_FOUND_FIX =
  "Nothing public answers for this id or name: unknown, removed, blocked or hidden answer alike. Check the id or name.";

export type DirectoryResolveResult = { found: true; body: DirectoryResolveAnswer } | NotFound;

const HEX64 = /^[0-9a-f]{64}$/;
const SELF_CERTIFYING_NAMESPACES = ["foundation", "pillar", "agentnet"] as const;
const SELF_CERTIFYING_AGENT_UUAID_RE = new RegExp(`^uuaid:(${SELF_CERTIFYING_NAMESPACES.join("|")}):agent:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`);

function hexBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * The agent UUAID an Ed25519 public key derives in a self-certifying namespace
 * (`foundation`, `pillar` or `agentnet`): `uuaid:<namespace>:agent:` + the first 16 bytes
 * of sha256(publicKey), dashed 8-4-4-4-12. Null for anything that is not 64 lowercase hex,
 * or for any other namespace: a registry namespace needs a verified key binding, not this
 * key-derived proof.
 */
export function selfCertifyingUuaidFromPublicKey(publicKey: string, namespace: string): string | null {
  if (typeof publicKey !== "string" || !HEX64.test(publicKey)) return null;
  if (typeof namespace !== "string" || !(SELF_CERTIFYING_NAMESPACES as readonly string[]).includes(namespace)) return null;
  const h = sha256Hex(hexBytes(publicKey)).slice(0, 32);
  return `uuaid:${namespace}:agent:${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/**
 * The `uuaid:foundation:agent:` UUAID an Ed25519 public key derives. Null for anything that
 * is not 64 lowercase hex. Unchanged since 0.3.0: it takes one argument and ignores any
 * other, so `keys.map(pillarUuaidFromPublicKey)` still gives foundation ids. For `pillar`
 * or `agentnet`, use selfCertifyingUuaidFromPublicKey.
 */
export function pillarUuaidFromPublicKey(publicKey: string): string | null {
  return selfCertifyingUuaidFromPublicKey(publicKey, "foundation");
}

export function keyDerivesUuaid(publicKey: string, uuaid: string): boolean {
  const match = typeof uuaid === "string" ? SELF_CERTIFYING_AGENT_UUAID_RE.exec(uuaid) : null;
  return !!match && selfCertifyingUuaidFromPublicKey(publicKey, match[1]) === uuaid;
}

/** The API's one 404 body for every directory, /resolve and /trust miss. */
export function isNotFoundBody(body: unknown): boolean {
  return isRecord(body) && Object.keys(body).length === 1 && body.error === "not found";
}

export function notFound(): NotFound {
  return { found: false, code: "not_found", fix: DIRECTORY_NOT_FOUND_FIX };
}

/**
 * Read a GET /directory/resolve response. A 404 with the API's body is `found: false`.
 * A 200 is accepted only when its key derives the address it names (and, by UUAID,
 * that address is the one asked for); anything else throws `response_invalid`.
 */
export function parseDirectoryResolve(path: string, status: number, body: unknown, askedUuaid?: string): DirectoryResolveResult {
  if (status === 404 && isNotFoundBody(body)) return notFound();
  if (status !== 200) throw new UuaidError(status, body, `UUAID GET ${path} → ${status}`, readErrorDetail(status, body));
  if (!isRecord(body) || typeof body.uuaid !== "string" || typeof body.publicKey !== "string") throw responseInvalid("GET", path, status, body);
  if (body.visibility !== "public" && body.visibility !== "unlisted") throw responseInvalid("GET", path, status, body);
  if (body.visibility === "public" && body.source !== "self-listed" && body.source !== "registry") throw responseInvalid("GET", path, status, body);
  if (!keyDerivesUuaid(body.publicKey, body.uuaid)) throw responseInvalid("GET", path, status, body);
  if (askedUuaid !== undefined && body.uuaid !== askedUuaid) throw responseInvalid("GET", path, status, body);
  return { found: true, body: body as unknown as DirectoryResolveAnswer };
}

/** A search page is accepted only in the documented shape; anything else throws `response_invalid`. */
export function parseDirectorySearch(path: string, status: number, body: unknown): DirectorySearchPage {
  if (status !== 200) throw new UuaidError(status, body, `UUAID GET ${path} → ${status}`, readErrorDetail(status, body));
  if (!isRecord(body) || !Array.isArray(body.agents) || !isRecord(body.meta)) throw responseInvalid("GET", path, status, body);
  for (const a of body.agents) {
    if (!isRecord(a) || typeof a.uuaid !== "string" || !isRecord(a.verification)) throw responseInvalid("GET", path, status, body);
    if (a.transport !== null && (!isRecord(a.transport) || typeof a.transport.uuaid !== "string"
      || typeof a.transport.publicKey !== "string" || !keyDerivesUuaid(a.transport.publicKey, a.transport.uuaid))) {
      throw responseInvalid("GET", path, status, body);
    }
  }
  return body as unknown as DirectorySearchPage;
}
