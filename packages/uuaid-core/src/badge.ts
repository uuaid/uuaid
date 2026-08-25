/**
 * Verifiable Agent Badge (IAASO-0003) — reference implementation.
 *
 * A badge is a registry-signed, tamper-evident *presentation* of an agent's
 * identity + credentials, carried inside an SVG so the same artifact is both
 * human-visible (a shield) and machine-verifiable (its proof lives in
 * `<metadata id="uuaid-badge">`). Think "police badge / clearance card": the
 * authority (the UUAID registry) signs an attestation the bearer carries.
 *
 * Verification is layered (IAASO-0003 §4):
 *   L0 well-formed   — parses and carries the required fields
 *   L1 issuer-signed — registry Ed25519 signature + payload-hash bind (tamper-evident)
 *   L2 bound         — proof-of-possession: presenter signs a challenge with the
 *                      subject's own key (defeats copy/replay of a bearer badge)
 *   L3 live          — cross-checked against the live registry (catches revocation
 *                      or expiry that happened AFTER the snapshot was issued)
 *
 * This module is pure (no network, no server deps): the API uses it to issue,
 * the CLI and the drag-drop web verifier use it to verify. Payloads deliberately
 * avoid floating-point numbers so JCS canonicalization is reproducible anywhere
 * (a sorted-key JSON.stringify suffices, e.g. in the zero-dependency HTML verifier).
 */
import { randomBytes, bytesToHex } from "@noble/hashes/utils";
import { contentHash } from "./canonical";
import { signEd25519, verifyEd25519, sealEnvelope, verifyEnvelope, verifySignature, type Ed25519Keypair, type Signer } from "./signing";
import type { SignatureEnvelope } from "./envelope";

export const BADGE_SPEC = "IAASO-0003";
export const BADGE_VERSION = "1.0";
export const BADGE_METADATA_ID = "uuaid-badge";

/** The subject's own presentation key — proof-of-possession anchor for L2. */
export interface BadgePresentationKey {
  alg: "ed25519";
  publicKey: string; // hex (matches agora_profile_keys.public_key)
  keyId: string;
}

/** A credential the badge attests the subject holds, at issue time. */
export interface BadgeCredentialRef {
  id: string;
  certName?: string;
  certLevel?: string;
  status?: string;
  issuer: string;        // e.g. "aiau"
  issuedAt?: string;     // ISO 8601
  expiresAt?: string;    // ISO 8601
  signingKeyId?: string; // the issuer key that signed the underlying credential
}

/** The signed body of a Verifiable Badge (sealed into a SignatureEnvelope). */
export interface VerifiableBadgePayload {
  "@type": "UUAIDVerifiableBadge";
  spec: typeof BADGE_SPEC;
  v: typeof BADGE_VERSION;
  subject: {
    uuaid: string;
    displayName?: string;
    controller?: string;
    /**
     * Did the registry verify that this subject is entitled to the name and
     * controller above? Almost always `false`: registration is open, so both
     * fields are SELF-ASSERTED by whoever registered the agent. A valid issuer
     * signature proves the registry issued the badge — never that the name on
     * it belongs to the bearer. Absent is read as `false`.
     */
    nameVerified?: boolean;
    /** null => L1 "bearer" badge (tamper-evident but copyable, no L2 possible). */
    presentationKey: BadgePresentationKey | null;
  };
  status: string;            // IAASO status (active|pending|expired|revoked|…)
  statusReasonCode?: string;
  credentials: BadgeCredentialRef[];
  issuer: { id: string; name: string; keyId: string };
  issuedAt: string;          // ISO 8601
  freshUntil: string;        // ISO 8601 — snapshot validity; re-verify (L3) after this
  resolve: string;           // live subject-resolution URL (for L3)
  statusEndpoint?: string;
  verify?: string;           // human verifier page
}

export type VerifiableBadge = SignatureEnvelope<VerifiableBadgePayload>;

/** A relying-party challenge (IAASO-0003 §5) — the "show me it's really you". */
export interface BadgeChallenge {
  "@type": "UUAIDBadgeChallenge";
  nonce: string;       // hex, ≥16 bytes of entropy
  audience: string;    // who the proof is for (RP identifier / origin)
  subject?: string;    // optional: bind the challenge to a specific UUAID
  issuedAt: string;    // ISO 8601
  expiresAt: string;   // ISO 8601
}

/** The subject's signed answer to a challenge (proof-of-possession). */
export interface BadgePresentationProof {
  alg: "ed25519";
  publicKey: string;   // hex — MUST equal badge.subject.presentationKey.publicKey
  keyId: string;
  signature: string;   // hex, Ed25519 over JCS(challenge)
  created: string;     // ISO 8601
}

export interface BadgeCheck {
  id: string;
  pass: boolean;
  detail: string;
  /** `"warn"`: advisory — a failing warn check does NOT clear `ok`. Absent = error. */
  severity?: "error" | "warn";
}

// ── Issuance (registry side) ────────────────────────────────────────────────

/**
 * Seal a badge payload with the registry key(s). Pass a single signer for a
 * classical badge, or `[ed25519, mlDsa65]` for a QUANTUM-READY hybrid badge —
 * verifiable by classical tooling today, unforgeable by a future quantum
 * adversary. `signer.keyId` should match `payload.issuer.keyId`.
 */
export function sealBadge(payload: VerifiableBadgePayload, signer: Signer | Signer[]): VerifiableBadge {
  return sealEnvelope(payload, Array.isArray(signer) ? signer : [signer]);
}

/** Short, human-quotable fingerprint of a badge: first 16 hex of the payload hash. */
export function badgeFingerprint(env: VerifiableBadge): string {
  return env.payloadHash.replace(/^0x/, "").slice(0, 16);
}

// ── SVG container ────────────────────────────────────────────────────────────

const XML_ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" };
function xe(s: string): string { return s.replace(/[&<>"']/g, (c) => XML_ESC[c]); }

function shield(label: string, message: string, color: string): { svg: string; width: number } {
  const lw = 6 + label.length * 6.5;
  const mw = 10 + message.length * 6.5;
  const w = lw + mw;
  const svg = `<g transform="translate(0,0)">
<rect rx="3" width="${w}" height="20" fill="#555"/>
<rect rx="3" x="${lw}" width="${mw}" height="20" fill="${color}"/>
<rect rx="3" width="${w}" height="20" fill="url(#uuaid-s)"/>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${lw / 2}" y="14">${xe(label)}</text>
<text x="${lw + mw / 2}" y="14">${xe(message)}</text>
</g></g>`;
  return { svg, width: w };
}

function statusColor(status: string): string {
  if (status === "active") return "#2ea043";
  if (status === "revoked" || status === "expired" || status === "suspended") return "#d1242f";
  if (status === "pending" || status === "conditional" || status === "probationary") return "#bf8700";
  return "#9f9f9f";
}

function badgeMessage(p: VerifiableBadgePayload): string {
  if (p.status !== "active") return p.status;
  const lvl = p.credentials.find((c) => c.certLevel)?.certLevel;
  return lvl ? `certified ${lvl}` : p.credentials.length ? "certified" : "registered";
}

/**
 * Render a Verifiable Badge to an SVG that carries its own signed proof.
 * The proof envelope is embedded verbatim in `<metadata id="uuaid-badge">`;
 * the visible caption row shows the short UUAID + `⛓ fingerprint` so a human
 * can eyeball the identity while a verifier checks the cryptography.
 */
export function renderBadgeSvg(env: VerifiableBadge, opts: { caption?: boolean } = {}): string {
  const p = env.payload;
  const caption = opts.caption !== false;
  const { svg: top, width: shieldW } = shield("uuaid", badgeMessage(p), statusColor(p.status));
  const fp = badgeFingerprint(env);
  const shortId = p.subject.uuaid.replace(/^uuaid:/, "");
  const capText = `${shortId}  ·  ⛓ ${fp}`;
  const capW = 10 + capText.length * 6.1;
  const width = Math.max(shieldW, capText.length ? capW : shieldW);
  const height = caption ? 38 : 20;
  const metaJson = JSON.stringify(env);
  // XML comment cannot contain "--"; the JSON goes in <metadata> as CDATA-safe text.
  const meta = `<metadata id="${BADGE_METADATA_ID}" data-spec="${BADGE_SPEC}" data-version="${BADGE_VERSION}">${xe(metaJson)}</metadata>`;
  const captionRow = caption
    ? `<g transform="translate(0,24)"><text x="1" y="10" fill="#57606a" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="10">${xe(capText)}</text></g>`
    : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.ceil(width)}" height="${height}" role="img" aria-label="uuaid ${xe(p.status)}: ${xe(p.subject.uuaid)}" data-uuaid="${xe(p.subject.uuaid)}" data-fingerprint="${fp}">
<title>UUAID Verifiable Badge — ${xe(p.subject.uuaid)} (${xe(p.status)})</title>
<desc>IAASO-0003 verifiable badge. Fingerprint ${fp}. Verify at ${xe(p.verify ?? "https://uuaid.org/verify")}</desc>
${meta}
<linearGradient id="uuaid-s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
${top}
${captionRow}
</svg>`;
}

/** Extract the embedded badge envelope from an SVG (returns null if absent/invalid). */
export function parseBadgeSvg(svg: string): VerifiableBadge | null {
  const m = svg.match(/<metadata[^>]*id=["']uuaid-badge["'][^>]*>([\s\S]*?)<\/metadata>/i);
  if (!m) return null;
  const unescaped = m[1]
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  try {
    const env = JSON.parse(unescaped);
    if (env && env.payload && env.payload["@type"] === "UUAIDVerifiableBadge") return env as VerifiableBadge;
    return null;
  } catch {
    return null;
  }
}

// ── Verification (relying-party side) ─────────────────────────────────────────

export interface VerifyBadgeOptions {
  /** keyId → public-key hex (or a bare list of trusted public-key hexes). The
   * `issuer-trusted` check pins the badge to a known root. Fetch the live set
   * from `<registry>/.well-known/uuaid-registry.json`, or hard-code a pin. */
  trustedIssuerKeys?: Record<string, string> | string[];
  /**
   * Verify WITHOUT an issuer pin. A badge carries the signer's own public key,
   * so an unpinned check proves only that the envelope is internally consistent
   * — anybody can mint one with their own keypair and it passes every other
   * check. Verification therefore FAILS CLOSED by default when no
   * `trustedIssuerKeys` are supplied. Set this only for a deliberate
   * structure-only inspection (a conformance probe, a badge editor, an
   * air-gapped verifier that will pin out-of-band), and never to decide whether
   * to trust a presenter.
   */
  allowUnpinnedIssuer?: boolean;
  now?: Date;
}

export interface BadgeVerifyResult {
  ok: boolean;
  /**
   * `L0-wellformed`: parses and self-consistent, issuer deliberately not checked
   * (`allowUnpinnedIssuer`). `L0-selfsigned`: the issuer was checked and is NOT a
   * pinned root — a forgery reaches exactly here. `L1-trusted`: pinned.
   * `L1-signed` is retained for wire compatibility and is no longer produced: an
   * unpinned badge never earned an L1 label.
   */
  level: "invalid" | "L0-wellformed" | "L0-selfsigned" | "L1-signed" | "L1-trusted";
  fresh: boolean;
  /** True when a valid ML-DSA-65 (post-quantum) signature is present. */
  pqProtected: boolean;
  /**
   * Whether the registry vouched for the subject's NAME (not just the badge).
   * False on almost every badge — treat `displayName` / `controller` as
   * self-asserted labels, not as an identity, unless this is true.
   */
  nameVerified: boolean;
  checks: BadgeCheck[];
  payload?: VerifiableBadgePayload;
  fingerprint?: string;
}

function isTrusted(sig: { keyId: string; publicKey: string }, trusted: Record<string, string> | string[]): boolean {
  if (Array.isArray(trusted)) return trusted.map((k) => k.toLowerCase()).includes(sig.publicKey.toLowerCase());
  // Own-property lookup only: the key set is parsed JSON, so a badge naming its
  // key `constructor` or `__proto__` would otherwise reach Object.prototype and
  // throw on `.toLowerCase()` — a 500 in a verifier is a bad way to fail.
  const want = Object.prototype.hasOwnProperty.call(trusted, sig.keyId) ? trusted[sig.keyId] : undefined;
  return typeof want === "string" && want.toLowerCase() === sig.publicKey.toLowerCase();
}

/** Verify a badge offline: structure, tamper-binding, issuer signature, freshness. */
export function verifyBadge(env: VerifiableBadge, opts: VerifyBadgeOptions = {}): BadgeVerifyResult {
  const now = opts.now ?? new Date();
  const p = env.payload as VerifiableBadgePayload | undefined;
  const checks: BadgeCheck[] = [];

  const wellFormed = !!(p && p["@type"] === "UUAIDVerifiableBadge" && p.spec === BADGE_SPEC
    && p.subject?.uuaid && p.issuer?.keyId && p.issuedAt && p.freshUntil && Array.isArray(p.credentials)
    && Array.isArray(env.signatures) && env.signatures.length > 0);
  checks.push({ id: "well-formed", pass: wellFormed, detail: wellFormed ? "badge has the required IAASO-0003 fields" : "missing required fields or signatures" });
  if (!wellFormed || !p) return { ok: false, level: "invalid", fresh: false, pqProtected: false, nameVerified: false, checks };

  const hashOk = contentHash(p) === env.payloadHash;
  checks.push({ id: "hash-bound", pass: hashOk, detail: hashOk ? "payloadHash matches sha256(JCS(payload))" : "payloadHash does not match payload — tampered" });

  const envRes = verifyEnvelope(env);
  const sigOk = envRes.valid;
  checks.push({ id: "issuer-signature", pass: sigOk, detail: sigOk ? `${envRes.verified}/${envRes.total} registry signature(s) valid` : "registry signature invalid" });

  // Quantum-readiness. The PQ signature needs its OWN pin, for the same reason the
  // classical one does — and the failure here is quieter, because the badge can be
  // genuine. `verifyEnvelope` passes when every signature is valid over the payload,
  // so an attacker can APPEND their own ML-DSA signature to a real registry badge:
  // payload, payloadHash and the registry's classical signature are all untouched,
  // the badge still pins to L1-trusted, and the extra signature is perfectly valid —
  // over a payload the attacker did not write. Reporting that as quantum protection
  // would let anyone paint "quantum-safe" onto somebody else's badge.
  const pqSig = env.signatures.find((s) => s.alg === "ml-dsa-65");
  const pqSigValid = !!pqSig && verifySignature(p, pqSig);
  const pqTrusted = !!pqSig && !!opts.trustedIssuerKeys && isTrusted(pqSig, opts.trustedIssuerKeys);
  const pqProtected = pqSigValid && pqTrusted;
  if (pqSig) {
    checks.push({
      id: "pq-signature",
      pass: pqProtected,
      severity: pqSigValid && !pqTrusted ? "warn" : undefined,
      detail: pqProtected
        ? "ML-DSA-65 post-quantum signature valid, from a pinned registry key (hybrid)"
        : !pqSigValid
          ? "ML-DSA-65 signature present but INVALID"
          : opts.trustedIssuerKeys
            ? `ML-DSA-65 signature is valid but its key ${pqSig.keyId} is not pinned — anyone can append a valid signature to a genuine badge, so this proves nothing about the issuer`
            : "ML-DSA-65 signature present but unpinned (no trusted-key set supplied) — not quantum protection until the PQ key is pinned too",
    });
  }

  // Issuer pinning. A badge carries the signer's own `publicKey`, so a valid
  // `issuer-signature` says nothing about WHO signed it — only a pin does.
  // Absent a pin we fail closed rather than report a self-signed badge as
  // "issuer-signed"; `allowUnpinnedIssuer` is the explicit, named opt-out.
  const sig0 = env.signatures[0];
  let trustedPass: boolean | null = null;
  if (opts.trustedIssuerKeys) {
    trustedPass = isTrusted(sig0, opts.trustedIssuerKeys);
    checks.push({ id: "issuer-trusted", pass: trustedPass, detail: trustedPass ? `signed by pinned registry key ${sig0.keyId}` : `signer ${sig0.keyId} is not in the pinned trusted-key set — the badge signed itself` });
  } else if (!opts.allowUnpinnedIssuer) {
    trustedPass = false;
    checks.push({ id: "issuer-trusted", pass: false, detail: "no trusted-key set supplied — issuer UNVERIFIED. A badge carries its own signer key, so every other check passes for a badge anyone minted. Pass trustedIssuerKeys from <registry>/.well-known/uuaid-registry.json." });
  } else {
    checks.push({ id: "issuer-trusted", pass: false, detail: "issuer pinning explicitly skipped (allowUnpinnedIssuer) — structure-only check, NOT a trust decision" });
  }

  const fresh = new Date(p.freshUntil).getTime() >= now.getTime();
  checks.push({ id: "fresh", pass: fresh, detail: fresh ? `snapshot fresh until ${p.freshUntil}` : `snapshot stale since ${p.freshUntil} — re-verify live (L3)` });

  // Name claim. Issuer pinning answers "did the registry issue this?"; it does
  // not answer "is the name on it theirs?". Open registration means it usually
  // is not, so say so on every badge rather than letting a signed shield imply
  // a vetting that did not happen. Advisory, not a hard fail: the badge is
  // genuine, the NAME is merely unvouched.
  const nameVerified = p.subject.nameVerified === true;
  if (p.subject.displayName || p.subject.controller) {
    checks.push({
      id: "subject-name-verified",
      pass: nameVerified,
      severity: nameVerified ? undefined : "warn",
      detail: nameVerified
        ? "the registry verified the subject is entitled to this name/controller"
        : "display name and controller are SELF-ASSERTED by the registrant — the registry has not verified them. A signature says who ISSUED the badge, never whose name is on it.",
    });
  }

  const structurallyOk = hashOk && sigOk;
  // `L1-*` means "the registry issued this". A badge whose issuer we could not
  // pin has not earned an L1 label, whatever its self-signature says.
  // `L1-*` means "the registry issued this". Neither branch that skipped the pin has
  // established that, so neither may wear an L1 label — including the deliberate
  // opt-out, which previously returned the exact label the fail-closed default was
  // added to withhold.
  const level: BadgeVerifyResult["level"] = !structurallyOk
    ? "invalid"
    : trustedPass === true ? "L1-trusted"
    : trustedPass === false ? "L0-selfsigned"
    : "L0-wellformed";
  return {
    ok: structurallyOk && trustedPass !== false,
    level: structurallyOk ? level : "invalid",
    fresh,
    pqProtected,
    nameVerified,
    checks,
    payload: p,
    fingerprint: badgeFingerprint(env),
  };
}

// ── Presentation / proof-of-possession (IAASO-0003 §5) ───────────────────────

/** Relying-party: mint a fresh challenge for a badge presentation. */
export function makeChallenge(input: { audience: string; subject?: string; ttlSeconds?: number; now?: Date }): BadgeChallenge {
  const now = input.now ?? new Date();
  const ttl = input.ttlSeconds ?? 300;
  return {
    "@type": "UUAIDBadgeChallenge",
    nonce: bytesToHex(randomBytes(16)),
    audience: input.audience,
    ...(input.subject ? { subject: input.subject } : {}),
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + ttl * 1000).toISOString(),
  };
}

/** Agent side: sign a challenge with the subject's presentation key. */
export function respondToChallenge(challenge: BadgeChallenge, key: Ed25519Keypair, keyId: string): BadgePresentationProof {
  const sig = signEd25519(challenge, key, keyId);
  return { alg: "ed25519", publicKey: key.publicKey, keyId, signature: sig.signature, created: sig.created };
}

export interface PresentationVerifyResult {
  ok: boolean;
  level: "invalid" | "L1-signed" | "L2-bound";
  badge: BadgeVerifyResult;
  checks: BadgeCheck[];
}

/**
 * Relying-party: verify a full presentation — the badge AND a proof that the
 * presenter controls the subject's key (defeats a copied bearer badge).
 */
export function verifyPresentation(
  env: VerifiableBadge,
  challenge: BadgeChallenge,
  proof: BadgePresentationProof,
  opts: VerifyBadgeOptions & { audience?: string } = {},
): PresentationVerifyResult {
  const now = opts.now ?? new Date();
  const badge = verifyBadge(env, opts);
  const checks: BadgeCheck[] = [];
  const p = badge.payload;

  const pk = p?.subject.presentationKey ?? null;
  const bound = !!pk;
  checks.push({ id: "subject-bound", pass: bound, detail: bound ? "badge carries a subject presentation key" : "bearer badge — no subject key to prove possession of" });

  const chFresh = new Date(challenge.expiresAt).getTime() >= now.getTime() && challenge["@type"] === "UUAIDBadgeChallenge";
  checks.push({ id: "challenge-fresh", pass: chFresh, detail: chFresh ? "challenge unexpired" : "challenge expired or malformed" });

  const audOk = opts.audience === undefined || challenge.audience === opts.audience;
  checks.push({ id: "audience", pass: audOk, detail: audOk ? `audience=${challenge.audience}` : `audience mismatch (want ${opts.audience})` });

  const subjOk = !challenge.subject || challenge.subject === p?.subject.uuaid;
  checks.push({ id: "challenge-subject", pass: subjOk, detail: subjOk ? "challenge subject matches badge" : "challenge was minted for a different subject" });

  const keyMatch = !!pk && proof.publicKey.toLowerCase() === pk.publicKey.toLowerCase();
  checks.push({ id: "key-binding", pass: keyMatch, detail: keyMatch ? "proof key equals the badge's presentation key" : "proof key does not match the badge's presentation key" });

  const proofValid = keyMatch && verifyEd25519(challenge, { alg: "ed25519", keyId: proof.keyId, publicKey: proof.publicKey, signature: proof.signature, created: proof.created });
  checks.push({ id: "possession", pass: proofValid, detail: proofValid ? "presenter signed the challenge with the subject key" : "proof-of-possession signature invalid" });

  const all = [...badge.checks, ...checks];
  const l2 = badge.ok && bound && chFresh && audOk && subjOk && keyMatch && proofValid;
  return {
    ok: badge.ok && chFresh && audOk && subjOk && (bound ? proofValid : true),
    level: !badge.ok ? "invalid" : l2 ? "L2-bound" : "L1-signed",
    badge,
    checks: all,
  };
}
