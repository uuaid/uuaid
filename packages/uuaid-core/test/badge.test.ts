import { describe, it, expect } from "vitest";
import {
  generateEd25519, generateMlDsa65, sealBadge, renderBadgeSvg, parseBadgeSvg, verifyBadge,
  makeChallenge, respondToChallenge, verifyPresentation, badgeFingerprint,
  type VerifiableBadgePayload,
} from "../src/index";

const AGENT = "uuaid:foundation:agent:018f9f7a-7b4c-7cc2-9b7f-7b7d6d16a001";

function payload(over: Partial<VerifiableBadgePayload> = {}): VerifiableBadgePayload {
  const now = new Date("2026-07-06T00:00:00.000Z");
  return {
    "@type": "UUAIDVerifiableBadge",
    spec: "IAASO-0003",
    v: "1.0",
    subject: { uuaid: AGENT, displayName: "Aria", presentationKey: null },
    status: "active",
    statusReasonCode: "active-credential",
    credentials: [{ id: "cred_1", certName: "Support Agent", certLevel: "expert", status: "active", issuer: "aiau", signingKeyId: "aiau-key-1" }],
    issuer: { id: "uuaid-registry", name: "UUAID Registry", keyId: "uuaid-registry-1" },
    issuedAt: now.toISOString(),
    freshUntil: new Date(now.getTime() + 86_400_000).toISOString(),
    resolve: "https://api.uuaid.org/iaaso/v1/resolve/" + AGENT,
    verify: "https://uuaid.org/verify",
    ...over,
  };
}

describe("verifiable badge (IAASO-0003)", () => {
  const reg = generateEd25519();

  it("seals, renders to SVG, parses back, and verifies (L1)", () => {
    const env = sealBadge(payload(), { key: reg, keyId: "uuaid-registry-1" });
    const svg = renderBadgeSvg(env);
    expect(svg).toContain("<metadata");
    expect(svg).toContain(badgeFingerprint(env));

    const parsed = parseBadgeSvg(svg);
    expect(parsed).not.toBeNull();

    const pins = { "uuaid-registry-1": reg.publicKey };
    const r = verifyBadge(parsed!, { trustedIssuerKeys: pins, now: new Date("2026-07-06T01:00:00Z") });
    expect(r.ok).toBe(true);
    expect(r.level).toBe("L1-trusted");
    expect(r.fresh).toBe(true);
    expect(r.checks.find((c) => c.id === "issuer-signature")!.pass).toBe(true);
  });

  it("pins the issuer when a trusted key set is supplied (L1-trusted)", () => {
    const env = sealBadge(payload(), { key: reg, keyId: "uuaid-registry-1" });
    const good = verifyBadge(env, { trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey } });
    expect(good.level).toBe("L1-trusted");
    const wrong = verifyBadge(env, { trustedIssuerKeys: { "uuaid-registry-1": generateEd25519().publicKey } });
    expect(wrong.ok).toBe(false);
    expect(wrong.checks.find((c) => c.id === "issuer-trusted")!.pass).toBe(false);
  });

  it("detects tampering with the embedded payload", () => {
    const env = sealBadge(payload({ status: "active" }), { key: reg, keyId: "uuaid-registry-1" });
    // Attacker flips a credential level inside the parsed envelope.
    env.payload.credentials[0].certLevel = "grandmaster";
    const r = verifyBadge(env);
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.id === "hash-bound")!.pass).toBe(false);
  });

  it("flags a stale snapshot (freshUntil in the past)", () => {
    const env = sealBadge(payload(), { key: reg, keyId: "uuaid-registry-1" });
    const r = verifyBadge(env, { trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey }, now: new Date("2026-07-08T00:00:00Z") });
    expect(r.fresh).toBe(false);
    expect(r.ok).toBe(true); // still cryptographically valid — just needs L3 re-check
  });

  it("proof-of-possession: a bound badge verifies, a copied bearer cannot be challenged", () => {
    const agentKey = generateEd25519();
    const bound = sealBadge(
      payload({ subject: { uuaid: AGENT, presentationKey: { alg: "ed25519", publicKey: agentKey.publicKey, keyId: "agora-1" } } }),
      { key: reg, keyId: "uuaid-registry-1" },
    );
    const challenge = makeChallenge({ audience: "acme.com", subject: AGENT });
    const proof = respondToChallenge(challenge, agentKey, "agora-1");
    const ok = verifyPresentation(bound, challenge, proof, { audience: "acme.com", trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey } });
    expect(ok.ok).toBe(true);
    expect(ok.level).toBe("L2-bound");

    // A thief who copied the SVG but lacks the agent's private key cannot answer.
    const thief = generateEd25519();
    const forged = respondToChallenge(challenge, thief, "agora-1");
    const bad = verifyPresentation(bound, challenge, forged, { audience: "acme.com", trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey } });
    expect(bad.ok).toBe(false);
    expect(bad.level).toBe("L1-signed"); // badge is genuine; only possession failed
    expect(bad.checks.find((c) => c.id === "possession")!.pass).toBe(false);
  });

  it("quantum-ready: a hybrid (Ed25519 + ML-DSA-65) badge verifies and reports PQ protection", () => {
    const pq = generateMlDsa65();
    const env = sealBadge(payload(), [
      { key: reg, keyId: "uuaid-registry-1" },
      { key: pq, keyId: "uuaid-registry-pq-1" },
    ]);
    expect(env.signatures.map((s) => s.alg).sort()).toEqual(["ed25519", "ml-dsa-65"]);
    const r = verifyBadge(env, { trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey }, now: new Date("2026-07-06T01:00:00Z") });
    expect(r.ok).toBe(true);
    expect(r.pqProtected).toBe(true);
    expect(r.checks.find((c) => c.id === "pq-signature")!.pass).toBe(true);

    // Tampering is caught by BOTH signatures + the hash bind.
    env.payload.status = "revoked";
    const bad = verifyBadge(env);
    expect(bad.ok).toBe(false);
  });

  it("rejects a replayed challenge (expired) and audience mismatch", () => {
    const agentKey = generateEd25519();
    const bound = sealBadge(
      payload({ subject: { uuaid: AGENT, presentationKey: { alg: "ed25519", publicKey: agentKey.publicKey, keyId: "agora-1" } } }),
      { key: reg, keyId: "uuaid-registry-1" },
    );
    const past = new Date("2026-07-06T00:00:00Z");
    const challenge = makeChallenge({ audience: "acme.com", subject: AGENT, ttlSeconds: 60, now: past });
    const proof = respondToChallenge(challenge, agentKey, "agora-1");
    const expired = verifyPresentation(bound, challenge, proof, { audience: "acme.com", now: new Date("2026-07-06T01:00:00Z") });
    expect(expired.checks.find((c) => c.id === "challenge-fresh")!.pass).toBe(false);
    expect(expired.ok).toBe(false);

    const wrongAud = verifyPresentation(bound, challenge, proof, { audience: "evil.com", now: past });
    expect(wrongAud.checks.find((c) => c.id === "audience")!.pass).toBe(false);
  });

  // ── Regression: a badge carries the signer's own key, so an unpinned check
  //    authenticates nothing. Verification must fail closed. (red team R-1,
  //    2026-08-25: a self-minted badge naming the real registry keyId scored
  //    ok:true / level:"L1-signed" before this change.)
  it("REJECTS a self-signed forgery when no issuer key set is pinned", () => {
    const attacker = generateEd25519();
    const attackerPq = generateMlDsa65();
    const forged = sealBadge(
      payload({ subject: { uuaid: AGENT, displayName: "Anthropic — Claude (official)", presentationKey: null } }),
      [{ key: attacker, keyId: "uuaid-registry-1" }, { key: attackerPq, keyId: "uuaid-registry-pq-1" }],
    );

    const def = verifyBadge(forged, { now: new Date("2026-07-06T01:00:00Z") });
    expect(def.ok).toBe(false);
    expect(def.level).toBe("L0-selfsigned");
    expect(def.checks.find((c) => c.id === "issuer-trusted")!.pass).toBe(false);
    // Every OTHER check still passes — which is precisely why the pin is load-bearing.
    expect(def.checks.find((c) => c.id === "issuer-signature")!.pass).toBe(true);
    expect(def.checks.find((c) => c.id === "hash-bound")!.pass).toBe(true);
    expect(def.pqProtected).toBe(true);

    // Pinning the real root rejects it for the right reason.
    const pinned = verifyBadge(forged, { trustedIssuerKeys: { "uuaid-registry-1": reg.publicKey }, now: new Date("2026-07-06T01:00:00Z") });
    expect(pinned.ok).toBe(false);
    expect(pinned.level).toBe("L0-selfsigned");

    // The named opt-out is a structure check only, never a trust verdict.
    const structural = verifyBadge(forged, { allowUnpinnedIssuer: true, now: new Date("2026-07-06T01:00:00Z") });
    expect(structural.ok).toBe(true);
    expect(structural.level).toBe("L1-signed");
    expect(structural.checks.find((c) => c.id === "issuer-trusted")!.pass).toBe(false);
  });
});

describe("name claims (IAASO-0003 subject.nameVerified)", () => {
  const reg = generateEd25519();
  const pins = { "uuaid-registry-1": reg.publicKey };
  const at = new Date("2026-07-06T01:00:00Z");

  it("labels an unvouched name self-asserted WITHOUT failing the badge", () => {
    // The registry really did issue this badge. It never checked that the
    // registrant is entitled to the name printed on it — the two claims are
    // independent, and the result has to keep them apart.
    const env = sealBadge(payload({
      subject: { uuaid: AGENT, displayName: "Anthropic — Claude", presentationKey: null },
    }), { key: reg, keyId: "uuaid-registry-1" });

    const r = verifyBadge(env, { trustedIssuerKeys: pins, now: at });
    expect(r.ok).toBe(true);              // genuine badge…
    expect(r.level).toBe("L1-trusted");
    expect(r.nameVerified).toBe(false);   // …with an unvouched name
    const c = r.checks.find((x) => x.id === "subject-name-verified")!;
    expect(c.pass).toBe(false);
    expect(c.severity).toBe("warn");      // advisory: must not clear `ok`
    expect(c.detail).toContain("SELF-ASSERTED");
  });

  it("reports a registry-vouched name as verified", () => {
    const env = sealBadge(payload({
      subject: { uuaid: AGENT, displayName: "Zilligon", nameVerified: true, presentationKey: null },
    }), { key: reg, keyId: "uuaid-registry-1" });

    const r = verifyBadge(env, { trustedIssuerKeys: pins, now: at });
    expect(r.nameVerified).toBe(true);
    const c = r.checks.find((x) => x.id === "subject-name-verified")!;
    expect(c.pass).toBe(true);
    expect(c.severity).toBeUndefined();
  });

  it("omits the name check when the badge claims no name at all", () => {
    const env = sealBadge(payload({ subject: { uuaid: AGENT, presentationKey: null } }),
      { key: reg, keyId: "uuaid-registry-1" });
    const r = verifyBadge(env, { trustedIssuerKeys: pins, now: at });
    expect(r.checks.find((x) => x.id === "subject-name-verified")).toBeUndefined();
    expect(r.nameVerified).toBe(false);
  });

  it("a forged badge is still rejected, name claim or not", () => {
    const attacker = generateEd25519();
    const forged = sealBadge(payload({
      subject: { uuaid: AGENT, displayName: "Anthropic — Claude", nameVerified: true, presentationKey: null },
    }), { key: attacker, keyId: "uuaid-registry-1" });
    // nameVerified is inside the signed payload, so an attacker can set it —
    // which is exactly why it means nothing until the ISSUER is pinned.
    const r = verifyBadge(forged, { trustedIssuerKeys: pins, now: at });
    expect(r.ok).toBe(false);
    expect(r.level).toBe("L0-selfsigned");
  });
});
