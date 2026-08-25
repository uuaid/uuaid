import { generateEd25519, generateMlDsa65, type Signer } from "@uuaid/core";
import { describe, expect, it } from "vitest";

import { createManifest, sealManifest, verifyManifest, MAX_MANIFEST_BYTES, MAX_PAYLOAD_DEPTH, MAX_SIGNATURES, PROVENANCE_SPEC } from "../src/manifest";

const SUBJECT = "uuaid:foundation:agent:018f9f7a-7b4c-7cc2-9b7f-7b7d6d16a001";
const HASH = "0x" + "ab".repeat(32);

function ed25519Signer(): Signer {
  return { key: generateEd25519(), keyId: "subject-key-1" };
}

function check(result: { checks: Array<{ id: string; pass: boolean }> }, id: string) {
  return result.checks.find((c) => c.id === id);
}

describe("manifest", () => {
  it("builds a normative manifest and omits absent optional fields", () => {
    const m = createManifest({ subject: SUBJECT, contentHash: HASH.toUpperCase(), createdAt: "2026-08-10T00:00:00.000Z" });
    expect(m).toEqual({
      spec: PROVENANCE_SPEC,
      subject: SUBJECT,
      content: { alg: "sha256", hash: HASH },
      created_at: "2026-08-10T00:00:00.000Z",
    });
    expect("generator" in m).toBe(false);
    expect("claims" in m).toBe(false);
  });

  it("rejects a malformed content hash and an unknown generator type", () => {
    expect(() => createManifest({ subject: SUBJECT, contentHash: "nope" })).toThrow(/sha256 hex/);
    expect(() =>
      createManifest({ subject: SUBJECT, contentHash: HASH, generator: { type: "wetware" as never } }),
    ).toThrow(/generator type/);
  });

  it("requires an Ed25519 signer (ML-DSA-65 is the optional PQ half)", () => {
    const m = createManifest({ subject: SUBJECT, contentHash: HASH });
    expect(() => sealManifest(m, [{ key: generateMlDsa65(), keyId: "pq-only" }])).toThrow(/Ed25519 signer is required/);
    expect(() => sealManifest(m, [])).toThrow(/at least one signer/);
  });

  it("verifies a sealed manifest to L1 against the expected hash", () => {
    const m = createManifest({
      subject: SUBJECT,
      contentHash: HASH,
      generator: { type: "ai-model", name: "aria", version: "3" },
      claims: ["ai-generated"],
    });
    const result = verifyManifest(sealManifest(m, [ed25519Signer()]), HASH);
    expect(result.ok).toBe(true);
    expect(result.level).toBe("L1-signed");
    expect(result.subject).toBe(SUBJECT);
    expect(result.pqProtected).toBe(false);
    expect(result.keys).toHaveLength(1);
    expect(result.keys[0].alg).toBe("ed25519");
    expect(result.keys[0].publicKeyB64u).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("drops to L0 when the manifest commits to different bytes", () => {
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    const result = verifyManifest(sealed, "0x" + "cd".repeat(32));
    expect(result.ok).toBe(false);
    expect(result.level).toBe("L0-wellformed");
    expect(check(result, "content-hash")?.pass).toBe(false);
    expect(check(result, "signature")?.pass).toBe(true);
  });

  it("fails the subject-format check on a non-UUAID subject", () => {
    const m = createManifest({ subject: "not-a-uuaid", contentHash: HASH });
    const result = verifyManifest(sealManifest(m, [ed25519Signer()]), HASH);
    expect(check(result, "subject-format")?.pass).toBe(false);
    expect(result.level).toBe("L0-wellformed");
  });

  it("returns invalid for junk, for a non-envelope, and for a schema violation", () => {
    expect(verifyManifest(undefined, HASH).level).toBe("invalid");
    expect(verifyManifest({ payload: {}, payloadHash: "0x0" }, HASH).level).toBe("invalid");

    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    const broken = JSON.parse(JSON.stringify(sealed));
    broken.payload.spec = "c2pa/1";
    const result = verifyManifest(broken, HASH);
    expect(result.level).toBe("invalid");
    expect(check(result, "manifest-schema")?.pass).toBe(false);
  });

  it("rejects an envelope whose signature omits the REQUIRED keyId", () => {
    // IAASO-0004 §4.1: "`keyId` is required, not optional — this is the exact shape
    // `@uuaid/core` produces and both reference verifiers demand; an envelope of any
    // other shape fails `manifest-parse` and is `invalid`." keyId is not an input to
    // the signature math, so nothing else in the pipeline notices its absence: only
    // the shape predicate can make the normative text true, and without this the spec
    // said REQUIRED while every verifier accepted the envelope at L1-signed.
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    expect(sealed.signatures[0].keyId).toBe("subject-key-1"); // sealEnvelope always emits it

    const missing = JSON.parse(JSON.stringify(sealed));
    delete missing.signatures[0].keyId;
    const result = verifyManifest(missing, HASH);
    expect(result.ok).toBe(false);
    expect(result.level).toBe("invalid");
    expect(check(result, "manifest-parse")?.pass).toBe(false);
    expect(result.checks.find((c) => c.id === "manifest-parse")?.detail).toMatch(/keyId/);

    // A non-string keyId is the same violation, not a coercion opportunity.
    const wrongType = JSON.parse(JSON.stringify(sealed));
    wrongType.signatures[0].keyId = 7;
    expect(verifyManifest(wrongType, HASH).level).toBe("invalid");
  });

  it("reports a hybrid Ed25519 + ML-DSA-65 seal as post-quantum protected", () => {
    const signers: Signer[] = [ed25519Signer(), { key: generateMlDsa65(), keyId: "subject-pq-1" }];
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), signers);
    const result = verifyManifest(sealed, HASH);
    expect(result.ok).toBe(true);
    expect(result.pqProtected).toBe(true);
    expect(check(result, "pq-signature")?.pass).toBe(true);
    expect(result.keys.map((k) => k.alg)).toEqual(["ed25519", "ml-dsa-65"]);
  });

  it("fails the signature check when the ML-DSA-65 half is swapped out", () => {
    const signers: Signer[] = [ed25519Signer(), { key: generateMlDsa65(), keyId: "subject-pq-1" }];
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), signers);
    const forged = JSON.parse(JSON.stringify(sealed));
    forged.signatures[1].publicKey = generateMlDsa65().publicKey;
    const result = verifyManifest(forged, HASH);
    expect(result.ok).toBe(false);
    expect(result.pqProtected).toBe(false);
    expect(check(result, "pq-signature")?.pass).toBe(false);
    expect(check(result, "signature")?.pass).toBe(false);
  });
});

describe("resource bounds on hostile input", () => {
  it("refuses an envelope with more signatures than the cap", () => {
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    const inflated = JSON.parse(JSON.stringify(sealed)) as typeof sealed;
    // Verification cost is O(|signatures| × |payload|): each signature re-canonicalizes
    // the payload, so an uncapped array is a CPU amplifier on a public verify route.
    inflated.signatures = Array.from({ length: MAX_SIGNATURES + 1 }, () => sealed.signatures[0]);
    const result = verifyManifest(inflated, HASH);
    expect(result.ok).toBe(false);
    expect(result.level).toBe("invalid");
    expect(check(result, "manifest-parse")?.pass).toBe(false);
  });

  it("verifies a signature list at the cap in linear, not quadratic, work", () => {
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    const atCap = JSON.parse(JSON.stringify(sealed)) as typeof sealed;
    atCap.signatures = Array.from({ length: MAX_SIGNATURES }, () => sealed.signatures[0]);
    const started = Date.now();
    expect(verifyManifest(atCap, HASH).ok).toBe(true);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it("never throws on a deeply nested payload (JCS canonicalization recurses)", () => {
    // ~10 KB on the wire — far inside MAX_MANIFEST_BYTES, so it is reachable both
    // as a sidecar body and as a manifest embedded in a PNG iTXt / JPEG APP11 slot.
    // Before the depth bound this blew the stack inside `contentHash`/`verifySignature`,
    // which is OUTSIDE the try/catch those helpers carry: verifyManifest threw a
    // RangeError, breaking its documented never-throws contract and surfacing on the
    // public route as a 500 echoing the internal message.
    const sealed = sealManifest(createManifest({ subject: SUBJECT, contentHash: HASH }), [ed25519Signer()]);
    for (const depth of [40, 1_000, 5_000, 50_000]) {
      const hostile = JSON.parse(JSON.stringify(sealed)) as typeof sealed & { payload: Record<string, unknown> };
      let nest: unknown = "leaf";
      for (let i = 0; i < depth; i++) nest = [nest];
      hostile.payload = { ...hostile.payload, extra: nest } as never;

      let result: ReturnType<typeof verifyManifest> | undefined;
      expect(() => { result = verifyManifest(hostile, HASH); }, `depth ${depth}`).not.toThrow();
      expect(result!.ok).toBe(false);
      expect(result!.level).toBe("invalid");
      expect(check(result!, "manifest-parse")?.pass).toBe(false);
    }

    // Reachability, on the real wire path: a 5,000-deep payload written as JSON
    // text (an attacker emits `[[[[…`, it never goes through JSON.stringify) is
    // well under the manifest cap and JSON.parse swallows it happily.
    const wire = JSON.stringify(sealed).replace(
      '"payload":{',
      `"payload":{"extra":${"[".repeat(5_000)}"leaf"${"]".repeat(5_000)},`,
    );
    expect(wire.length).toBeLessThan(MAX_MANIFEST_BYTES);
    expect(() => verifyManifest(JSON.parse(wire), HASH)).not.toThrow();

    // A payload nested right at the cap is still ordinary input: it must be
    // REJECTED, not crash — and one level shallower must still parse.
    const shallow = JSON.parse(JSON.stringify(sealed)) as typeof sealed & { payload: Record<string, unknown> };
    let ok: unknown = "leaf";
    for (let i = 0; i < MAX_PAYLOAD_DEPTH - 2; i++) ok = [ok];
    shallow.payload = { ...shallow.payload, extra: ok } as never;
    expect(check(verifyManifest(shallow, HASH), "manifest-parse")?.pass).toBe(true);
  });
});
