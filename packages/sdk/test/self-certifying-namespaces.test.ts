import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { keyDerivesUuaid, parseTrustResponse, pillarUuaidFromPublicKey, selfCertifyingUuaidFromPublicKey, UuaidError } from "../src/index";

// Exact carrier vectors pinned in pillar-client: carrier commit 57774cf2bb60a81b505c65619dd50277046e2fb2.
const vectors = JSON.parse(readFileSync(new URL("./vectors/self-certifying-namespaces.vectors.json", import.meta.url), "utf8")) as {
  publicKeyHex: string; cases: { uuaid: string; ok: boolean }[];
};

describe("self-certifying namespaces", () => {
  it("derives an explicit supported namespace and refuses every other one", () => {
    for (const namespace of ["foundation", "pillar", "agentnet"]) {
      expect(selfCertifyingUuaidFromPublicKey(vectors.publicKeyHex, namespace)).toBe(vectors.cases[0].uuaid.replace(":foundation:", `:${namespace}:`));
    }
    for (const namespace of ["registry", "zilligon", "iaaso", "", "Pillar", " pillar", "__proto__", "includes"]) {
      expect(selfCertifyingUuaidFromPublicKey(vectors.publicKeyHex, namespace)).toBeNull();
    }
    for (const namespace of [undefined, null, 0, 1, ["pillar"], new String("pillar"), { toString: () => "pillar" }]) {
      expect(selfCertifyingUuaidFromPublicKey(vectors.publicKeyHex, namespace as unknown as string)).toBeNull();
    }
  });

  // 0.3.0 contract (Uuaid-Codex S-1): one argument, always foundation, any other argument ignored.
  it("pillarUuaidFromPublicKey keeps the 0.3.0 contract: foundation, any second argument ignored", () => {
    const foundation = vectors.cases[0].uuaid;
    expect(pillarUuaidFromPublicKey(vectors.publicKeyHex)).toBe(foundation);
    for (const extra of [0, 1, "pillar", "agentnet", "zilligon", null, undefined, {}]) {
      expect((pillarUuaidFromPublicKey as (...args: unknown[]) => string | null)(vectors.publicKeyHex, extra)).toBe(foundation);
    }
  });

  it("pillarUuaidFromPublicKey as an Array#map callback gives foundation ids, as in 0.3.0", () => {
    const keys = [vectors.publicKeyHex, vectors.publicKeyHex, vectors.publicKeyHex];
    expect(keys.map(pillarUuaidFromPublicKey)).toEqual([vectors.cases[0].uuaid, vectors.cases[0].uuaid, vectors.cases[0].uuaid]);
  });

  it("validates a registry trust answer's separately named Pillar transport", () => {
    const registryUuaid = "uuaid:registry:agent:00000000-0000-0000-0000-000000000000";
    for (const { uuaid, ok } of vectors.cases) {
      const body = {
        uuaid: registryUuaid, as_of: "2026-10-24T00:00:00.000Z",
        identity: { kind: "registry", publicKey: vectors.publicKeyHex, pillarUuaid: uuaid, bindingStatus: "verified" },
        listing: { visibility: "unlisted" },
        summary: { credentialed: false, state: "key-proven", reasons: ["listing_unlisted"], badge_url: "https://api.uuaid.org/badge", policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 } },
      };
      if (ok) expect(parseTrustResponse(registryUuaid, 200, body).found).toBe(true);
      else expect(() => parseTrustResponse(registryUuaid, 200, body)).toThrow(UuaidError);
    }
  });

  for (const { uuaid, ok } of [...vectors.cases, { uuaid: vectors.cases[0].uuaid.replace(":foundation:", ":registry:"), ok: false }]) {
    it(`directory key proof ${uuaid}: ${ok}`, () => {
      expect(keyDerivesUuaid(vectors.publicKeyHex, uuaid)).toBe(ok);
    });
    it(`trust unlisted key proof ${uuaid}: ${ok}`, () => {
      const body = {
        uuaid, as_of: "2026-10-24T00:00:00.000Z",
        identity: { kind: "key-derived", publicKey: vectors.publicKeyHex, bindingStatus: "verified" },
        listing: { visibility: "unlisted" },
        summary: { credentialed: false, state: "key-proven", reasons: ["listing_unlisted"], badge_url: "https://api.uuaid.org/badge", policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 } },
      };
      if (ok) expect(parseTrustResponse(uuaid, 200, body).found).toBe(true);
      else expect(() => parseTrustResponse(uuaid, 200, body)).toThrow(UuaidError);
    });
  }
});
