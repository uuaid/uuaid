import { describe, expect, it } from "vitest";
import {
  TRUST_REASONS,
  UuaidError,
  parseTrustResponse,
  type TrustBodyPublic,
  type TrustBodyUnlisted,
} from "../src/index";
import { client, headersOf, mockFetch, parityVectors, vector } from "./helpers";

/**
 * GET /trust/{uuaid} through the SDK. Every reading rule is a pair: CONTROL (the honest
 * answer reads as the API meant it) and MUTANT (one fact changes: the SDK must not report
 * a trusted answer, and a miss or a malformed body never becomes one).
 */

const REGISTRY = "uuaid:foundation:agent:0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const PILLAR = vector.assertion.uuaid; // derived from vector.assertion.publicKey
const PILLAR_KEY = vector.assertion.publicKey;
const BASE = "https://api.uuaid.org";

function credentialedBody(uuaid = REGISTRY): TrustBodyPublic {
  return {
    uuaid,
    as_of: "2026-09-27T12:00:00.000Z",
    identity: { kind: "registry", registryUuaid: uuaid, bindingStatus: "none" },
    listing: { visibility: "public", source: "registry", displayName: "Aria" },
    profile: { kind: "agent", tier: null },
    credentials: [{
      id: "cred-1", issuer: "aiau", level: "L1", status: "active", expires_at: null,
      verified: true, stale: false, fetched_at: "2026-09-27T11:00:00.000Z",
    }],
    registry_badge: { status: "active", status_reason: "active-credential", verifiable_badge_url: `${BASE}/badge/agent/x/verifiable.svg` },
    summary: {
      credentialed: true, state: "credentialed", reasons: ["credential_valid"],
      badge_url: `${BASE}/trust/${encodeURIComponent(uuaid)}/badge.svg`,
      policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 },
    },
  };
}

function unlistedBody(): TrustBodyUnlisted {
  return {
    uuaid: PILLAR,
    as_of: "2026-09-27T12:00:00.000Z",
    identity: { kind: "key-derived", publicKey: PILLAR_KEY, bindingStatus: "verified" },
    listing: { visibility: "unlisted" },
    summary: {
      credentialed: false, state: "key-proven", reasons: ["listing_unlisted"],
      badge_url: `${BASE}/trust/${encodeURIComponent(PILLAR)}/badge.svg`,
      policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 },
    },
  };
}

async function trustOf(response: { status?: number; body?: unknown; text?: string }, uuaid = REGISTRY) {
  const { f, calls } = mockFetch(response);
  const answer = await client(f).trust(uuaid);
  return { answer, calls };
}

async function trustError(response: { status?: number; body?: unknown; text?: string }, uuaid = REGISTRY): Promise<UuaidError> {
  const { f } = mockFetch(response);
  const e = await client(f).trust(uuaid).then(
    (answer) => { throw new Error(`expected a UuaidError, got an answer: ${JSON.stringify(answer)}`); },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(UuaidError);
  return e as UuaidError;
}

describe("trust(): the request", () => {
  it("GETs /trust/{uuaid}, encoded, without the partner key", async () => {
    const { calls } = await trustOf({ body: credentialedBody() });
    expect(calls[0].url).toBe(`${BASE}/trust/${encodeURIComponent(REGISTRY)}`);
    expect(calls[0].init.method).toBe("GET");
    expect(headersOf(calls[0].init).authorization).toBeUndefined();
  });

  it("trustBadgeUrl() names the unified badge on the configured base", () => {
    const { f } = mockFetch({});
    expect(client(f, { baseUrl: "http://localhost:3000/" }).trustBadgeUrl(REGISTRY))
      .toBe(`http://localhost:3000/trust/${encodeURIComponent(REGISTRY)}/badge.svg`);
  });
});

describe("trust(): CONTROL", () => {
  it("a credentialed answer reads credentialed, with the body as the API sent it", async () => {
    const body = credentialedBody();
    const { answer } = await trustOf({ body });
    expect(answer).toEqual({ found: true, uuaid: REGISTRY, credentialed: true, state: "credentialed", body });
    if (!answer.found) throw new Error("unreachable");
    expect(answer.body.as_of).toBe("2026-09-27T12:00:00.000Z");
    expect(answer.body.summary.reasons).toEqual(["credential_valid"]);
  });

  it("an unlisted key-derived answer reads key-proven, never credentialed", async () => {
    const { answer } = await trustOf({ body: unlistedBody() }, PILLAR);
    expect(answer).toMatchObject({ found: true, credentialed: false, state: "key-proven" });
  });

  it("per-credential provenance survives: stale, stale_since, reason", async () => {
    const body = credentialedBody();
    body.credentials = [{
      id: "cred-1", issuer: "aiau", level: "L1", status: "active", expires_at: null,
      verified: true, stale: true, stale_since: "2026-09-10T00:00:00.000Z", reason: "credential_stale",
    }];
    body.summary = { ...body.summary, credentialed: false, state: "unverified", reasons: ["credential_stale"] };
    const { answer } = await trustOf({ body });
    if (!answer.found || answer.body.listing.visibility !== "public") throw new Error("expected a public answer");
    const cred = (answer.body as TrustBodyPublic).credentials[0];
    expect(cred).toMatchObject({ stale: true, stale_since: "2026-09-10T00:00:00.000Z", reason: "credential_stale" });
    expect(cred.fetched_at).toBeUndefined();
    expect(answer).toMatchObject({ credentialed: false, state: "unverified" });
  });

  it("a key-derived public answer whose key derives its address is accepted", async () => {
    const body = credentialedBody(PILLAR);
    body.identity = { kind: "key-derived", publicKey: PILLAR_KEY, pillarUuaid: PILLAR, bindingStatus: "verified", binding: { source: "self-listing", signedBy: PILLAR_KEY, at: null } };
    const { answer } = await trustOf({ body }, PILLAR);
    expect(answer).toMatchObject({ found: true, credentialed: true });
  });
});

describe("trust(): MUTANT — a miss is never an answer", () => {
  it("404 {error: not found} is found:false with a code and a fix, and no summary", async () => {
    const { answer } = await trustOf({ status: 404, body: { error: "not found" } });
    expect(answer).toEqual({ found: false, uuaid: REGISTRY, credentialed: false, code: "not_found", fix: expect.any(String) });
    expect(answer).not.toHaveProperty("body");
    expect(answer).not.toHaveProperty("state");
  });

  it("a 404 that is not the API's body (a missing route, a wrong baseUrl) throws response_invalid", async () => {
    const e = await trustError({ status: 404, body: { message: "Route GET:/trust/x not found", error: "Not Found", statusCode: 404 } });
    expect(e.code).toBe("response_invalid");
    expect(e.fix).toEqual(expect.any(String));
  });

  it("a 200 with a non-JSON body throws response_invalid", async () => {
    const e = await trustError({ status: 200, text: "<html>credentialed</html>" });
    expect(e.code).toBe("response_invalid");
  });

  it("a 200 with an empty body throws response_invalid", async () => {
    expect((await trustError({ status: 200, text: "" })).code).toBe("response_invalid");
  });

  it("a 200 with a JSON array or a bare true throws response_invalid", async () => {
    expect((await trustError({ status: 200, body: [credentialedBody()] })).code).toBe("response_invalid");
    expect((await trustError({ status: 200, body: true })).code).toBe("response_invalid");
  });

  it("400 throws invalid_uuaid; 429 rate_limited; 503 api_unavailable", async () => {
    expect((await trustError({ status: 400, body: { error: "invalid uuaid" } }, "nope")).code).toBe("invalid_uuaid");
    expect((await trustError({ status: 429, body: { error: "rate limit" } })).code).toBe("rate_limited");
    expect((await trustError({ status: 503, text: "Service Unavailable" })).code).toBe("api_unavailable");
  });
});

describe("trust(): MUTANT — the verdict is read fail closed", () => {
  const cases: Array<[string, (b: TrustBodyPublic) => void]> = [
    ["summary.state is key-proven", (b) => { b.summary.state = "key-proven"; }],
    ["summary.state is unverified", (b) => { b.summary.state = "unverified"; }],
    ["reasons carry a blocking reason too", (b) => { b.summary.reasons = ["credential_valid", "persona_unverified"]; }],
    ["reasons are empty", (b) => { b.summary.reasons = []; }],
    ["no credential counts (the only one has a reason)", (b) => { b.credentials[0].reason = "credential_revoked"; }],
    ["no credential counts (the only one is unverified)", (b) => { b.credentials[0].verified = false; }],
    ["there are no credentials", (b) => { b.credentials = []; }],
  ];
  for (const [name, mutate] of cases) {
    it(`summary.credentialed true but ${name}: not credentialed`, async () => {
      const body = credentialedBody();
      mutate(body);
      const { answer } = await trustOf({ body });
      expect(answer.found).toBe(true);
      expect(answer.credentialed).toBe(false);
      if (answer.found) expect(answer.state).not.toBe("credentialed");
    });
  }

  it("summary.credentialed false with state credentialed: not credentialed, state unverified", async () => {
    const body = credentialedBody();
    body.summary.credentialed = false;
    const { answer } = await trustOf({ body });
    expect(answer).toMatchObject({ found: true, credentialed: false, state: "unverified" });
  });

  it("an unlisted answer that claims credentialed is not credentialed", async () => {
    const body = unlistedBody();
    body.summary = { ...body.summary, credentialed: true, state: "credentialed", reasons: ["credential_valid"] };
    const { answer } = await trustOf({ body }, PILLAR);
    expect(answer).toMatchObject({ found: true, credentialed: false, state: "unverified" });
  });
});

describe("trust(): MUTANT — a malformed or foreign body throws", () => {
  const cases: Array<[string, (b: Record<string, any>) => void]> = [
    ["names another UUAID", (b) => { b.uuaid = "uuaid:foundation:agent:ffffffff-ffff-4fff-8fff-ffffffffffff"; }],
    ["has no as_of", (b) => { delete b.as_of; }],
    ["has no summary", (b) => { delete b.summary; }],
    ["says credentialed as a string", (b) => { b.summary.credentialed = "true"; }],
    ["has an unknown state", (b) => { b.summary.state = "trusted"; }],
    ["has reasons that are not strings", (b) => { b.summary.reasons = [1]; }],
    ["has no identity", (b) => { delete b.identity; }],
    ["has an unresolved identity kind", (b) => { b.identity.kind = "unresolved"; }],
    ["names a key that does not derive its Pillar address", (b) => { b.identity = { kind: "linked", publicKey: PILLAR_KEY, pillarUuaid: REGISTRY, registryUuaid: REGISTRY, bindingStatus: "verified" }; }],
    ["has an unknown listing visibility", (b) => { b.listing.visibility = "removed"; }],
    ["is public with no credentials array", (b) => { delete b.credentials; }],
    ["has a credential whose verified is a string", (b) => { b.credentials[0].verified = "yes"; }],
  ];
  for (const [name, mutate] of cases) {
    it(`a 200 that ${name}`, async () => {
      const body = credentialedBody() as unknown as Record<string, any>;
      mutate(body);
      const e = await trustError({ body });
      expect(e.code).toBe("response_invalid");
    });
  }

  it("an unlisted key-derived answer whose key does not derive the UUAID throws", async () => {
    const body = unlistedBody();
    body.identity.publicKey = "00".repeat(32);
    expect((await trustError({ body }, PILLAR)).code).toBe("response_invalid");
  });
});

describe("parseTrustResponse (for products that fetch /trust themselves)", () => {
  it("reads the same as trust()", () => {
    expect(parseTrustResponse(REGISTRY, 200, credentialedBody())).toMatchObject({ found: true, credentialed: true });
    expect(parseTrustResponse(REGISTRY, 404, { error: "not found" })).toMatchObject({ found: false, code: "not_found" });
    expect(() => parseTrustResponse(REGISTRY, 200, "credentialed")).toThrow(UuaidError);
  });
});

describe("parity with the API", () => {
  it("TRUST_REASONS is the API's list, in its order", () => {
    expect([...TRUST_REASONS]).toEqual([...parityVectors.trustReasons]);
  });
});
