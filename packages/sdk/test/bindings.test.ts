import { describe, expect, it } from "vitest";
import { BINDING_REFUSAL_CODES, UuaidError, type SignedIdentityBinding } from "../src/index";
import { client, headersOf, mockFetch, parityVectors, vector } from "./helpers";

/** POST /agents/bindings through the SDK. A result list that does not account for every item is never read as bound. */

const REGISTRY = "uuaid:foundation:agent:0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const ITEM: SignedIdentityBinding = {
  binding: {
    type: "uuaid.identity.binding.v1", aud: "https://api.uuaid.org", registry_uuaid: REGISTRY,
    pillar_uuaid: vector.assertion.uuaid, publicKey: vector.assertion.publicKey, issuedAt: "2026-09-27T12:00:00.000Z",
  },
  signature: "ab".repeat(64),
};
const BOUND = { index: 0, registry_uuaid: REGISTRY, pillar_uuaid: vector.assertion.uuaid, status: "bound" };

describe("submitBindings()", () => {
  it("CONTROL: POSTs {bindings} with the partner key; per-item results come back in order", async () => {
    const body = { results: [BOUND], counts: { bound: 1, updated: 0, unchanged: 0, refused: 0 } };
    const { f, calls } = mockFetch({ body });
    expect(await client(f).submitBindings([ITEM])).toEqual(body);
    expect(calls[0].url).toBe("https://api.uuaid.org/agents/bindings");
    expect(calls[0].init.method).toBe("POST");
    expect(headersOf(calls[0].init).authorization).toBe("Bearer uuaid_test_pref_secret");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ bindings: [ITEM] });
  });

  it("MUTANT: a refused item stays refused, with its code", async () => {
    const refused = { index: 0, registry_uuaid: REGISTRY, pillar_uuaid: vector.assertion.uuaid, status: "refused", code: "not_owner", message: "the registry agent is not owned by this partner" };
    const { f } = mockFetch({ body: { results: [refused], counts: { bound: 0, updated: 0, unchanged: 0, refused: 1 } } });
    const out = await client(f).submitBindings([ITEM]);
    expect(out.results[0]).toEqual(refused);
    expect(out.results[0].status).not.toBe("bound");
  });

  it("MUTANT: fewer results than items, results out of order, or a codeless refusal throws response_invalid", async () => {
    const counts = { bound: 1, updated: 0, unchanged: 0, refused: 0 };
    for (const body of [
      { results: [BOUND], counts },                                     // two items sent, one result
      { results: [{ ...BOUND, index: 1 }, { ...BOUND, index: 0 }], counts }, // out of order
      { results: [BOUND, { index: 1, status: "refused" }], counts },     // refusal without a code
      { results: [BOUND, { ...BOUND, index: 1, status: "trusted" }], counts },
    ]) {
      const { f } = mockFetch({ body });
      await expect(client(f).submitBindings([ITEM, ITEM])).rejects.toMatchObject({ code: "response_invalid" });
    }
  });

  it("a request the budget cannot cover throws budget_exhausted; a missing scope throws forbidden", async () => {
    const budget = mockFetch({ status: 429, body: { error: "budget_exhausted", message: "nothing was processed or charged" } });
    const e = (await client(budget.f).submitBindings([ITEM]).catch((err: unknown) => err)) as UuaidError;
    expect(e).toBeInstanceOf(UuaidError);
    expect(e.status).toBe(429);
    expect(e.code).toBe("budget_exhausted");
    expect(e.fix).toEqual(expect.any(String));

    const scope = mockFetch({ status: 403, body: { error: "missing scope: agents:write", has: [] } });
    await expect(client(scope.f).submitBindings([ITEM])).rejects.toMatchObject({ status: 403, code: "forbidden" });
  });

  it("BINDING_REFUSAL_CODES is exactly the API's BINDING_REFUSALS", () => {
    expect([...BINDING_REFUSAL_CODES].sort()).toEqual([...parityVectors.bindingRefusalCodes].sort());
  });
});

describe("UuaidError carries a stable code and a fix", () => {
  it("from the API's {code, fix}", async () => {
    const { f } = mockFetch({ status: 422, body: { code: "blob_too_large", fix: "Send at most 25 MB." } });
    await expect(client(f).health()).rejects.toMatchObject({ status: 422, code: "blob_too_large", fix: "Send at most 25 MB." });
  });
  it("from a snake_case error, else from the status", async () => {
    const snake = mockFetch({ status: 503, body: { error: "bindings_disabled", message: "paused" } });
    await expect(client(snake.f).health()).rejects.toMatchObject({ code: "bindings_disabled" });
    const sentence = mockFetch({ status: 401, body: { error: "invalid or revoked API key" } });
    await expect(client(sentence.f).me()).rejects.toMatchObject({ status: 401, code: "unauthorized" });
  });
});
