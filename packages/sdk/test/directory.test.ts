import { describe, expect, it } from "vitest";
import { generateEd25519, pillarUuaidFromPublicKey, keyDerivesUuaid, UuaidError, type DirectoryAgent } from "../src/index";
import { client, headersOf, mockFetch, vector } from "./helpers";

/**
 * Directory search and resolve. CONTROL: the API's answers read as sent. MUTANT: a miss
 * is found:false, and a key that does not derive the address it is given for is never
 * handed back as that agent's key.
 */

const PILLAR = vector.assertion.uuaid;
const PILLAR_KEY = vector.assertion.publicKey;
const OTHER_KEY = generateEd25519().publicKey;

function agentRow(overrides: Partial<DirectoryAgent> = {}): DirectoryAgent {
  return {
    uuaid: "uuaid:foundation:agent:0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
    displayName: "Aria", handle: null, status: "active", source: "registry",
    createdAt: "2026-09-01T00:00:00.000Z", lastActivityAt: null,
    profile: null, skillsets: [{ value: "translation", source: "self-listed", assurance: "self-asserted" }],
    activity: { kind: "registry-event", registryLastAt: null, sourceLastAt: null, recentLastAt: null },
    presence: { state: "unknown" },
    verification: {
      verified: false, state: "unverified", status: "pending", verifiedCredentialCount: 0, credentialCount: 0,
      lastVerifiedAt: null, freshUntil: null, badgeUrl: "b", verifiableBadgeUrl: "v", sourceTier: null,
    },
    transport: { uuaid: PILLAR, publicKey: PILLAR_KEY, verified: true, binding: "signed-binding" },
    ...overrides,
  };
}

describe("pillarUuaidFromPublicKey", () => {
  it("reproduces the auth.v1 vector's key-derived UUAID", () => {
    expect(pillarUuaidFromPublicKey(PILLAR_KEY)).toBe(PILLAR);
    expect(keyDerivesUuaid(PILLAR_KEY, PILLAR)).toBe(true);
  });
  it("refuses anything that is not 64 lowercase hex, and another key", () => {
    expect(pillarUuaidFromPublicKey(PILLAR_KEY.toUpperCase())).toBeNull();
    expect(pillarUuaidFromPublicKey("ab")).toBeNull();
    expect(keyDerivesUuaid(OTHER_KEY, PILLAR)).toBe(false);
  });
});

describe("searchDirectory()", () => {
  it("CONTROL: GETs /directory/search with the query, no partner key, and returns the page", async () => {
    const page = { agents: [agentRow()], meta: { limit: 5, count: 1, nextCursor: null } };
    const { f, calls } = mockFetch({ body: page });
    const out = await client(f).searchDirectory({ q: "aria translate", skill: "translation", status: "active", limit: 5, cursor: "c1" });
    expect(out).toEqual(page);
    expect(calls[0].url).toBe("https://api.uuaid.org/directory/search?q=aria+translate&skill=translation&status=active&limit=5&cursor=c1");
    expect(headersOf(calls[0].init).authorization).toBeUndefined();
  });

  it("CONTROL: no query is a bare /directory/search, and transport null is fine", async () => {
    const { f, calls } = mockFetch({ body: { agents: [agentRow({ transport: null })], meta: { limit: 20, count: 1, nextCursor: null } } });
    await client(f).searchDirectory();
    expect(calls[0].url).toBe("https://api.uuaid.org/directory/search");
  });

  it("MUTANT: a transport whose key does not derive its address throws response_invalid", async () => {
    const bad = agentRow({ transport: { uuaid: PILLAR, publicKey: OTHER_KEY, verified: true, binding: "signed-binding" } });
    const { f } = mockFetch({ body: { agents: [bad], meta: { limit: 20, count: 1, nextCursor: null } } });
    await expect(client(f).searchDirectory()).rejects.toMatchObject({ code: "response_invalid" });
  });

  it("MUTANT: a non-JSON or shapeless 200 throws response_invalid", async () => {
    for (const response of [{ text: "<html></html>" }, { body: { agents: "none" } }, { body: [] }]) {
      const { f } = mockFetch(response);
      await expect(client(f).searchDirectory()).rejects.toMatchObject({ code: "response_invalid" });
    }
  });

  it("a refused query throws bad_request with the API's sentence in body", async () => {
    const { f } = mockFetch({ status: 400, body: { error: "invalid cursor" } });
    const e = (await client(f).searchDirectory({ cursor: "x" }).catch((err: unknown) => err)) as UuaidError;
    expect(e).toBeInstanceOf(UuaidError);
    expect(e.code).toBe("bad_request");
    expect(e.body).toEqual({ error: "invalid cursor" });
  });
});

describe("resolveDirectory() / resolveDirectoryName()", () => {
  const publicAnswer = { uuaid: PILLAR, publicKey: PILLAR_KEY, visibility: "public", profileName: "aria", source: "self-listed" };

  it("CONTROL: a public answer whose key derives the UUAID asked for is found", async () => {
    const { f, calls } = mockFetch({ body: publicAnswer });
    expect(await client(f).resolveDirectory(PILLAR)).toEqual({ found: true, body: publicAnswer });
    expect(calls[0].url).toBe(`https://api.uuaid.org/directory/resolve/${encodeURIComponent(PILLAR)}`);
    expect(headersOf(calls[0].init).authorization).toBeUndefined();
  });

  it("CONTROL: an unlisted answer is the key only", async () => {
    const unlisted = { uuaid: PILLAR, publicKey: PILLAR_KEY, visibility: "unlisted" };
    const { f } = mockFetch({ body: unlisted });
    expect(await client(f).resolveDirectory(PILLAR)).toEqual({ found: true, body: unlisted });
  });

  it("CONTROL: by name, encoded, a registry answer names its transport UUAID", async () => {
    const { f, calls } = mockFetch({ body: { ...publicAnswer, source: "registry" } });
    expect(await client(f).resolveDirectoryName("Aria Two")).toMatchObject({ found: true, body: { uuaid: PILLAR } });
    expect(calls[0].url).toBe("https://api.uuaid.org/directory/resolve?name=Aria+Two");
  });

  it("MUTANT: 404 {error: not found} is found:false with a code and a fix", async () => {
    const { f } = mockFetch({ status: 404, body: { error: "not found" } });
    expect(await client(f).resolveDirectory(PILLAR)).toEqual({ found: false, code: "not_found", fix: expect.any(String) });
    expect(await client(f).resolveDirectoryName("nobody")).toMatchObject({ found: false, code: "not_found" });
  });

  it("MUTANT: a key that does not derive the UUAID throws response_invalid", async () => {
    const { f } = mockFetch({ body: { ...publicAnswer, publicKey: OTHER_KEY } });
    await expect(client(f).resolveDirectory(PILLAR)).rejects.toMatchObject({ code: "response_invalid" });
  });

  it("MUTANT: an answer for another UUAID than the one asked throws response_invalid", async () => {
    const other = generateEd25519().publicKey;
    const { f } = mockFetch({ body: { ...publicAnswer, uuaid: pillarUuaidFromPublicKey(other), publicKey: other } });
    await expect(client(f).resolveDirectory(PILLAR)).rejects.toMatchObject({ code: "response_invalid" });
  });

  it("MUTANT: non-JSON, an unknown visibility, or a foreign 404 throws", async () => {
    for (const response of [
      { text: "<html>ok</html>" },
      { body: { ...publicAnswer, visibility: "removed" } },
      { status: 404, body: { message: "Route not found" } },
    ]) {
      const { f } = mockFetch(response);
      await expect(client(f).resolveDirectory(PILLAR)).rejects.toMatchObject({ code: "response_invalid" });
    }
  });
});
