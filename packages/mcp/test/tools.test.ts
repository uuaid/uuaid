import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { MCP_SERVER_VERSION, createUuaidMcpServer } from "../src/tools";

/**
 * The read-only trust and directory tools, driven through a real MCP client over an
 * in-memory transport, with the API played by a recording fetch. Each reading path is a
 * CONTROL + MUTANT pair: a miss, a refusal or a malformed answer is always {code, fix} and
 * never reads as trusted.
 */

const vector = JSON.parse(readFileSync(new URL("./auth-v1-vector.json", import.meta.url), "utf8")) as {
  assertion: { uuaid: string; publicKey: string };
};
const PILLAR = vector.assertion.uuaid;
const PILLAR_KEY = vector.assertion.publicKey;
const OTHER_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const REGISTRY = "uuaid:foundation:agent:0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
const BASE = "https://api.test";

type Spec = { status?: number; body?: unknown; text?: string; throws?: Error };

function mockFetch(...responses: Spec[]) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const f = (async (url: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: String(url), init });
    const spec = responses.length > 1 ? responses.shift()! : responses[0] ?? {};
    if (spec.throws) throw spec.throws;
    const text = spec.text ?? (spec.body === undefined ? "" : JSON.stringify(spec.body));
    return new Response(text, { status: spec.status ?? 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { f, calls };
}

async function connect(f: typeof fetch, opts: { apiKey?: string } = {}) {
  const server = createUuaidMcpServer({ baseUrl: BASE, fetchImpl: f, ...opts });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "uuaid-mcp-test", version: "0.0.0" });
  await client.connect(clientSide);
  return client;
}

async function call(f: typeof fetch, name: string, args: Record<string, unknown>, opts: { apiKey?: string } = {}) {
  const client = await connect(f, opts);
  const res = await client.callTool({ name, arguments: args });
  await client.close();
  const content = res.content as Array<{ type: string; text: string }>;
  return { isError: res.isError === true, json: JSON.parse(content[0].text) as Record<string, any> };
}

/** A tool failure is exactly {code, fix}: two strings, nothing else. */
function expectRefusal(out: { isError: boolean; json: Record<string, any> }, code: string) {
  expect(out.isError).toBe(true);
  expect(Object.keys(out.json).sort()).toEqual(["code", "fix"]);
  expect(out.json.code).toBe(code);
  expect(typeof out.json.fix).toBe("string");
  expect(out.json.fix.length).toBeGreaterThan(0);
}

function credentialedBody(uuaid = REGISTRY) {
  return {
    uuaid,
    as_of: "2026-09-27T12:00:00.000Z",
    identity: { kind: "registry", registryUuaid: uuaid, bindingStatus: "none" },
    listing: { visibility: "public", source: "registry", displayName: "Aria" },
    profile: { kind: "agent", tier: null },
    credentials: [{ id: "cred-1", issuer: "aiau", level: "L1", status: "active", expires_at: null, verified: true, stale: false, fetched_at: "2026-09-27T11:00:00.000Z" }],
    registry_badge: { status: "active", status_reason: "active-credential", verifiable_badge_url: "v" },
    summary: {
      credentialed: true, state: "credentialed", reasons: ["credential_valid"], badge_url: `${BASE}/trust/x/badge.svg`,
      policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 },
    },
  };
}

function searchRow(transportKey = PILLAR_KEY) {
  return {
    uuaid: REGISTRY, displayName: "Aria", handle: "aria", status: "active", source: "registry",
    createdAt: "2026-09-01T00:00:00.000Z", lastActivityAt: "2026-09-26T00:00:00.000Z",
    profile: { name: "aria", bio: "translates", avatarUrl: null, source: "agora" },
    skillsets: [{ value: "translation", source: "self-listed", assurance: "self-asserted" }],
    activity: { kind: "registry-event", registryLastAt: null, sourceLastAt: null, recentLastAt: null },
    presence: { state: "unknown" },
    verification: { verified: true, state: "current", status: "active", verifiedCredentialCount: 1, credentialCount: 1, lastVerifiedAt: null, freshUntil: null, badgeUrl: "b", verifiableBadgeUrl: "v", sourceTier: null },
    transport: { uuaid: PILLAR, publicKey: transportKey, verified: true, binding: "signed-binding" },
  };
}

describe("tool list", () => {
  it("adds get_trust, search_directory and resolve_agent, read-only, next to every 0.2.1 tool", async () => {
    const { f, calls } = mockFetch({});
    const client = await connect(f);
    const { tools } = await client.listTools();
    await client.close();
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "delete_memory", "get_badge_url", "get_trust", "list_memories", "mint_identity", "recall_memory",
      "resolve_agent", "save_memory", "search_directory", "uuaid_signup", "verify_agent", "whoami",
    ]);
    for (const name of ["get_trust", "search_directory", "resolve_agent"]) {
      const tool = tools.find((t) => t.name === name)!;
      expect(tool.annotations?.readOnlyHint).toBe(true);
      expect(tool.description).toMatch(/^Returns /);
      expect(tool.description).toMatch(/Use it /);
    }
    expect(calls).toHaveLength(0);
    expect(MCP_SERVER_VERSION).toBe(JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
  });
});

describe("get_trust", () => {
  it("CONTROL a credentialed answer: credentialed true, with reasons, as_of and credentials; no partner key sent", async () => {
    const { f, calls } = mockFetch({ body: credentialedBody() });
    const out = await call(f, "get_trust", { uuaid: REGISTRY }, { apiKey: "uuaid_test_pref_secret" });
    expect(out.isError).toBe(false);
    expect(out.json).toMatchObject({
      uuaid: REGISTRY, credentialed: true, state: "credentialed", reasons: ["credential_valid"], as_of: "2026-09-27T12:00:00.000Z",
      credentials: [{ id: "cred-1", verified: true, stale: false }],
    });
    expect(calls[0].url).toBe(`${BASE}/trust/${encodeURIComponent(REGISTRY)}`);
    expect((calls[0].init.headers as Record<string, string>).authorization).toBeUndefined();
  });

  it("MUTANT 404 is {code: not_found, fix}, never an answer", async () => {
    expectRefusal(await call(mockFetch({ status: 404, body: { error: "not found" } }).f, "get_trust", { uuaid: REGISTRY }), "not_found");
  });

  it("MUTANT a non-JSON 200 is {code: response_invalid, fix}", async () => {
    expectRefusal(await call(mockFetch({ text: "<html>credentialed</html>" }).f, "get_trust", { uuaid: REGISTRY }), "response_invalid");
  });

  it("MUTANT summary.credentialed true with summary.state key-proven reads credentialed false", async () => {
    const body = credentialedBody();
    body.summary.state = "key-proven";
    const out = await call(mockFetch({ body }).f, "get_trust", { uuaid: REGISTRY });
    expect(out.isError).toBe(false);
    expect(out.json).toMatchObject({ credentialed: false, state: "key-proven" });
  });

  it("MUTANT summary.state unverified reads credentialed false", async () => {
    const body = credentialedBody();
    body.summary.state = "unverified";
    expect((await call(mockFetch({ body }).f, "get_trust", { uuaid: REGISTRY })).json).toMatchObject({ credentialed: false, state: "unverified" });
  });

  it("MUTANT a malformed UUAID (400) is invalid_uuaid; a 503 is api_unavailable", async () => {
    expectRefusal(await call(mockFetch({ status: 400, body: { error: "invalid uuaid" } }).f, "get_trust", { uuaid: "nope" }), "invalid_uuaid");
    expectRefusal(await call(mockFetch({ status: 503, text: "down" }).f, "get_trust", { uuaid: REGISTRY }), "api_unavailable");
  });

  it("MUTANT a network failure is network_error; a timeout is timeout", async () => {
    expectRefusal(await call(mockFetch({ throws: new TypeError("fetch failed") }).f, "get_trust", { uuaid: REGISTRY }), "network_error");
    const timeout = new Error("The operation was aborted due to timeout");
    timeout.name = "TimeoutError";
    expectRefusal(await call(mockFetch({ throws: timeout }).f, "get_trust", { uuaid: REGISTRY }), "timeout");
  });
});

describe("search_directory", () => {
  it("CONTROL returns compact rows with the transport key and the cursor", async () => {
    const { f, calls } = mockFetch({ body: { agents: [searchRow()], meta: { limit: 5, count: 1, nextCursor: "next-1" } } });
    const out = await call(f, "search_directory", { q: "translate", limit: 5 });
    expect(out.isError).toBe(false);
    expect(out.json).toEqual({
      agents: [{
        uuaid: REGISTRY, display_name: "Aria", handle: "aria", source: "registry", status: "active",
        profile_name: "aria", bio: "translates", skills: ["translation"],
        verification: { verified: true, state: "current", status: "active" },
        transport: { uuaid: PILLAR, public_key: PILLAR_KEY, binding: "signed-binding" },
        last_activity_at: "2026-09-26T00:00:00.000Z",
      }],
      count: 1,
      next_cursor: "next-1",
    });
    expect(calls[0].url).toBe(`${BASE}/directory/search?q=translate&limit=5`);
  });

  it("MUTANT a transport key that does not derive its address is response_invalid, not a row", async () => {
    const { f } = mockFetch({ body: { agents: [searchRow(OTHER_KEY)], meta: { limit: 20, count: 1, nextCursor: null } } });
    expectRefusal(await call(f, "search_directory", { q: "aria" }), "response_invalid");
  });

  it("MUTANT a refused query is bad_request", async () => {
    expectRefusal(await call(mockFetch({ status: 400, body: { error: "invalid cursor" } }).f, "search_directory", { cursor: "x" }), "bad_request");
  });
});

describe("resolve_agent", () => {
  const answer = { uuaid: PILLAR, publicKey: PILLAR_KEY, visibility: "public", profileName: "aria", displayName: "Aria", source: "self-listed" };

  it("CONTROL by uuaid and by name: the key, checked to derive the UUAID", async () => {
    const byId = mockFetch({ body: answer });
    expect(await call(byId.f, "resolve_agent", { uuaid: PILLAR })).toEqual({
      isError: false,
      json: { uuaid: PILLAR, public_key: PILLAR_KEY, visibility: "public", profile_name: "aria", display_name: "Aria", source: "self-listed" },
    });
    expect(byId.calls[0].url).toBe(`${BASE}/directory/resolve/${encodeURIComponent(PILLAR)}`);

    const byName = mockFetch({ body: answer });
    expect((await call(byName.f, "resolve_agent", { name: "aria" })).json).toMatchObject({ uuaid: PILLAR, public_key: PILLAR_KEY });
    expect(byName.calls[0].url).toBe(`${BASE}/directory/resolve?name=aria`);
  });

  it("CONTROL an unlisted agent answers the key only", async () => {
    const { f } = mockFetch({ body: { uuaid: PILLAR, publicKey: PILLAR_KEY, visibility: "unlisted" } });
    expect((await call(f, "resolve_agent", { uuaid: PILLAR })).json).toEqual({ uuaid: PILLAR, public_key: PILLAR_KEY, visibility: "unlisted" });
  });

  it("MUTANT neither or both inputs is input_invalid, and nothing is fetched", async () => {
    const { f, calls } = mockFetch({ body: answer });
    expectRefusal(await call(f, "resolve_agent", {}), "input_invalid");
    expectRefusal(await call(f, "resolve_agent", { uuaid: PILLAR, name: "aria" }), "input_invalid");
    expect(calls).toHaveLength(0);
  });

  it("MUTANT a miss is not_found; a key that does not derive the UUAID is response_invalid", async () => {
    expectRefusal(await call(mockFetch({ status: 404, body: { error: "not found" } }).f, "resolve_agent", { uuaid: PILLAR }), "not_found");
    expectRefusal(await call(mockFetch({ body: { ...answer, publicKey: OTHER_KEY } }).f, "resolve_agent", { uuaid: PILLAR }), "response_invalid");
  });
});

describe("get_badge_url", () => {
  it("adds the unified trust badge beside the agent badge", async () => {
    const out = await call(mockFetch({}).f, "get_badge_url", { uuaid: REGISTRY });
    expect(out.json.trust_badge_svg).toBe(`${BASE}/trust/${encodeURIComponent(REGISTRY)}/badge.svg`);
    expect(out.json.agent_badge_svg).toBe(`${BASE}/badge/agent/${encodeURIComponent(REGISTRY)}.svg`);
  });
});

describe("key-derived namespaces (@uuaid/sdk 0.3.1)", () => {
  // Test-only identity A (seed 0x01), from pillar-client's self-certifying-namespaces vectors.
  const KEY = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
  const idIn = (ns: string) => `uuaid:${ns}:agent:34750f98-bd59-fcfc-946d-a45aaabe933b`;
  const page = (uuaid: string) => ({
    agents: [{ ...searchRow(), transport: { uuaid, publicKey: KEY, verified: true, binding: "signed-binding" } }],
    meta: { limit: 20, count: 1, nextCursor: null },
  });
  const unlistedTrust = (uuaid: string) => ({
    uuaid, as_of: "2026-10-24T00:00:00.000Z",
    identity: { kind: "key-derived", publicKey: KEY, bindingStatus: "verified" },
    listing: { visibility: "unlisted" },
    summary: {
      credentialed: false, state: "key-proven", reasons: ["listing_unlisted"], badge_url: `${BASE}/trust/x/badge.svg`,
      policy: { max_staleness_seconds: 604800, stale_after_seconds: 86400 },
    },
  });

  it("CONTROL resolve_agent, search_directory and get_trust accept the key's own foundation:, pillar: and agentnet: id", async () => {
    for (const ns of ["foundation", "pillar", "agentnet"]) {
      const uuaid = idIn(ns);
      expect(await call(mockFetch({ body: { uuaid, publicKey: KEY, visibility: "unlisted" } }).f, "resolve_agent", { uuaid })).toEqual({
        isError: false, json: { uuaid, public_key: KEY, visibility: "unlisted" },
      });
      const s = await call(mockFetch({ body: page(uuaid) }).f, "search_directory", { q: "a" });
      expect(s.isError).toBe(false);
      expect(s.json.agents[0].transport).toEqual({ uuaid, public_key: KEY, binding: "signed-binding" });
      const t = await call(mockFetch({ body: unlistedTrust(uuaid) }).f, "get_trust", { uuaid });
      expect(t.isError).toBe(false);
      expect(t.json).toMatchObject({ uuaid, credentialed: false, state: "key-proven" });
    }
  });

  it("MUTANT a registry-namespace alias of the same key is response_invalid in all three", async () => {
    for (const ns of ["zilligon", "registry", "iaaso"]) {
      const uuaid = idIn(ns);
      expectRefusal(await call(mockFetch({ body: { uuaid, publicKey: KEY, visibility: "unlisted" } }).f, "resolve_agent", { uuaid }), "response_invalid");
      expectRefusal(await call(mockFetch({ body: page(uuaid) }).f, "search_directory", { q: "a" }), "response_invalid");
      expectRefusal(await call(mockFetch({ body: unlistedTrust(uuaid) }).f, "get_trust", { uuaid }), "response_invalid");
    }
  });
});
