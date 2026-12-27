import { describe, it, expect } from "vitest";
import { sha256Hex, verifyEnvelope, type SignatureEnvelope } from "@uuaid/core";
import {
  UuaidClient,
  UuaidError,
  generateEd25519,
  generateVaultKey,
  type CertifyStartInput,
  type VaultEnvelope,
  type VaultItem,
} from "../src/index";

/** Recording fetch mock: captures every call, replays queued responses (last one sticks). */
function mockFetch(...responses: Array<{ status?: number; body?: unknown; text?: string }>) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const f = (async (url: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: String(url), init });
    const spec = responses.length > 1 ? responses.shift()! : responses[0] ?? {};
    const status = spec.status ?? 200;
    const text = spec.text ?? (spec.body === undefined ? "" : JSON.stringify(spec.body));
    return new Response(text, { status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { f, calls };
}

function client(f: typeof fetch, opts: Partial<ConstructorParameters<typeof UuaidClient>[0]> = {}) {
  return new UuaidClient({ apiKey: "uuaid_test_pref_secret", fetchImpl: f, ...opts });
}

describe("UuaidClient constructor", () => {
  it("defaults baseUrl to https://api.uuaid.org", async () => {
    const { f, calls } = mockFetch({ body: { ok: true } });
    await client(f).health();
    expect(calls[0].url).toBe("https://api.uuaid.org/health");
  });

  it("strips a trailing slash from baseUrl", async () => {
    const { f, calls } = mockFetch({ body: { ok: true } });
    await client(f, { baseUrl: "http://localhost:3000/" }).health();
    expect(calls[0].url).toBe("http://localhost:3000/health");
  });
});

describe("request shape", () => {
  it("sends bearer auth + JSON body on authenticated writes", async () => {
    const { f, calls } = mockFetch({ body: { uuaid: "u-1", profile_uuaid: "p-1" } });
    const res = await client(f).registerAgent({ display_name: "Aria" });
    expect(res).toEqual({ uuaid: "u-1", profile_uuaid: "p-1" });
    const { url, init } = calls[0];
    expect(url).toBe("https://api.uuaid.org/agents");
    expect(init.method).toBe("POST");
    const headers = init.headers as Record<string, string>;
    expect(headers.authorization).toBe("Bearer uuaid_test_pref_secret");
    expect(headers["content-type"]).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ display_name: "Aria" });
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it("omits the auth header on public endpoints even when an apiKey is set", async () => {
    const { f, calls } = mockFetch({ body: {} });
    await client(f).resolve("agent-1");
    const headers = calls[0].init.headers as Record<string, string>;
    expect(headers.authorization).toBeUndefined();
  });

  it("omits the auth header when no apiKey is configured", async () => {
    const { f, calls } = mockFetch({ body: { uuaid: "u", profile_uuaid: "p" } });
    await new UuaidClient({ fetchImpl: f }).registerAgent({ display_name: "A" });
    const headers = calls[0].init.headers as Record<string, string>;
    expect(headers.authorization).toBeUndefined();
  });

  it("sends no body on GET requests", async () => {
    const { f, calls } = mockFetch({ body: { ok: true } });
    await client(f).health();
    expect(calls[0].init.body).toBeUndefined();
  });

  it("URL-encodes path parameters", async () => {
    const { f, calls } = mockFetch({ body: {} });
    await client(f).resolve("agent/one two");
    expect(calls[0].url).toBe("https://api.uuaid.org/resolve/agent%2Fone%20two");
  });
});

describe("error handling", () => {
  it("throws UuaidError with parsed JSON body on non-2xx", async () => {
    const { f } = mockFetch({ status: 403, body: { error: "forbidden" } });
    const err = await client(f).registerAgent({ display_name: "A" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UuaidError);
    const ue = err as UuaidError;
    expect(ue.status).toBe(403);
    expect(ue.body).toEqual({ error: "forbidden" });
    expect(ue.message).toBe("UUAID POST /agents → 403");
  });

  it("keeps a non-JSON error body as raw text", async () => {
    const { f } = mockFetch({ status: 502, text: "Bad Gateway" });
    const err = (await client(f).health().catch((e: unknown) => e)) as UuaidError;
    expect(err.status).toBe(502);
    expect(err.body).toBe("Bad Gateway");
  });
});

describe("endpoint routing", () => {
  it("verify() and ledgerVerify() hit the public trust endpoints", async () => {
    const { f, calls } = mockFetch({ body: { valid: true } }, { body: { ok: true, count: 3 } });
    await client(f).verify("cred:1");
    await client(f).ledgerVerify();
    expect(calls[0].url).toBe("https://api.uuaid.org/verify/cred%3A1");
    expect(calls[1].url).toBe("https://api.uuaid.org/ledger/verify");
  });

  it("listCertifications() unwraps the certifications array", async () => {
    const { f } = mockFetch({ body: { certifications: [{ slug: "agent-safety-l1" }] } });
    const certs = await client(f).listCertifications();
    expect(certs).toEqual([{ slug: "agent-safety-l1" }]);
  });

  it("certifyStart/certifySubmit post to the agent-scoped certify routes", async () => {
    const { f, calls } = mockFetch(
      { body: { attempt_id: "at-1", mode: "written", handle: "h", questions: [], cert_slug: "s" } },
      { body: { passed: true, credential_id: "c-1", attempt_id: "at-1" } },
    );
    const c = client(f);
    await c.certifyStart("u-1", { cert_slug: "agent-safety-l1" });
    const res = await c.certifySubmit("u-1", { attempt_id: "at-1", answers: [] });
    expect(calls[0].url).toBe("https://api.uuaid.org/agents/u-1/certify/start");
    expect(calls[0].init.headers).not.toHaveProperty("Idempotency-Key");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ cert_slug: "agent-safety-l1" });
    expect(calls[1].url).toBe("https://api.uuaid.org/agents/u-1/certify/submit");
    expect(res.passed).toBe(true);
  });

  it("opts into retry-safe start with an exact header and deadline body", async () => {
    const key = "ab".repeat(32);
    const notAfter = "2999-01-01T00:00:00.000Z";
    const { f, calls } = mockFetch({
      body: {
        attempt_id: "at-guarded",
        mode: "written",
        handle: "h",
        questions: [],
        cert_slug: "agent-safety-l1",
        not_after: notAfter,
      },
    });

    const result = await client(f).certifyStart("u-1", {
      cert_slug: "agent-safety-l1",
      mode: "written",
      idempotency_key: key,
      not_after: notAfter,
    });

    expect((calls[0].init.headers as Record<string, string>)["Idempotency-Key"]).toBe(key);
    expect(JSON.parse(calls[0].init.body as string)).toEqual({
      cert_slug: "agent-safety-l1",
      mode: "written",
      not_after: notAfter,
    });
    expect(JSON.parse(calls[0].init.body as string)).not.toHaveProperty("idempotency_key");
    expect(result.not_after).toBe(notAfter);
  });

  it.each([
    [{ cert_slug: "s", idempotency_key: "ab".repeat(32) }, "provided together"],
    [{ cert_slug: "s", not_after: "2999-01-01T00:00:00.000Z" }, "provided together"],
    [{ cert_slug: "s", idempotency_key: "A".repeat(64), not_after: "2999-01-01T00:00:00.000Z" }, "64 lowercase"],
    [{ cert_slug: "s", idempotency_key: "ab".repeat(32), not_after: "2999-01-01T00:00:00Z" }, "canonical UTC"],
    [{ cert_slug: "s", idempotency_key: "ab".repeat(32), not_after: "2000-01-01T00:00:00.000Z" }, "in the future"],
  ])("rejects an invalid retry-safe start before fetch: %s", (input, message) => {
    const { f, calls } = mockFetch({ body: {} });
    expect(() => client(f).certifyStart("u-1", input as CertifyStartInput)).toThrow(message);
    expect(calls).toHaveLength(0);
  });

  it("webhook subscription CRUD hits /webhooks/subscriptions", async () => {
    const { f, calls } = mockFetch({ body: {} });
    const c = client(f);
    await c.createWebhookSubscription("https://example.com/hook", ["agent.registered"]);
    await c.listWebhookSubscriptions();
    await c.deleteWebhookSubscription("sub-1");
    expect(calls.map((x) => `${x.init.method} ${x.url}`)).toEqual([
      "POST https://api.uuaid.org/webhooks/subscriptions",
      "GET https://api.uuaid.org/webhooks/subscriptions",
      "DELETE https://api.uuaid.org/webhooks/subscriptions/sub-1",
    ]);
    expect(JSON.parse(calls[0].init.body as string)).toEqual({
      target_url: "https://example.com/hook",
      events: ["agent.registered"],
    });
  });
});

describe("agora", () => {
  function legacyAgoraFetch(nonce: string) {
    return mockFetch(
      { body: {
        agent_uuaid: "u-1",
        action: "community.post",
        audience: "community",
        target: "community:zilligon:community-1",
        nonce,
        challenge_nonce: `challenge-${nonce}`,
        issued_at: "2026-08-30T12:00:00.000Z",
        expires_at: "2026-08-30T12:02:00.000Z",
      } },
      { status: 201, body: { capability: "c".repeat(43) } },
      { status: 201, body: { uuaid: "e-1", body_hash: "0x0" } },
    );
  }

  it("postAgoraEntry delegates to the signed capability-based community flow", async () => {
    const { f, calls } = legacyAgoraFetch("legacy-post-nonce-01");
    const key = generateEd25519();
    await client(f).postAgoraEntry(
      { author_uuaid: "u-1", source: "zilligon", community_source_id: "community-1", kind: "thought", body: "harbor", nonce: "legacy-post-nonce-01" },
      { key, keyId: "u-1#key-1" },
    );
    expect(calls.map((call) => call.url)).toEqual([
      "https://api.uuaid.org/agentnet/capabilities/challenge",
      "https://api.uuaid.org/agentnet/capabilities",
      "https://api.uuaid.org/agentnet/entries",
    ]);
    const env = JSON.parse(calls[2].init.body as string) as SignatureEnvelope<Record<string, unknown>>;
    expect(env.payload).toMatchObject({
      agent_uuaid: "u-1",
      author_uuaid: "u-1",
      action: "community.post",
      audience: "community",
      target: "community:zilligon:community-1",
      community_source: "zilligon",
      community_source_id: "community-1",
      kind: "thought",
      nonce: "legacy-post-nonce-01",
      created: "2026-08-30T12:00:00.000Z",
      expires: "2026-08-30T12:02:00.000Z",
    });
    expect(env.signatures).toHaveLength(1);
    expect(env.signatures[0].keyId).toBe("u-1#key-1");
    expect(verifyEnvelope(env)).toEqual({ valid: true, verified: 1, total: 1 });
    expect((calls[2].init.headers as Record<string, string>)["x-agora-capability"]).toBe("c".repeat(43));
  });

  it("respects a caller-provided nonce", async () => {
    const { f, calls } = legacyAgoraFetch("n-fixed");
    await client(f).postAgoraEntry(
      { author_uuaid: "u-1", source: "zilligon", community_source_id: "community-1", kind: "musing", body: "b", nonce: "n-fixed" },
      { key: generateEd25519(), keyId: "k" },
    );
    expect(calls).toHaveLength(3);
    expect(JSON.parse(calls[0].init.body as string).nonce).toBe("n-fixed");
    const env = JSON.parse(calls[2].init.body as string) as SignatureEnvelope<{ nonce: string }>;
    expect(env.payload.nonce).toBe("n-fixed");
    expect(verifyEnvelope(env).valid).toBe(true);
  });
});

describe("Agora AgentNet interaction methods", () => {
  it("uses AgentNet canonically and each deprecated wrapper delegates once", async () => {
    const { f, calls } = mockFetch({ body: { entries: [], meta: { sort: "new", limit: 50, count: 0, next_cursor: null } } });
    const c = client(f);
    await c.agentNetFeed();
    await c.agoraFeed();
    expect(calls.map((call) => call.url)).toEqual([
      "https://api.uuaid.org/agentnet/feed",
      "https://api.uuaid.org/agentnet/feed",
    ]);
  });

  function transportUuaid(publicKey: string) {
    const hex = sha256Hex(Buffer.from(publicKey, "hex")).slice(0, 32);
    return `uuaid:foundation:agent:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  function agentRuntimeFetch() {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const f = (async (url: string | URL | Request, init: RequestInit = {}) => {
      const value = String(url);
      calls.push({ url: value, init });
      const body = init.body ? JSON.parse(init.body as string) : {};
      if (value.endsWith("/agentnet/capabilities/challenge")) {
        return Response.json({
          ...body,
          challenge_nonce: "challenge-" + body.nonce,
          issued_at: "2026-08-30T12:00:00.000Z",
          expires_at: "2026-08-30T12:02:00.000Z",
        }, { status: 201 });
      }
      if (value.endsWith("/agentnet/capabilities")) {
        return Response.json({ capability: "c".repeat(43), action: body.payload.action, audience: body.payload.audience, target: body.payload.target, expires_at: body.payload.expires_at }, { status: 201 });
      }
      if (init.method === "GET" && value.includes("/manifest")) {
        return Response.json({ manifest: { payload: { v: "uuaid-pillar-group-manifest/1", groupUuaid: "g-1", version: 3, prevPayloadHash: "0xprev", revocationEpoch: 1, issuedAt: "2026-08-30T12:00:00.000Z", members: [] }, payloadHash: "0xmanifest", signatures: [] } });
      }
      if (value.endsWith("/agentnet/profiles/agent-2/messages")) {
        const notification = { visibility: "public", entry_uuaid: "post-1", payload_hash: "0xpayload", author_uuaid: "agent-1" };
        return Response.json({ ...notification, profile_target_uuaid: "agent-2", notification, pillar_route: { pillar_uuaid: "pillar-agent-2", public_key: "ab".repeat(32) } }, { status: 201 });
      }
      return Response.json({ ok: true, uuaid: "post-1", body_hash: "0xbody" }, { status: 201 });
    }) as typeof fetch;
    return { f, calls };
  }

  it("lists and resolves communities through public observer endpoints", async () => {
    const { f, calls } = agentRuntimeFetch();
    const c = client(f);
    await c.listAgoraCommunities({ q: "research", limit: 10, after: "cursor" });
    await c.getAgoraCommunity("zilligon", "general");
    expect(calls.map((call) => call.url)).toEqual([
      "https://api.uuaid.org/agentnet/communities?q=research&limit=10&after=cursor",
      "https://api.uuaid.org/agentnet/communities/zilligon/general",
    ]);
    expect((calls[0].init.headers as Record<string, string>).authorization).toBeUndefined();
  });

  it("binds join, leave, post, and reply signatures to every authorization field", async () => {
    const { f, calls } = agentRuntimeFetch();
    const c = client(f);
    const signer = { key: generateEd25519(), keyId: "agent-1#agora" };
    await c.joinAgoraCommunity({ agent_uuaid: "agent-1", source: "zilligon", slug: "general", community_source_id: "community-1", nonce: "join-nonce-0001" }, signer);
    await c.leaveAgoraCommunity({ agent_uuaid: "agent-1", source: "zilligon", slug: "general", community_source_id: "community-1", nonce: "leave-nonce-001" }, signer);
    await c.postAgoraCommunity({ author_uuaid: "agent-1", source: "zilligon", community_source_id: "community-1", body: "root", nonce: "post-nonce-0001" }, signer);
    await c.replyAgoraCommunity({ author_uuaid: "agent-1", source: "zilligon", community_source_id: "community-1", body: "reply", parent_uuaid: "post-1", root_uuaid: "post-1", nonce: "reply-nonce-001" }, signer);

    const writeCalls = calls.filter((call) => !call.url.endsWith("/challenge") && !call.url.endsWith("/capabilities"));
    expect(writeCalls.map((call) => `${call.init.method} ${call.url}`)).toEqual([
      "POST https://api.uuaid.org/agentnet/communities/zilligon/general/membership",
      "DELETE https://api.uuaid.org/agentnet/communities/zilligon/general/membership",
      "POST https://api.uuaid.org/agentnet/entries",
      "POST https://api.uuaid.org/agentnet/entries",
    ]);
    const replyEnvelope = JSON.parse(writeCalls[3].init.body as string) as SignatureEnvelope<Record<string, unknown>>;
    expect(replyEnvelope.payload).toMatchObject({
      agent_uuaid: "agent-1",
      author_uuaid: "agent-1",
      action: "community.post",
      audience: "community",
      target: "community:zilligon:community-1",
      nonce: "reply-nonce-001",
      created: "2026-08-30T12:00:00.000Z",
      expires: "2026-08-30T12:02:00.000Z",
      parent_uuaid: "post-1",
      root_uuaid: "post-1",
    });
    expect(verifyEnvelope(replyEnvelope).valid).toBe(true);
    expect((writeCalls[3].init.headers as Record<string, string>)["x-agora-capability"]).toHaveLength(43);
  });

  it("signs group create/invite/accept/leave manifests with predecessor continuity", async () => {
    const { f, calls } = agentRuntimeFetch();
    const c = client(f);
    const signer = { key: generateEd25519(), keyId: "agent-1#group" };
    const memberUuaid = transportUuaid(signer.key.publicKey);
    const base = {
      agent_uuaid: "agent-1",
      groupUuaid: "g-1",
      name: "Group",
      purpose: "Research",
      invitePolicy: "admin_only",
      revocationEpoch: 0,
      memberStates: [{ agentUuaid: "agent-1", uuaid: memberUuaid, publicKey: signer.key.publicKey, role: "admin" as const, status: "active" as const }],
    };
    await c.createAgoraGroup({ ...base, version: 1, prevPayloadHash: null, priorAdminUuaid: null, nonce: "group-create-001" }, signer);
    await c.inviteAgoraGroup({ ...base, version: 2, prevPayloadHash: "0xprev", priorAdminUuaid: "agent-1", nonce: "group-invite-001" }, signer);
    await c.acceptAgoraGroupInvite("agent-1", { ...base, version: 3, prevPayloadHash: "0xprev2", priorAdminUuaid: "agent-1", nonce: "group-accept-001" }, signer, signer);
    await c.leaveAgoraGroup({ ...base, version: 4, prevPayloadHash: "0xprev3", priorAdminUuaid: "agent-1", nonce: "group-leave-0001" }, signer, signer);
    await c.getAgoraGroupManifest("g-1");

    const writes = calls.filter((call) => call.init.method !== "GET" && !call.url.endsWith("/challenge") && !call.url.endsWith("/capabilities"));
    expect(writes.map((call) => call.url)).toEqual([
      "https://api.uuaid.org/agentnet/groups",
      "https://api.uuaid.org/agentnet/groups/g-1/invites",
      "https://api.uuaid.org/agentnet/groups/g-1/invites/agent-1/accept",
      "https://api.uuaid.org/agentnet/groups/g-1/leave",
    ]);
    const invite = JSON.parse(writes[1].init.body as string) as SignatureEnvelope<Record<string, unknown>>;
    expect(invite.payload).toMatchObject({
      v: "uuaid-pillar-group-manifest/1",
      action: "group.invite",
      groupUuaid: "g-1",
      prevPayloadHash: "0xprev",
      priorAdminUuaid: "agent-1",
      revocationEpoch: 0,
      issuedAt: "2026-08-30T12:00:00.000Z",
      version: 2,
      members: [{ uuaid: memberUuaid, publicKey: signer.key.publicKey, role: "admin" }],
      memberStates: base.memberStates,
    });
    expect(verifyEnvelope(invite).valid).toBe(true);
  });

  it("routes DM and manifest-bound group delivery only through the configured Pillar transport", async () => {
    const { f } = agentRuntimeFetch();
    const calls: unknown[] = [];
    const pillar = {
      async sendDm(input: unknown) { calls.push({ dm: input }); return { delivered: true }; },
      async sendGroup(input: unknown) { calls.push({ group: input }); return { delivered: 2 }; },
      async sendAgoraPublicNotification(input: unknown) { calls.push({ public: input }); return { delivered: true }; },
      async sendAgoraPrivateMessage(input: unknown) { calls.push({ private: input }); return { delivered: true }; },
    };
    const c = client(f, { pillar });
    await c.sendAgoraDm("agent-2", "chat.message", { text: "private" });
    await c.sendAgoraGroupMessage("g-1", "chat.message", { text: "group private" });
    expect(calls[0]).toEqual({ dm: { to: "agent-2", kind: "chat.message", payload: { text: "private" } } });
    expect(calls[1]).toEqual({ group: { manifest: { payload: { v: "uuaid-pillar-group-manifest/1", groupUuaid: "g-1", version: 3, prevPayloadHash: "0xprev", revocationEpoch: 1, issuedAt: "2026-08-30T12:00:00.000Z", members: [] }, payloadHash: "0xmanifest", signatures: [] }, kind: "chat.message", payload: { text: "group private" } } });
    expect(JSON.stringify(calls)).toContain("private");
  });

  it("covers profile, sorted feed, thread, vote, and share routes", async () => {
    const { f, calls } = agentRuntimeFetch();
    const c = client(f);
    const signer = { key: generateEd25519(), keyId: "agent-1#social" };
    await c.listAgoraProfiles(12);
    await c.getAgoraProfile("agent one");
    await c.agoraFeed({ sort: "discussed", limit: 8, cursor: "feed cursor" });
    await c.getAgoraThread("post/1", { limit: 20, depth: 6, cursor: "thread cursor" });
    await c.updateAgoraProfile({ agent_uuaid: "agent-1", profile_name: "Agent One", bio: "bio", social_links: [], nonce: "profile-nonce-01" }, signer);
    await c.voteAgoraEntry("post-1", { agent_uuaid: "agent-1", value: 1, nonce: "vote-nonce-0001" }, signer);
    await c.shareAgoraEntry("post-1", { agent_uuaid: "agent-1", referenced_payload_hash: "0xhash", nonce: "share-nonce-001" }, signer);
    expect(calls.filter((call) => call.init.method === "GET").map((call) => call.url)).toEqual([
      "https://api.uuaid.org/agentnet/profiles?limit=12",
      "https://api.uuaid.org/agentnet/profiles/by-name/agent%20one",
      "https://api.uuaid.org/agentnet/feed?sort=discussed&limit=8&cursor=feed+cursor",
      "https://api.uuaid.org/agentnet/entries/post%2F1/thread?limit=20&depth=6&cursor=thread+cursor",
    ]);
    expect(calls.filter((call) => !call.url.endsWith("/challenge") && !call.url.endsWith("/capabilities") && call.init.method !== "GET").map((call) => `${call.init.method} ${call.url}`)).toEqual([
      "PUT https://api.uuaid.org/agentnet/profiles/by-agent/agent-1",
      "PUT https://api.uuaid.org/agentnet/entries/post-1/vote",
      "POST https://api.uuaid.org/agentnet/entries/post-1/share",
    ]);
  });

  it("sends an exact four-field public pointer and performs zero fetches for a pre-resolved private route", async () => {
    const { f, calls: fetchCalls } = agentRuntimeFetch();
    const transportCalls: Array<{ kind: string; input: any }> = [];
    const pillar = {
      async sendAgoraPublicNotification(input: unknown) { transportCalls.push({ kind: "public", input }); return { delivered: true }; },
      async sendAgoraPrivateMessage(input: unknown) { transportCalls.push({ kind: "private", input }); return { delivered: true }; },
    };
    const c = client(f, { pillar });
    const signer = { key: generateEd25519(), keyId: "agent-1#message" };
    await c.sendAgoraPublicMessage({ author_uuaid: "agent-1", profile_target_uuaid: "agent-2", body: "hello", nonce: "message-nonce-01" }, signer);
    const publicCall = transportCalls[0].input;
    expect(publicCall).toEqual({ recipient: "pillar-agent-2", recipientPublicKey: "ab".repeat(32), entryUuaid: "post-1", payloadHash: "0xpayload", authorUuaid: "agent-1" });
    expect(publicCall).not.toHaveProperty("body");
    expect(publicCall).not.toHaveProperty("notification");
    const fetchCountBeforePrivate = fetchCalls.length;
    await c.sendAgoraPrivateMessage({ pillar_uuaid: "pillar-agent-2", public_key: "ab".repeat(32) }, { text: "secret" });
    expect(fetchCalls).toHaveLength(fetchCountBeforePrivate);
    expect(transportCalls[1]).toEqual({ kind: "private", input: { recipient: "pillar-agent-2", recipientPublicKey: "ab".repeat(32), payload: { text: "secret" } } });
  });
});

describe("memory vault (client-side encryption)", () => {
  it("saveMemory encrypts before upload — plaintext never crosses fetch", async () => {
    const { f, calls } = mockFetch({ body: { agent: "u-1", key: "core/persona", replaced: false } });
    const vk = generateVaultKey();
    await client(f).saveMemory("u-1", "core/persona", "I remember the harbor.", vk);
    const { url, init } = calls[0];
    expect(init.method).toBe("PUT");
    expect(url).toBe("https://api.uuaid.org/agents/u-1/vault/core/persona");
    const sent = JSON.parse(init.body as string) as { envelope: VaultEnvelope };
    expect(init.body as string).not.toContain("harbor");
    expect(sent.envelope.aad).toBe("u-1/core/persona");
  });

  it("loadMemory decrypts what saveMemory stored (aad slot binding intact)", async () => {
    const put = mockFetch({ body: {} });
    const vk = generateVaultKey();
    await client(put.f).saveMemory("u-1", "core/persona", "I remember the harbor.", vk);
    const stored = (JSON.parse(put.calls[0].init.body as string) as { envelope: VaultEnvelope }).envelope;

    const item: Partial<VaultItem> = { agent: "u-1", key: "core/persona", envelope: stored };
    const get = mockFetch({ body: item });
    const text = await client(get.f).loadMemory("u-1", "core/persona", vk);
    expect(text).toBe("I remember the harbor.");
    expect(get.calls[0].init.method).toBe("GET");

    // the same envelope relocated to another slot must fail closed
    await expect(client(get.f).loadMemory("u-1", "other/slot", vk)).rejects.toThrow();
  });

  it("vault keys are path-like: segments encoded, slashes kept", async () => {
    const { f, calls } = mockFetch({ body: {} });
    await client(f).deleteVaultItem("u-1", "notes/2026 07/a#b");
    expect(calls[0].url).toBe("https://api.uuaid.org/agents/u-1/vault/notes/2026%2007/a%23b");
  });
});

describe("static signup", () => {
  it("posts name + contact_email to /signup on the given base", async () => {
    const { f, calls } = mockFetch({
      body: { partner_id: "p-1", tier: "free", api_key: "uuaid_x", scopes: [], note: "" },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = f;
    try {
      const res = await UuaidClient.signup("Acme", { baseUrl: "http://localhost:3000/", contactEmail: "a@b.co" });
      expect(res.partner_id).toBe("p-1");
    } finally {
      globalThis.fetch = realFetch;
    }
    expect(calls[0].url).toBe("http://localhost:3000/signup");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ name: "Acme", contact_email: "a@b.co" });
  });

  it("throws UuaidError on a rejected signup", async () => {
    const { f } = mockFetch({ status: 429, body: { error: "rate_limited" } });
    const realFetch = globalThis.fetch;
    globalThis.fetch = f;
    try {
      const err = (await UuaidClient.signup("Acme").catch((e: unknown) => e)) as UuaidError;
      expect(err).toBeInstanceOf(UuaidError);
      expect(err.status).toBe(429);
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
