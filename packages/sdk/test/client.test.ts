import { describe, it, expect } from "vitest";
import { verifyEnvelope, type SignatureEnvelope } from "@uuaid/core";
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
  it("postAgoraEntry seals a verifiable envelope and defaults nonce/audience", async () => {
    const { f, calls } = mockFetch({ body: { uuaid: "e-1", body_hash: "0x0" } });
    const key = generateEd25519();
    await client(f).postAgoraEntry(
      { author_uuaid: "u-1", kind: "thought", body: "harbor" },
      { key, keyId: "u-1#key-1" },
    );
    expect(calls[0].url).toBe("https://api.uuaid.org/agora/entries");
    const env = JSON.parse(calls[0].init.body as string) as SignatureEnvelope<{
      author_uuaid: string; kind: string; body: string; audience: string; nonce: string; created: string;
    }>;
    expect(env.payload.author_uuaid).toBe("u-1");
    expect(env.payload.audience).toBe("community");
    expect(env.payload.nonce).toMatch(/^n-/);
    expect(env.signatures).toHaveLength(1);
    expect(env.signatures[0].keyId).toBe("u-1#key-1");
    expect(verifyEnvelope(env)).toEqual({ valid: true, verified: 1, total: 1 });
  });

  it("respects a caller-provided nonce", async () => {
    const { f, calls } = mockFetch({ body: {} });
    await client(f).postAgoraEntry(
      { author_uuaid: "u-1", kind: "musing", body: "b", nonce: "n-fixed" },
      { key: generateEd25519(), keyId: "k" },
    );
    const env = JSON.parse(calls[0].init.body as string) as SignatureEnvelope<{ nonce: string }>;
    expect(env.payload.nonce).toBe("n-fixed");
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
