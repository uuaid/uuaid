import { describe, it, expect } from "vitest";
import { canonicalize } from "@uuaid/core";
import { KEY_BIND_CTX, UuaidError, checkKeyBindChallenge } from "../src/index";
import { client, mockFetch } from "./helpers";

// G1 key bind (apps/api/src/agora-key-bind.ts). The SDK signs only a key-bind statement it
// rebuilt and checked itself, so a misbehaving server can never obtain the key's signature
// over anything else (RedTeam G2: no generic "sign this" call).

const AGENT = "uuaid:foundation:agent:01890000-0000-7000-8000-000000000001";
const KEY = "ab".repeat(32);
const NONCE = "cd".repeat(32);

function challengeFor(overrides: Record<string, unknown> = {}) {
  return {
    ctx: KEY_BIND_CTX, aud: "https://api.uuaid.org", agent_uuaid: AGENT, key_id: "k1",
    public_key: KEY, server_nonce: NONCE, exp: new Date(Date.now() + 120_000).toISOString(), ...overrides,
  };
}
const expected = { audience: "https://api.uuaid.org", agentUuaid: AGENT, keyId: "k1", publicKeyHex: KEY };

describe("checkKeyBindChallenge", () => {
  it("accepts exactly the key-bind statement for this request", () => {
    expect(checkKeyBindChallenge(challengeFor(), expected)).toEqual(challengeFor({ exp: expect.any(String) }));
  });

  it.each([
    ["an extra field", challengeFor({ note: "sign me too" })],
    ["a missing field", (({ exp: _exp, ...rest }) => rest)(challengeFor())],
    ["another ctx", challengeFor({ ctx: "uuaid-agora/entry/1" })],
    ["another audience", challengeFor({ aud: "https://evil.example" })],
    ["another agent", challengeFor({ agent_uuaid: AGENT.replace(/1$/, "2") })],
    ["another key_id", challengeFor({ key_id: "k2" })],
    ["another key", challengeFor({ public_key: "ef".repeat(32) })],
    ["a non-hex nonce", challengeFor({ server_nonce: "not-a-nonce" })],
    ["an expired exp", challengeFor({ exp: new Date(Date.now() - 1).toISOString() })],
    ["a long-lived exp", challengeFor({ exp: new Date(Date.now() + 86_400_000).toISOString() })],
    ["a non-string field", challengeFor({ exp: Date.now() + 60_000 })],
  ])("refuses %s", (_why, raw) => {
    expect(() => checkKeyBindChallenge(raw as Record<string, unknown>, expected)).toThrow(UuaidError);
  });
});

describe("UuaidClient.bindAgentNetKey", () => {
  it("challenges, signs the rebuilt message, and binds with the proof", async () => {
    const issued = challengeFor();
    const { f, calls } = mockFetch({ status: 201, body: { challenge: issued, message: "IGNORED BY THE SDK" } }, { status: 201, body: { key_id: "k1", agent_uuaid: AGENT } });
    const signed: string[] = [];
    const out = await client(f).bindAgentNetKey(AGENT, "k1", KEY, (msg) => { signed.push(new TextDecoder().decode(msg)); return "11".repeat(64); });
    expect(out).toEqual({ key_id: "k1", agent_uuaid: AGENT });
    expect(calls.map((c) => c.url)).toEqual(["https://api.uuaid.org/agentnet/keys/challenge", "https://api.uuaid.org/agentnet/keys"]);
    // The SDK signs its own reconstruction, never the server's `message` string.
    expect(signed).toEqual([`${KEY_BIND_CTX}\n${canonicalize(issued)}`]);
    expect(JSON.parse(String(calls[1].init.body))).toEqual({ agent_uuaid: AGENT, key_id: "k1", public_key: KEY, proof: { server_nonce: NONCE, signature: "11".repeat(64) } });
  });

  it("never calls the signer when the server's challenge is not a key-bind statement for this request", async () => {
    const { f, calls } = mockFetch({ status: 201, body: { challenge: challengeFor({ aud: "https://evil.example" }) } });
    let signerCalls = 0;
    await expect(client(f).bindAgentNetKey(AGENT, "k1", KEY, () => { signerCalls += 1; return "00".repeat(64); })).rejects.toThrow(/key-bind challenge refused/);
    expect(signerCalls).toBe(0);
    expect(calls).toHaveLength(1);
  });
});
