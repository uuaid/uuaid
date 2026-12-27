import { describe, expect, it } from "vitest";
import {
  AUTH_AUD_MISMATCH_FIX,
  AUTH_V1_REFUSAL_CODES,
  UuaidError,
  type AuthVerifyInput,
} from "../src/index";
import { client, headersOf, mockFetch, parityVectors, vector } from "./helpers";

/**
 * auth.v1 relying-party helpers. CONTROL: the API's success reads as success. MUTANT: a
 * refusal, a malformed body, or a success for anything but the assertion sent must never
 * read as signed in.
 */

const AUD = vector.challenge.aud;
const BINDING = "b".repeat(43);
const CHALLENGE = {
  type: "uuaid.auth.v1", aud: AUD, nonce: vector.challenge.nonce, iat: vector.challenge.iat,
  expires_at: "2026-09-21T10:51:40.000Z", session_binding: BINDING, code: "990032",
};
const INPUT: AuthVerifyInput = { assertion: vector.assertion, signature: vector.signature, session_binding: BINDING };
const OK = { ok: true, uuaid: vector.assertion.uuaid, aud: AUD, verified_at: "2026-09-27T12:00:00.000Z", proof: "key-derived" };
const refusal = (code: string) => ({ ok: false, code, fix: `fix for ${code}` });

async function verifyThrows(response: { status?: number; body?: unknown; text?: string }, input = INPUT, opts = {}): Promise<UuaidError> {
  const { f } = mockFetch(response);
  const e = await client(f).authVerify(input, opts).then(
    (out) => { throw new Error(`expected a UuaidError, got ${JSON.stringify(out)}`); },
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(UuaidError);
  return e as UuaidError;
}

describe("authChallenge()", () => {
  it("CONTROL: POSTs {aud} without the partner key; 201 is {ok: true, challenge}", async () => {
    const { f, calls } = mockFetch({ status: 201, body: CHALLENGE });
    const out = await client(f).authChallenge(AUD);
    expect(out).toEqual({ ok: true, challenge: CHALLENGE });
    expect(calls[0].url).toBe("https://api.uuaid.org/auth/challenge");
    expect(calls[0].init.method).toBe("POST");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ aud: AUD });
    expect(headersOf(calls[0].init).authorization).toBeUndefined();
  });

  it("MUTANT: a refusal is returned as {ok: false, code, fix}", async () => {
    for (const [status, code] of [[400, "aud_not_origin"], [400, "aud_missing"], [429, "rate_limited"]] as const) {
      const { f } = mockFetch({ status, body: refusal(code) });
      expect(await client(f).authChallenge("http://rp.example")).toEqual(refusal(code));
    }
  });

  it("MUTANT: a 201 for another aud throws response_invalid", async () => {
    const { f } = mockFetch({ status: 201, body: { ...CHALLENGE, aud: "https://evil.example" } });
    await expect(client(f).authChallenge(AUD)).rejects.toMatchObject({ code: "response_invalid" });
  });

  it("MUTANT: a 201 without a session_binding, or non-JSON, throws response_invalid", async () => {
    const { session_binding: _drop, ...noBinding } = CHALLENGE;
    for (const response of [{ status: 201, body: noBinding }, { status: 201, text: "ok" }, { status: 200, body: CHALLENGE }]) {
      const { f } = mockFetch(response);
      await expect(client(f).authChallenge(AUD)).rejects.toMatchObject({ code: "response_invalid" });
    }
  });

  it("MUTANT: a 502 page throws api_unavailable, never a challenge", async () => {
    const { f } = mockFetch({ status: 502, text: "<html>Bad Gateway</html>" });
    await expect(client(f).authChallenge(AUD)).rejects.toMatchObject({ code: "api_unavailable" });
  });
});

describe("authVerify(): CONTROL", () => {
  it("POSTs exactly {assertion, signature, session_binding}; 200 ok is ok", async () => {
    const { f, calls } = mockFetch({ body: OK });
    const out = await client(f).authVerify(INPUT);
    expect(out).toEqual(OK);
    expect(calls[0].url).toBe("https://api.uuaid.org/auth/verify");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ assertion: INPUT.assertion, signature: INPUT.signature, session_binding: BINDING });
    expect(headersOf(calls[0].init).authorization).toBeUndefined();
  });

  it("with opts.aud equal to the answer's aud, ok stays ok", async () => {
    const { f } = mockFetch({ body: OK });
    expect(await client(f).authVerify(INPUT, { aud: AUD })).toMatchObject({ ok: true });
  });

  it("a registry-binding proof is ok", async () => {
    const { f } = mockFetch({ body: { ...OK, proof: "registry-binding" } });
    expect(await client(f).authVerify(INPUT)).toMatchObject({ ok: true, proof: "registry-binding" });
  });
});

describe("authVerify(): MUTANT — never signed in", () => {
  it.each([
    [401, "signature_invalid"], [401, "session_binding_mismatch"], [401, "challenge_expired"],
    [409, "nonce_consumed"], [400, "request_invalid"], [503, "registry_unavailable"],
  ])("HTTP %i %s is returned as the refusal", async (status, code) => {
    const { f } = mockFetch({ status, body: refusal(code) });
    const out = await client(f).authVerify(INPUT);
    expect(out).toEqual(refusal(code));
    expect(out.ok).toBe(false);
  });

  it("a 200 carrying a refusal body is a refusal", async () => {
    const { f } = mockFetch({ status: 200, body: refusal("nonce_consumed") });
    expect(await client(f).authVerify(INPUT)).toMatchObject({ ok: false, code: "nonce_consumed" });
  });

  it("a 200 with a non-JSON body throws", async () => {
    expect((await verifyThrows({ status: 200, text: "ok" })).code).toBe("response_invalid");
  });

  it("a 200 with an empty body throws", async () => {
    expect((await verifyThrows({ status: 200, text: "" })).code).toBe("response_invalid");
  });

  it("a 200 ok for another uuaid throws", async () => {
    expect((await verifyThrows({ body: { ...OK, uuaid: "uuaid:foundation:agent:ffffffff-ffff-4fff-8fff-ffffffffffff" } })).code).toBe("response_invalid");
  });

  it("a 200 ok for another aud than the assertion's throws", async () => {
    expect((await verifyThrows({ body: { ...OK, aud: "https://evil.example" } })).code).toBe("response_invalid");
  });

  it("a 200 whose ok is the string \"true\" throws", async () => {
    expect((await verifyThrows({ body: { ...OK, ok: "true" } })).code).toBe("response_invalid");
  });

  it("a 200 with an unknown proof throws", async () => {
    expect((await verifyThrows({ body: { ...OK, proof: "trusted" } })).code).toBe("response_invalid");
  });

  it("a 200 without verified_at throws", async () => {
    const { verified_at: _drop, ...noTime } = OK;
    expect((await verifyThrows({ body: noTime })).code).toBe("response_invalid");
  });

  it("a 201 ok (not the route's success status) throws", async () => {
    expect((await verifyThrows({ status: 201, body: OK })).code).toBe("response_invalid");
  });

  it("a 401 whose body says ok:true throws, never ok", async () => {
    expect((await verifyThrows({ status: 401, body: OK })).code).toBe("response_invalid");
  });

  it("a 500 page throws api_unavailable", async () => {
    expect((await verifyThrows({ status: 500, text: "Internal Server Error" })).code).toBe("api_unavailable");
  });

  it("with opts.aud set to your origin, an ok for another origin is aud_mismatch", async () => {
    const { f } = mockFetch({ body: OK });
    const out = await client(f).authVerify(INPUT, { aud: "https://rp-other.example" });
    expect(out).toEqual({ ok: false, code: "aud_mismatch", fix: AUTH_AUD_MISMATCH_FIX });
  });
});

describe("parity with @uuaid/pillar-client (the one refusal table)", () => {
  it("AUTH_V1_REFUSAL_CODES is exactly AUTH_V1_REFUSALS' codes", () => {
    expect([...AUTH_V1_REFUSAL_CODES].sort()).toEqual([...parityVectors.authV1RefusalCodes].sort());
  });

  it("the SDK's aud_mismatch fix is the table's line", () => {
    expect(AUTH_AUD_MISMATCH_FIX).toBe(parityVectors.authAudMismatchFix);
  });
});
