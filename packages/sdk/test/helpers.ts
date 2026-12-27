import { readFileSync } from "node:fs";
import { UuaidClient } from "../src/index";

/** Recording fetch mock: captures every call, replays queued responses (last one sticks). */
export function mockFetch(...responses: Array<{ status?: number; body?: unknown; text?: string; contentType?: string }>) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const f = (async (url: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: String(url), init });
    const spec = responses.length > 1 ? responses.shift()! : responses[0] ?? {};
    const status = spec.status ?? 200;
    const text = spec.text ?? (spec.body === undefined ? "" : JSON.stringify(spec.body));
    return new Response(text, { status, headers: { "content-type": spec.contentType ?? "application/json" } });
  }) as typeof fetch;
  return { f, calls };
}

export function client(f: typeof fetch, opts: Partial<ConstructorParameters<typeof UuaidClient>[0]> = {}) {
  return new UuaidClient({ apiKey: "uuaid_test_pref_secret", fetchImpl: f, ...opts });
}

export function headersOf(init: RequestInit): Record<string, string> {
  return init.headers as Record<string, string>;
}

/** The auth.v1 fixed vector (test-only seed): a real key and the UUAID it derives. */
export const vector = JSON.parse(readFileSync(new URL("./vectors/auth-v1-vector.json", import.meta.url), "utf8")) as {
  challenge: { aud: string; nonce: string; iat: number };
  assertion: { aud: string; nonce: string; iat: number; uuaid: string; publicKey: string };
  signature: string;
};

/** Pinned protocol parity tables for @uuaid/pillar-client and https://api.uuaid.org. */
export const parityVectors = JSON.parse(
  readFileSync(new URL("./vectors/protocol-parity.vectors.json", import.meta.url), "utf8"),
) as {
  authV1RefusalCodes: string[];
  authAudMismatchFix: string;
  bindingRefusalCodes: string[];
  trustReasons: string[];
};
