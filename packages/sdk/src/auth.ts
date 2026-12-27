/**
 * auth.v1, "Sign in with UUAID", relying-party side over HTTP (docs/AUTH-V1.md §3-§4).
 * Types mirror apps/api/src/auth-v1.ts; the refusal codes are AUTH_V1_REFUSALS in
 * @uuaid/pillar-client, the one closed table the API and the offline verifier share.
 *
 * This SDK stays HTTP-only. To verify offline (no API call), use @uuaid/pillar-client:
 * createAuthChallenge + verifyAuthAssertion with your own nonce store (AUTH-V1.md §5).
 * To sign, or to build the uuaid://auth link, use signAuthAssertion / buildAuthDeepLink there.
 */
import { UuaidError, UUAID_SDK_ERRORS, isRecord, readErrorDetail, responseInvalid } from "./errors";

export const AUTH_V1_TYPE = "uuaid.auth.v1";

/** Every refusal code auth.v1 answers with (@uuaid/pillar-client AUTH_V1_REFUSALS). */
export const AUTH_V1_REFUSAL_CODES = [
  "request_invalid",
  "aud_missing",
  "aud_not_origin",
  "aud_mismatch",
  "nonce_invalid",
  "nonce_mismatch",
  "iat_invalid",
  "iat_mismatch",
  "iat_out_of_window",
  "challenge_unknown",
  "challenge_expired",
  "nonce_consumed",
  "session_binding_missing",
  "session_binding_mismatch",
  "uuaid_invalid",
  "uuaid_retired",
  "public_key_invalid",
  "key_not_bound",
  "registry_unavailable",
  "signature_invalid",
  "rate_limited",
] as const;
export type AuthRefusalCode = (typeof AUTH_V1_REFUSAL_CODES)[number];

/**
 * A refusal: `{ok: false, code, fix}`, exactly as the API sends it. A server newer than
 * this SDK may send a code outside AuthRefusalCode; any `ok: false` is a refusal.
 */
export interface AuthRefusal {
  ok: false;
  code: AuthRefusalCode;
  fix: string;
}

/** POST /auth/challenge 201 (auth-v1.ts IssuedAuthChallenge). */
export interface AuthChallenge {
  type: typeof AUTH_V1_TYPE;
  aud: string;
  nonce: string;
  iat: number;
  expires_at: string;
  /** Returned once. Keep it in the session that asked; never put it in the QR or the link. */
  session_binding: string;
  /** Six digits to show beside the QR; the phone shows the same. */
  code: string;
}

export type AuthChallengeOutcome = { ok: true; challenge: AuthChallenge } | AuthRefusal;

/** What the signer sends back (@uuaid/pillar-client AuthAssertion). */
export interface AuthAssertion {
  aud: string;
  nonce: string;
  iat: number;
  uuaid: string;
  publicKey: string;
}

export interface AuthVerifyInput {
  assertion: AuthAssertion;
  signature: string;
  /** The session_binding POST /auth/challenge returned to the session that asked. */
  session_binding: string;
}

export interface AuthVerifyOptions {
  /** Your origin. When given, an `ok` answer for any other aud is refused as `aud_mismatch`. */
  aud?: string;
}

/** How the key was tied to the UUAID. */
export type AuthKeyProof = "key-derived" | "registry-binding";

/** POST /auth/verify (auth-v1.ts AuthVerifyOutcome). */
export type AuthVerifyOutcome =
  | { ok: true; uuaid: string; aud: string; verified_at: string; proof: AuthKeyProof }
  | AuthRefusal;

/** The fix for the SDK-side `aud_mismatch` (the same line as AUTH_V1_REFUSALS.aud_mismatch). */
export const AUTH_AUD_MISMATCH_FIX =
  "Sign the challenge's aud exactly as issued; aud is compared byte for byte with the origin the challenge was issued to.";

const NONCE_RE = /^[A-Za-z0-9_-]{22,128}$/;
const BINDING_RE = /^[A-Za-z0-9_-]{43}$/;
const CODE_RE = /^[0-9]{6}$/;
const SNAKE_CODE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * A refused status without an auth.v1 refusal body. The auth routes answer every 4xx with
 * {ok, code, fix}, so any other 4xx came from something else (a proxy, a wrong baseUrl):
 * `response_invalid`. 429 and 5xx keep their meaning.
 */
function authHttpError(path: string, status: number, body: unknown): UuaidError {
  const detail = status === 429 || status >= 500
    ? readErrorDetail(status, body)
    : { code: "response_invalid", fix: UUAID_SDK_ERRORS.response_invalid };
  return new UuaidError(status, body, `UUAID POST ${path} → ${status}`, detail);
}

function asRefusal(body: unknown): AuthRefusal | null {
  if (!isRecord(body) || body.ok !== false || typeof body.code !== "string" || !SNAKE_CODE.test(body.code) || typeof body.fix !== "string") return null;
  return { ok: false, code: body.code as AuthRefusalCode, fix: body.fix };
}

/**
 * Read a POST /auth/challenge response. 201 in the documented shape, for the aud asked
 * for, is `{ok: true, challenge}`; a refusal body is returned as the refusal; anything
 * else throws `response_invalid` (or the HTTP error).
 */
export function parseAuthChallengeResponse(aud: string, status: number, body: unknown): AuthChallengeOutcome {
  const path = "/auth/challenge";
  if (status === 201) {
    if (!isRecord(body) || body.type !== AUTH_V1_TYPE || body.aud !== aud
      || typeof body.nonce !== "string" || !NONCE_RE.test(body.nonce)
      || typeof body.iat !== "number" || !Number.isInteger(body.iat)
      || typeof body.expires_at !== "string"
      || typeof body.session_binding !== "string" || !BINDING_RE.test(body.session_binding)
      || typeof body.code !== "string" || !CODE_RE.test(body.code)) {
      throw responseInvalid("POST", path, status, body);
    }
    const { type, nonce, iat, expires_at, session_binding, code } = body as unknown as AuthChallenge;
    return { ok: true, challenge: { type, aud, nonce, iat, expires_at, session_binding, code } };
  }
  const refusal = status >= 400 ? asRefusal(body) : null;
  if (refusal) return refusal;
  throw status >= 400 ? authHttpError(path, status, body) : responseInvalid("POST", path, status, body);
}

/**
 * Read a POST /auth/verify response. `ok: true` only for a 200 whose body is the
 * documented success for exactly the assertion sent (same uuaid, same aud) and, when
 * `opts.aud` is given, for that aud. A refusal body is returned as the refusal. Anything
 * else throws: it is never read as signed in.
 */
export function parseAuthVerifyResponse(input: AuthVerifyInput, status: number, body: unknown, opts: AuthVerifyOptions = {}): AuthVerifyOutcome {
  const path = "/auth/verify";
  const refusal = asRefusal(body);
  if (refusal) {
    if (status >= 400 || status === 200) return refusal;
    throw responseInvalid("POST", path, status, body);
  }
  if (status !== 200) {
    throw status >= 400 ? authHttpError(path, status, body) : responseInvalid("POST", path, status, body);
  }
  if (!isRecord(body) || body.ok !== true
    || typeof body.uuaid !== "string" || body.uuaid !== input.assertion.uuaid
    || typeof body.aud !== "string" || body.aud !== input.assertion.aud
    || typeof body.verified_at !== "string"
    || (body.proof !== "key-derived" && body.proof !== "registry-binding")) {
    throw responseInvalid("POST", path, status, body);
  }
  if (opts.aud !== undefined && body.aud !== opts.aud) return { ok: false, code: "aud_mismatch", fix: AUTH_AUD_MISMATCH_FIX };
  return { ok: true, uuaid: body.uuaid, aud: body.aud, verified_at: body.verified_at, proof: body.proof };
}
