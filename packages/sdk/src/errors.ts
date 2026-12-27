/**
 * Errors the SDK throws. Every UuaidError carries the HTTP status and body it
 * came from, plus a stable `code` and a one-line `fix` when one is known:
 *
 *   - the API's own `{code, fix}` (auth.v1 refusals, the blob broker);
 *   - else the API's snake_case `error` (e.g. `budget_exhausted`);
 *   - else one of the codes below, chosen by the SDK.
 */
export class UuaidError extends Error {
  /** Stable, machine-readable reason. */
  readonly code?: string;
  /** One line: what to do about it. */
  readonly fix?: string;

  constructor(public status: number, public body: unknown, message: string, detail: { code?: string; fix?: string } = {}) {
    super(message);
    this.name = "UuaidError";
    if (detail.code !== undefined) this.code = detail.code;
    if (detail.fix !== undefined) this.fix = detail.fix;
  }
}

/** The codes the SDK itself assigns, and their fixes. Static strings: they never carry request data. */
export const UUAID_SDK_ERRORS = Object.freeze({
  invalid_uuaid: "Pass a lowercase compact UUAID: uuaid:<namespace>:<type>:<8-4-4-4-12 hex>.",
  response_invalid: "The API answered with a body this route never sends. Check baseUrl points at a UUAID API that serves this route, then upgrade @uuaid/sdk.",
  bad_request: "Correct the request; the API refused its shape (see body).",
  unauthorized: "Send a valid partner key: new UuaidClient({ apiKey }).",
  forbidden: "Use a partner key that owns this resource and holds the scope this route needs.",
  not_found: "Check the id or path; the API has no such resource.",
  conflict: "Resolve the conflict named in body, then retry.",
  payload_too_large: "Send a smaller body.",
  rate_limited: "Wait a minute and retry; this caller hit a rate limit or budget.",
  api_unavailable: "Retry later; the API is unavailable.",
  http_error: "See status and body; the API refused the request.",
} as const);

export type UuaidSdkErrorCode = keyof typeof UUAID_SDK_ERRORS;

const SNAKE_CODE = /^[a-z][a-z0-9_]{0,63}$/;

function statusCode(status: number): UuaidSdkErrorCode {
  if (status === 400) return "bad_request";
  if (status === 401) return "unauthorized";
  if (status === 403) return "forbidden";
  if (status === 404) return "not_found";
  if (status === 409) return "conflict";
  if (status === 413) return "payload_too_large";
  if (status === 429) return "rate_limited";
  if (status >= 500) return "api_unavailable";
  return "http_error";
}

/** The code and fix for a refused HTTP response (see UuaidError). */
export function errorDetail(status: number, body: unknown): { code: string; fix: string } {
  const b = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
  if (typeof b.code === "string" && SNAKE_CODE.test(b.code) && typeof b.fix === "string") return { code: b.code, fix: b.fix };
  const fallback = statusCode(status);
  if (typeof b.error === "string" && SNAKE_CODE.test(b.error)) return { code: b.error, fix: UUAID_SDK_ERRORS[fallback] };
  return { code: fallback, fix: UUAID_SDK_ERRORS[fallback] };
}

/**
 * A refused public read. A 404 without the API's own `{"error":"not found"}` body means the
 * route itself is missing (an old API, a wrong baseUrl): `response_invalid`.
 */
export function readErrorDetail(status: number, body: unknown): { code: string; fix: string } {
  if (status === 404) return { code: "response_invalid", fix: UUAID_SDK_ERRORS.response_invalid };
  return errorDetail(status, body);
}

/** A 2xx (or a documented refusal) whose body is not what the route sends. Never read as an answer. */
export function responseInvalid(method: string, path: string, status: number, body: unknown): UuaidError {
  return new UuaidError(status, body, `UUAID ${method} ${path} → ${status}: response_invalid`, {
    code: "response_invalid",
    fix: UUAID_SDK_ERRORS.response_invalid,
  });
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}
