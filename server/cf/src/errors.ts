// SPEC.md §9.2.

/** Error code values defined by SPEC.md §9.2. */
export type ShyakeErrorCode =
  | 'bad_request'
  | 'malformed_object'
  | 'address_invalid'
  | 'auth_failed'
  | 'time_out_of_window'
  | 'pow_invalid'
  | 'registration_closed'
  | 'invite_required'
  | 'invite_invalid'
  | 'federation_refused'
  | 'blocked'
  | 'not_a_party'
  | 'account_not_found'
  | 'mail_not_found'
  | 'address_taken'
  | 'account_destroyed'
  | 'burned'
  | 'envelope_too_large'
  | 'wrong_host'
  | 'rate_limited'
  | 'internal_error'
  | 'relay_unreachable'
  | 'identity_unavailable'
  | 'mailbox_full';

const ERROR_STATUS: Readonly<Record<ShyakeErrorCode, number>> = {
  bad_request: 400,
  malformed_object: 400,
  address_invalid: 400,
  auth_failed: 401,
  time_out_of_window: 401,
  pow_invalid: 403,
  registration_closed: 403,
  invite_required: 403,
  invite_invalid: 403,
  federation_refused: 403,
  blocked: 403,
  not_a_party: 403,
  account_not_found: 404,
  mail_not_found: 404,
  address_taken: 409,
  account_destroyed: 410,
  burned: 410,
  envelope_too_large: 413,
  wrong_host: 421,
  rate_limited: 429,
  internal_error: 500,
  relay_unreachable: 502,
  identity_unavailable: 502,
  mailbox_full: 507,
};

/** Checks whether s is a defined SPEC.md §9.2 error code. */
export function isShyakeErrorCode(s: string): s is ShyakeErrorCode {
  return Object.prototype.hasOwnProperty.call(ERROR_STATUS, s);
}

/** Structured protocol error corresponding to SPEC.md §9.2. */
export class ShyakeError extends Error {
  readonly code: ShyakeErrorCode;
  readonly status: number;
  readonly retryAfterSec?: number;

  constructor(
    code: ShyakeErrorCode,
    message: string,
    options?: {status?: number; retryAfterSec?: number},
  ) {
    super(message);
    this.name = 'ShyakeError';
    this.code = code;
    this.status = options?.status ?? ERROR_STATUS[code];
    this.retryAfterSec = options?.retryAfterSec;
  }
}

/** Builds an application/json HTTP response. */
export function jsonResponse(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): Response {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...extraHeaders,
  };
  return new Response(JSON.stringify(body), {status, headers});
}

/** Builds a SPEC.md §9.2 JSON error response. */
export function errorResponse(err: ShyakeError): Response {
  const headers: Record<string, string> = {};
  if (err.retryAfterSec !== undefined) {
    headers['retry-after'] = String(err.retryAfterSec);
  }
  return jsonResponse(
    err.status,
    {error: err.code, message: err.message},
    headers,
  );
}
