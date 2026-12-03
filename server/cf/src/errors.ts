/** The error codes and statuses of SPEC.md §9.2. */
export const ERRORS = {
  bad_request: [400, 'The request is malformed.'],
  malformed_object: [400, 'An object in the body is not valid.'],
  address_invalid: [400, 'An address is not valid or not canonical.'],
  auth_failed: [401, 'The request signature, account, or key is wrong.'],
  time_out_of_window: [401, 'A time is outside the window of 300 seconds.'],
  pow_invalid: [403, 'The proof of work is missing or too weak.'],
  registration_closed: [403, 'This instance does not accept new accounts.'],
  invite_required: [403, 'Registration needs an invite code.'],
  invite_invalid: [403, 'The invite code is not valid.'],
  federation_refused: [403, 'The instance policy does not allow this host.'],
  blocked: [403, 'The recipient has blocked this sender.'],
  not_a_party: [403, 'The actor is neither the sender nor the recipient.'],
  account_not_found: [404, 'No account has this address.'],
  mail_not_found: [404, 'The account has no mail with this ID.'],
  address_taken: [409, 'The address is registered or reserved.'],
  account_destroyed: [410, 'The account was destroyed.'],
  burned: [410, 'The mail was burned.'],
  envelope_too_large: [413, 'The envelope is too large.'],
  wrong_host: [421, 'This instance does not serve that host.'],
  rate_limited: [429, 'Too many requests.'],
  internal_error: [500, 'The instance failed on its own side.'],
  relay_unreachable: [502, 'The other instance did not accept the relay.'],
  identity_unavailable: [502, 'The identity could not be fetched.'],
  mailbox_full: [507, 'The mailbox of the recipient is full.'],
} as const satisfies Record<string, readonly [number, string]>;

export type ErrorCode = keyof typeof ERRORS;

export function isErrorCode(s: string): s is ErrorCode {
  return Object.hasOwn(ERRORS, s);
}

/** A refusal that the instance answers with the code of SPEC.md §9.2. */
export class ApiError extends Error {
  constructor(
    readonly code: ErrorCode,
    readonly status: number = ERRORS[code][0] as number,
    readonly retryAfter?: number,
  ) {
    super(code);
  }
}

export function fail(code: ErrorCode): never {
  throw new ApiError(code);
}

/** The result of an operation in the Durable Object: a value or a code. */
export type Result<T> = {ok: T} | {error: ErrorCode};
