// SPEC.md §9.1, §9.3.

import {InstanceConfig} from './config';
import {ML_DSA_87_SIGNATURE_LEN} from './crypto';
import {ShyakeInstance} from './do/instance';
import {ShyakeError} from './errors';
import {canonicalizeHost, parseCanonicalAddress} from './object/address';
import {decodeBase64Url} from './object/bytes';
import {parseStrictIntegerToken} from './object/json';
import {
  hashRequestBody,
  ParsedTarget,
  parseRequestTarget,
  RequestKeyKind,
  RequestMethod,
  verifyRequestSignature,
} from './object/request';

/** Authenticated account context produced by §9.3 verification. */
export interface AuthContext {
  readonly address: string;
  readonly keyKind: RequestKeyKind;
  readonly identityKey: Uint8Array;
  readonly recoveryKey: Uint8Array;
  readonly fingerprint: Uint8Array;
}

/** Extracts raw path+query from Request.url without decoding or normalizing (§9.1). */
export function extractRawPathAndQuery(url: string): string {
  const schemeEnd = url.indexOf('://');
  if (schemeEnd === -1) {
    return '';
  }
  const pathStart = url.indexOf('/', schemeEnd + 3);
  if (pathStart === -1) {
    return '';
  }
  return url.slice(pathStart);
}

/** Verifies the request Host header matches the configured instance host (§9.1). */
export function checkRequestHost(
  request: Request,
  config: InstanceConfig,
): void {
  let rawHost = request.headers.get('host');
  if (!rawHost) {
    try {
      rawHost = new URL(request.url).host;
    } catch {
      throw new ShyakeError('wrong_host', 'Host header is invalid.');
    }
  }
  let canonical: string;
  try {
    canonical = canonicalizeHost(rawHost).canonical;
  } catch {
    throw new ShyakeError('wrong_host', 'Host does not match this instance.');
  }
  if (canonical !== config.host) {
    throw new ShyakeError('wrong_host', 'Host does not match this instance.');
  }
}

/** Parses and validates the target after /_shyake/v1/ (§9.1). */
export function parseApiTarget(rawPathAndQuery: string): ParsedTarget {
  const prefix = '/_shyake/v1/';
  if (!rawPathAndQuery.startsWith(prefix)) {
    throw new ShyakeError('bad_request', 'Invalid request path.');
  }
  const rawTarget = rawPathAndQuery.slice(prefix.length);
  try {
    return parseRequestTarget(rawTarget);
  } catch {
    throw new ShyakeError('bad_request', 'Malformed request target.');
  }
}

/** Validates that the HTTP method is one of GET, POST, PUT, DELETE (§9.3, §9.5). */
export function parseMethod(method: string): RequestMethod {
  if (
    method === 'GET' ||
    method === 'POST' ||
    method === 'PUT' ||
    method === 'DELETE'
  ) {
    return method;
  }
  throw new ShyakeError('bad_request', 'Unsupported HTTP method.');
}

/** Reads the request body up to maxBytes, throwing the given error code if exceeded (§9.1). */
export async function readRequestBody(
  request: Request,
  maxBytes: number,
  tooLargeCode: 'bad_request' | 'envelope_too_large',
): Promise<Uint8Array> {
  if (!request.body) {
    return new Uint8Array(0);
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new ShyakeError(
          tooLargeCode,
          tooLargeCode === 'envelope_too_large'
            ? 'Request body exceeds maximum envelope size.'
            : 'Request body is too large.',
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/** Parses Shyake-Time, Shyake-Key, and Shyake-Signature headers (§9.3). */
export function parseAuthHeaders(
  request: Request,
  nowSec: number,
): {
  address: string;
  keyKind: RequestKeyKind;
  time: bigint;
  signature: Uint8Array;
} {
  const timeHeader = request.headers.get('shyake-time');
  if (timeHeader === null || timeHeader === '') {
    throw new ShyakeError('auth_failed', 'Missing Shyake-Time header.');
  }
  let reqTime: number;
  try {
    reqTime = parseStrictIntegerToken(timeHeader);
  } catch {
    throw new ShyakeError('auth_failed', 'Invalid Shyake-Time header.');
  }
  // §9.3 check 1: within 300 seconds of the instance's clock.
  if (Math.abs(nowSec - reqTime) > 300) {
    throw new ShyakeError(
      'time_out_of_window',
      'Request time is outside the 300-second window.',
    );
  }

  const addrHeader = request.headers.get('shyake-address');
  if (!addrHeader) {
    throw new ShyakeError('auth_failed', 'Missing Shyake-Address header.');
  }
  let address: string;
  try {
    address = parseCanonicalAddress(addrHeader).canonical;
  } catch {
    throw new ShyakeError('auth_failed', 'Invalid Shyake-Address header.');
  }

  const keyHeader = request.headers.get('shyake-key');
  if (keyHeader !== 'identity' && keyHeader !== 'recovery') {
    throw new ShyakeError('auth_failed', 'Invalid Shyake-Key header.');
  }

  const sigHeader = request.headers.get('shyake-signature');
  if (!sigHeader) {
    throw new ShyakeError('auth_failed', 'Missing Shyake-Signature header.');
  }
  let signature: Uint8Array;
  try {
    signature = decodeBase64Url(sigHeader);
  } catch {
    throw new ShyakeError('auth_failed', 'Invalid Shyake-Signature header.');
  }
  if (signature.byteLength !== ML_DSA_87_SIGNATURE_LEN) {
    throw new ShyakeError('auth_failed', 'Invalid Shyake-Signature length.');
  }

  return {
    address,
    keyKind: keyHeader,
    time: BigInt(reqTime),
    signature,
  };
}

/**
 * Authenticates a signed HTTP request against an existing local account per
 * SPEC.md §9.3 (checks 1 through 4).
 */
export async function authenticateRequest(params: {
  request: Request;
  method: RequestMethod;
  target: ParsedTarget;
  body: Uint8Array;
  config: InstanceConfig;
  stub: DurableObjectStub<ShyakeInstance>;
  expectedKeyKind: RequestKeyKind;
  pathAddress?: string;
  nowSec: number;
}): Promise<AuthContext> {
  const hdrs = parseAuthHeaders(params.request, params.nowSec);

  // §9.3 check 2: account exists, is not destroyed, and matches path address when present.
  if (params.pathAddress !== undefined && hdrs.address !== params.pathAddress) {
    throw new ShyakeError(
      'auth_failed',
      'Request account does not match path address.',
    );
  }

  const account = await params.stub.getAccountAuth(hdrs.address);
  if (account.status === 'destroyed') {
    throw new ShyakeError('account_destroyed', 'Account was destroyed.');
  }
  if (account.status === 'not_found') {
    throw new ShyakeError('auth_failed', 'Authentication failed.');
  }

  // §9.3 check 4: endpoint accepts that key.
  if (hdrs.keyKind !== params.expectedKeyKind) {
    throw new ShyakeError(
      'auth_failed',
      'Endpoint does not accept this key type.',
    );
  }

  // §9.3 check 3: signature verifies with the named key.
  const verifyKey =
    hdrs.keyKind === 'identity' ? account.identityKey : account.recoveryKey;
  const bodyHash = await hashRequestBody(params.body);
  const sigOk = await verifyRequestSignature(
    {
      method: params.method,
      host: params.config.host,
      path: params.target.raw,
      address: hdrs.address,
      key: hdrs.keyKind,
      time: hdrs.time,
      bodyHash,
    },
    hdrs.signature,
    verifyKey,
  );
  if (!sigOk) {
    throw new ShyakeError('auth_failed', 'Invalid request signature.');
  }

  return {
    address: hdrs.address,
    keyKind: hdrs.keyKind,
    identityKey: account.identityKey,
    recoveryKey: account.recoveryKey,
    fingerprint: account.fingerprint,
  };
}
