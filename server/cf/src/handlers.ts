// SPEC.md §9.5, §10, §11, §16.3.

import {buildDescriptor, InstanceConfig, isFederationAllowed} from './config';
import {ML_DSA_87_PUBLIC_KEY_LEN, timingSafeEqualStrings} from './crypto';
import {DoResult, MailListResult, ShyakeInstance} from './do/instance';
import {isShyakeErrorCode, jsonResponse, ShyakeError} from './errors';
import {authenticateRequest, parseAuthHeaders, readRequestBody} from './http';
import {parseBlockTarget, parseCanonicalAddress} from './object/address';
import {decodeBurnStatement, verifyBurnStatement} from './object/burn';
import {
  bytesEqual,
  decodeHex,
  encodeBase64Url,
  encodeHex,
} from './object/bytes';
import {
  decodeEndorsement,
  isEndorsementTimeAcceptableForUpload,
  verifyEndorsement,
} from './object/endorsement';
import {
  computeMailId,
  decodeEnvelope,
  verifyEnvelopeSignature,
} from './object/envelope';
import {computeFingerprint} from './object/fingerprint';
import {
  optionalString,
  parseIdentityResponseBody,
  parseStrictIntegerToken,
  parseStrictJsonObject,
  requireBase64Url,
  requireString,
} from './object/json';
import {registrationPowChallenge, verifyPow} from './object/pow';
import {
  decodeReplacementStatement,
  verifyReplacementStatement,
} from './object/replacement';
import {
  hashRequestBody,
  ParsedTarget,
  RequestMethod,
  verifyRequestSignature,
} from './object/request';
import {outboundFetch, resolveOutboundOrigin} from './outbound';
import {globalRateLimiter} from './ratelimit';

const DEFAULT_MAX_BODY_BYTES = 65536;
const MAX_ADMIN_IMPORT_BYTES = 100 * 1024 * 1024;

function mailMaxBodyBytes(config: InstanceConfig): number {
  return Math.ceil((config.maxEnvelopeSize * 4) / 3) + 4096;
}

function unwrapDo<T>(res: DoResult<T>): T {
  if (!res.ok) {
    throw new ShyakeError(res.code, res.message);
  }
  return res.value;
}

function requireNoQuery(target: ParsedTarget): void {
  if (target.query.size > 0) {
    throw new ShyakeError('bad_request', 'Unexpected query parameter.');
  }
}

function checkRateLimit(
  key: string,
  capacity: number,
  refillPerSec: number,
  config: InstanceConfig,
): void {
  if (config.rateLimitDisabled) {
    return;
  }
  const retryAfter = globalRateLimiter.take(
    key,
    capacity,
    refillPerSec,
    Date.now(),
  );
  if (retryAfter > 0) {
    throw new ShyakeError('rate_limited', 'Too many requests.', {
      retryAfterSec: retryAfter,
    });
  }
}

function getClientIp(request: Request): string {
  return request.headers.get('cf-connecting-ip') ?? 'unknown';
}

function parseJsonBody(body: Uint8Array) {
  try {
    return parseStrictJsonObject(body);
  } catch {
    throw new ShyakeError('bad_request', 'Malformed JSON body.');
  }
}

function absDiffBigInt(a: bigint, b: bigint): bigint {
  return a >= b ? a - b : b - a;
}

/** Matched route with endpoint label for safe §13.4 logging. */
export interface RouteMatch {
  readonly endpoint: string;
  readonly handle: () => Promise<Response>;
}

/** Routes a validated API request to its §9.5 endpoint handler. */
export function routeApiRequest(params: {
  request: Request;
  method: RequestMethod;
  target: ParsedTarget;
  config: InstanceConfig;
  stub: DurableObjectStub<ShyakeInstance>;
  nowSec: number;
}): RouteMatch {
  const {request, method, target, config, stub, nowSec} = params;
  const segs = target.segments;

  if (method === 'GET' && segs.length === 1 && segs[0] === 'instance') {
    return {
      endpoint: 'GET instance',
      handle: async () => {
        requireNoQuery(target);
        return jsonResponse(200, buildDescriptor(config));
      },
    };
  }

  if (method === 'GET' && segs.length === 2 && segs[0] === 'accounts') {
    return {
      endpoint: 'GET accounts/<address>',
      handle: async () => {
        requireNoQuery(target);
        return handleGetAccount(
          request,
          target,
          segs[1]!,
          config,
          stub,
          nowSec,
        );
      },
    };
  }

  if (method === 'POST' && segs.length === 1 && segs[0] === 'accounts') {
    return {
      endpoint: 'POST accounts',
      handle: async () => {
        requireNoQuery(target);
        return handleRegisterAccount(request, target, config, stub, nowSec);
      },
    };
  }

  if (
    method === 'PUT' &&
    segs.length === 3 &&
    segs[0] === 'accounts' &&
    segs[2] === 'endorsement'
  ) {
    return {
      endpoint: 'PUT accounts/<address>/endorsement',
      handle: async () => {
        requireNoQuery(target);
        return handlePutEndorsement(
          request,
          target,
          segs[1]!,
          config,
          stub,
          nowSec,
        );
      },
    };
  }

  if (
    method === 'POST' &&
    segs.length === 3 &&
    segs[0] === 'accounts' &&
    segs[2] === 'replacement'
  ) {
    return {
      endpoint: 'POST accounts/<address>/replacement',
      handle: async () => {
        requireNoQuery(target);
        return handlePostReplacement(
          request,
          target,
          segs[1]!,
          config,
          stub,
          nowSec,
        );
      },
    };
  }

  if (method === 'DELETE' && segs.length === 2 && segs[0] === 'accounts') {
    return {
      endpoint: 'DELETE accounts/<address>',
      handle: async () => {
        requireNoQuery(target);
        return handleDeleteAccount(
          request,
          target,
          segs[1]!,
          config,
          stub,
          nowSec,
        );
      },
    };
  }

  if (method === 'POST' && segs.length === 1 && segs[0] === 'mail') {
    return {
      endpoint: 'POST mail',
      handle: async () => {
        requireNoQuery(target);
        return handlePostMail(request, target, config, stub, nowSec);
      },
    };
  }

  if (method === 'GET' && segs.length === 1 && segs[0] === 'mail') {
    return {
      endpoint: 'GET mail',
      handle: async () => handleListMail(request, target, config, stub, nowSec),
    };
  }

  if (method === 'GET' && segs.length === 2 && segs[0] === 'mail') {
    return {
      endpoint: 'GET mail/<mail_id>',
      handle: async () => {
        requireNoQuery(target);
        return handleGetMail(request, target, segs[1]!, config, stub, nowSec);
      },
    };
  }

  if (method === 'POST' && segs.length === 1 && segs[0] === 'burn') {
    return {
      endpoint: 'POST burn',
      handle: async () => {
        requireNoQuery(target);
        return handlePostBurn(request, target, config, stub, nowSec);
      },
    };
  }

  if (method === 'GET' && segs.length === 1 && segs[0] === 'blocks') {
    return {
      endpoint: 'GET blocks',
      handle: async () => {
        requireNoQuery(target);
        return handleGetBlocks(request, target, config, stub, nowSec);
      },
    };
  }

  if (method === 'PUT' && segs.length === 2 && segs[0] === 'blocks') {
    return {
      endpoint: 'PUT blocks/<target>',
      handle: async () => {
        requireNoQuery(target);
        return handlePutBlock(request, target, segs[1]!, config, stub, nowSec);
      },
    };
  }

  if (method === 'DELETE' && segs.length === 2 && segs[0] === 'blocks') {
    return {
      endpoint: 'DELETE blocks/<target>',
      handle: async () => {
        requireNoQuery(target);
        return handleDeleteBlock(
          request,
          target,
          segs[1]!,
          config,
          stub,
          nowSec,
        );
      },
    };
  }

  if (method === 'POST' && segs.length === 1 && segs[0] === 'relay') {
    return {
      endpoint: 'POST relay',
      handle: async () => {
        requireNoQuery(target);
        return handlePostRelay(request, config, stub, nowSec);
      },
    };
  }

  if (
    method === 'POST' &&
    segs.length === 2 &&
    segs[0] === 'relay' &&
    segs[1] === 'burn'
  ) {
    return {
      endpoint: 'POST relay/burn',
      handle: async () => {
        requireNoQuery(target);
        return handlePostRelayBurn(request, config, stub, nowSec);
      },
    };
  }

  throw new ShyakeError('bad_request', 'No matching endpoint.');
}

async function handleGetAccount(
  request: Request,
  target: ParsedTarget,
  rawAddr: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  checkRateLimit(`ip:${getClientIp(request)}`, 120, 2, config);
  let addr;
  try {
    addr = parseCanonicalAddress(rawAddr);
  } catch {
    throw new ShyakeError('address_invalid', 'Address is not canonical.');
  }

  if (addr.host === config.host) {
    const res = await stub.getAccountPublic(addr.canonical);
    if (res.status === 'destroyed') {
      throw new ShyakeError('account_destroyed', 'Account was destroyed.');
    }
    if (res.status === 'not_found') {
      throw new ShyakeError('account_not_found', 'Account not found.');
    }
    return jsonResponse(200, {
      address: addr.canonical,
      identity_key: encodeBase64Url(res.identityKey),
      recovery_key: encodeBase64Url(res.recoveryKey),
      endorsement: encodeBase64Url(res.endorsement),
      replacements: res.replacements.map(encodeBase64Url),
      instance: buildDescriptor(config),
    });
  }

  // SPEC.md §9.5.2: remote lookup requires a local account's identity signature.
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'GET',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 120, 2, config);

  const origin = resolveOutboundOrigin(addr.host, config);
  const remoteUrl = `${origin}/_shyake/v1/accounts/${addr.canonical}`;
  const fetched = await outboundFetch(remoteUrl, {method: 'GET'});
  if (!fetched.ok) {
    throw new ShyakeError(
      'identity_unavailable',
      'Could not fetch remote identity.',
    );
  }

  // §9.5.2: 2xx or 4xx other than 408 and 429 is returned unchanged.
  const isPassThrough =
    (fetched.status >= 200 && fetched.status < 300) ||
    (fetched.status >= 400 &&
      fetched.status < 500 &&
      fetched.status !== 408 &&
      fetched.status !== 429);
  if (!isPassThrough) {
    throw new ShyakeError(
      'identity_unavailable',
      'Remote instance returned an unavailable status.',
    );
  }
  return new Response(fetched.body, {
    status: fetched.status,
    headers: {'content-type': 'application/json'},
  });
}

async function handleRegisterAccount(
  request: Request,
  target: ParsedTarget,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  checkRateLimit(`ip:${getClientIp(request)}`, 20, 0.5, config);
  // §9.5.3 step 1: body follows §9.1.
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const obj = parseJsonBody(body);

  let identityKey: Uint8Array;
  let recoveryKey: Uint8Array;
  let endorsementBytes: Uint8Array;
  let inviteCode: string | null;
  try {
    identityKey = requireBase64Url(
      obj,
      'identity_key',
      ML_DSA_87_PUBLIC_KEY_LEN,
    );
    recoveryKey = requireBase64Url(
      obj,
      'recovery_key',
      ML_DSA_87_PUBLIC_KEY_LEN,
    );
    endorsementBytes = requireBase64Url(obj, 'endorsement');
    inviteCode = optionalString(obj, 'invite');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid registration body.');
  }

  // §9.5.3 step 2: Shyake-Address present, canonical, and matches instance host.
  const rawAddr = request.headers.get('shyake-address');
  if (!rawAddr) {
    throw new ShyakeError('address_invalid', 'Missing Shyake-Address header.');
  }
  let addr;
  try {
    addr = parseCanonicalAddress(rawAddr);
  } catch {
    throw new ShyakeError('address_invalid', 'Address is not canonical.');
  }
  if (addr.host !== config.host) {
    throw new ShyakeError(
      'address_invalid',
      'Address host does not match this instance.',
    );
  }

  // §9.5.3 step 3: proof of work before signature or storage.
  const fingerprint = await computeFingerprint(identityKey, recoveryKey);
  const powHeader = request.headers.get('shyake-pow') ?? '';
  const challenge = registrationPowChallenge(fingerprint, addr.canonical);
  if (!(await verifyPow(challenge, powHeader, config.powBits))) {
    throw new ShyakeError(
      'pow_invalid',
      'Proof of work is missing or too weak.',
    );
  }

  // §9.5.3 step 4: §9.3 checks with identity_key of body.
  const hdrs = parseAuthHeaders(request, nowSec);
  if (hdrs.keyKind !== 'identity') {
    throw new ShyakeError(
      'auth_failed',
      'Registration must be signed with the identity key.',
    );
  }
  const bodyHash = await hashRequestBody(body);
  const reqSigOk = await verifyRequestSignature(
    {
      method: 'POST',
      host: config.host,
      path: target.raw,
      address: addr.canonical,
      key: hdrs.keyKind,
      time: hdrs.time,
      bodyHash,
    },
    hdrs.signature,
    identityKey,
  );
  if (!reqSigOk) {
    throw new ShyakeError('auth_failed', 'Invalid request signature.');
  }

  // §9.5.3 step 5: endorsement verifies with identity_key and passes §9.5.4 checks.
  let endorsement;
  try {
    endorsement = decodeEndorsement(endorsementBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed Key Endorsement.');
  }
  const endVerify = await verifyEndorsement(endorsement, identityKey);
  if (!endVerify.ok) {
    throw new ShyakeError(
      'malformed_object',
      'Endorsement verification failed.',
    );
  }
  if (
    !isEndorsementTimeAcceptableForUpload(
      endorsement.notBefore,
      endorsement.notAfter,
      BigInt(nowSec),
    )
  ) {
    throw new ShyakeError(
      'time_out_of_window',
      'Endorsement validity time is out of window.',
    );
  }

  // §9.5.3 steps 6-9 inside one DO transaction.
  const inviteConfig =
    inviteCode !== null ? (config.invites.get(inviteCode) ?? null) : null;
  unwrapDo(
    await stub.registerAccount({
      address: addr.canonical,
      identityKey,
      recoveryKey,
      fingerprint,
      endorsement: endorsementBytes,
      endorsementNotBefore: endorsement.notBefore.toString(10),
      registration: config.registration,
      isReservedLocal: config.reservedLocals.has(addr.local),
      inviteCode,
      inviteConfig,
      nowSec,
    }),
  );

  return jsonResponse(201, {});
}

async function handlePutEndorsement(
  request: Request,
  target: ParsedTarget,
  rawAddr: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  let addr;
  try {
    addr = parseCanonicalAddress(rawAddr);
  } catch {
    throw new ShyakeError('address_invalid', 'Address is not canonical.');
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const obj = parseJsonBody(body);
  let endorsementBytes: Uint8Array;
  try {
    endorsementBytes = requireBase64Url(obj, 'endorsement');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid endorsement field.');
  }

  const auth = await authenticateRequest({
    request,
    method: 'PUT',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    pathAddress: addr.canonical,
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 60, 1, config);

  let endorsement;
  try {
    endorsement = decodeEndorsement(endorsementBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed Key Endorsement.');
  }
  const verified = await verifyEndorsement(endorsement, auth.identityKey);
  if (!verified.ok) {
    throw new ShyakeError(
      'malformed_object',
      'Endorsement verification failed.',
    );
  }
  if (
    !isEndorsementTimeAcceptableForUpload(
      endorsement.notBefore,
      endorsement.notAfter,
      BigInt(nowSec),
    )
  ) {
    throw new ShyakeError(
      'time_out_of_window',
      'Endorsement validity time is out of window.',
    );
  }

  unwrapDo(
    await stub.updateEndorsement({
      address: auth.address,
      expectedIdentityKey: auth.identityKey,
      endorsement: endorsementBytes,
      notBefore: endorsement.notBefore.toString(10),
    }),
  );
  return jsonResponse(200, {});
}

async function handlePostReplacement(
  request: Request,
  target: ParsedTarget,
  rawAddr: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  let addr;
  try {
    addr = parseCanonicalAddress(rawAddr);
  } catch {
    throw new ShyakeError('address_invalid', 'Address is not canonical.');
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const obj = parseJsonBody(body);
  let statementBytes: Uint8Array;
  let endorsementBytes: Uint8Array;
  try {
    statementBytes = requireBase64Url(obj, 'statement');
    endorsementBytes = requireBase64Url(obj, 'endorsement');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid replacement body.');
  }

  const auth = await authenticateRequest({
    request,
    method: 'POST',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'recovery',
    pathAddress: addr.canonical,
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 20, 0.5, config);

  let stmt;
  try {
    stmt = decodeReplacementStatement(statementBytes);
  } catch {
    throw new ShyakeError(
      'malformed_object',
      'Malformed Identity Replacement Statement.',
    );
  }
  if (
    stmt.address !== auth.address ||
    !bytesEqual(stmt.oldFingerprint, auth.fingerprint)
  ) {
    throw new ShyakeError(
      'malformed_object',
      'Replacement statement does not match current account identity.',
    );
  }
  if (!(await verifyReplacementStatement(stmt, auth.recoveryKey))) {
    throw new ShyakeError(
      'malformed_object',
      'Replacement statement signature is invalid.',
    );
  }

  let endorsement;
  try {
    endorsement = decodeEndorsement(endorsementBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed Key Endorsement.');
  }
  const endVerify = await verifyEndorsement(endorsement, stmt.newIdentityKey);
  if (!endVerify.ok) {
    throw new ShyakeError(
      'malformed_object',
      'New endorsement verification failed.',
    );
  }
  if (
    !isEndorsementTimeAcceptableForUpload(
      endorsement.notBefore,
      endorsement.notAfter,
      BigInt(nowSec),
    )
  ) {
    throw new ShyakeError(
      'time_out_of_window',
      'New endorsement validity time is out of window.',
    );
  }

  const newFingerprint = await computeFingerprint(
    stmt.newIdentityKey,
    stmt.newRecoveryKey,
  );
  unwrapDo(
    await stub.replaceIdentity({
      address: auth.address,
      expectedRecoveryKey: auth.recoveryKey,
      oldFingerprint: stmt.oldFingerprint,
      newIdentityKey: stmt.newIdentityKey,
      newRecoveryKey: stmt.newRecoveryKey,
      newFingerprint,
      statement: statementBytes,
      endorsement: endorsementBytes,
      endorsementNotBefore: endorsement.notBefore.toString(10),
    }),
  );
  return jsonResponse(200, {});
}

async function handleDeleteAccount(
  request: Request,
  target: ParsedTarget,
  rawAddr: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  let addr;
  try {
    addr = parseCanonicalAddress(rawAddr);
  } catch {
    throw new ShyakeError('address_invalid', 'Address is not canonical.');
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'DELETE',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'recovery',
    pathAddress: addr.canonical,
    nowSec,
  });

  unwrapDo(
    await stub.destroyAccount({
      address: auth.address,
      expectedRecoveryKey: auth.recoveryKey,
    }),
  );
  return jsonResponse(200, {});
}

async function handlePostMail(
  request: Request,
  target: ParsedTarget,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  checkRateLimit(`ip:${getClientIp(request)}`, 60, 1, config);
  const body = await readRequestBody(
    request,
    mailMaxBodyBytes(config),
    'envelope_too_large',
  );
  const obj = parseJsonBody(body);

  let envelopeB64: string;
  let envelopeBytes: Uint8Array;
  try {
    envelopeB64 = requireString(obj, 'envelope');
    envelopeBytes = requireBase64Url(obj, 'envelope');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid envelope field.');
  }

  // §10.1 step 1: size check.
  if (envelopeBytes.byteLength > config.maxEnvelopeSize) {
    throw new ShyakeError(
      'envelope_too_large',
      'Envelope exceeds max_envelope_size.',
    );
  }

  // §10.1 step 2: PoW with Mail ID as challenge.
  const mailId = await computeMailId(envelopeBytes);
  const mailIdHex = encodeHex(mailId);
  const powHeader = request.headers.get('shyake-pow') ?? '';
  if (!(await verifyPow(mailId, powHeader, config.powBits))) {
    throw new ShyakeError(
      'pow_invalid',
      'Proof of work is missing or too weak.',
    );
  }

  // §10.1 step 3: request signature by identity key.
  const auth = await authenticateRequest({
    request,
    method: 'POST',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 60, 1, config);

  // §10.1 step 4: strict envelope decode.
  let env;
  try {
    env = decodeEnvelope(envelopeBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed envelope.');
  }

  // §10.1 step 5: sender matches account.
  if (env.sender !== auth.address) {
    throw new ShyakeError(
      'malformed_object',
      'Envelope sender does not match authenticated account.',
    );
  }

  // §10.1 step 6: created_at within 300s.
  if (absDiffBigInt(BigInt(nowSec), env.createdAt) > 300n) {
    throw new ShyakeError(
      'time_out_of_window',
      'Envelope created_at is outside the 300-second window.',
    );
  }

  // §10.1 step 7: envelope signature valid for sender's identity key.
  if (!(await verifyEnvelopeSignature(env, auth.identityKey))) {
    throw new ShyakeError('malformed_object', 'Envelope signature is invalid.');
  }

  const recipientAddr = parseCanonicalAddress(env.recipient);
  const senderAddr = parseCanonicalAddress(env.sender);

  // §10.2: local delivery in one atomic DO transaction.
  if (recipientAddr.host === config.host) {
    const localRes = unwrapDo(
      await stub.deliverLocal({
        mailIdHex,
        sender: env.sender,
        senderHost: senderAddr.host,
        recipient: env.recipient,
        createdAt: env.createdAt.toString(10),
        envelopeBytes,
        expectedSenderIdentityKey: auth.identityKey,
        maxMailboxBytes: config.maxMailboxBytes,
        nowSec,
      }),
    );
    return jsonResponse(localRes.alreadyHeld ? 200 : 201, {mail_id: mailIdHex});
  }

  // §10.1 step 8 + idempotency before outbound relay.
  const preCheck = unwrapDo(
    await stub.preCheckRemoteSubmit({mailIdHex, nowSec}),
  );
  if (preCheck.alreadyHeld) {
    return jsonResponse(200, {mail_id: mailIdHex});
  }

  // §10.3 step 1: federation policy and §10.5 check.
  const origin = resolveOutboundOrigin(recipientAddr.host, config);
  const relayUrl = `${origin}/_shyake/v1/relay`;
  const fetched = await outboundFetch(relayUrl, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({envelope: envelopeB64, pow: powHeader}),
  });
  if (!fetched.ok) {
    throw new ShyakeError(
      'relay_unreachable',
      'Failed to reach peer instance.',
    );
  }

  // §10.3 step 3: 2xx stores sent entry and answers 201.
  if (fetched.status >= 200 && fetched.status < 300) {
    const commitRes = unwrapDo(
      await stub.commitRemoteSent({
        mailIdHex,
        sender: env.sender,
        recipient: env.recipient,
        createdAt: env.createdAt.toString(10),
        envelopeBytes,
        nowSec,
      }),
    );
    return jsonResponse(commitRes.alreadyHeld ? 200 : 201, {
      mail_id: mailIdHex,
    });
  }

  // §10.3 step 4: forward 4xx (except 408, 429) or 507 only with valid §9.2 code.
  const isForwardableStatus =
    (fetched.status >= 400 &&
      fetched.status < 500 &&
      fetched.status !== 408 &&
      fetched.status !== 429) ||
    fetched.status === 507;
  if (isForwardableStatus) {
    try {
      const peerObj = parseStrictJsonObject(fetched.body);
      const errCode = requireString(peerObj, 'error');
      const errMsg =
        optionalString(peerObj, 'message') ?? 'Peer refused relay.';
      if (isShyakeErrorCode(errCode)) {
        throw new ShyakeError(errCode, errMsg, {status: fetched.status});
      }
    } catch (e) {
      if (e instanceof ShyakeError) {
        throw e;
      }
    }
  }

  // §10.3 step 5: any other outcome answers 502 relay_unreachable.
  throw new ShyakeError('relay_unreachable', 'Peer instance refused relay.');
}

async function handleListMail(
  request: Request,
  target: ParsedTarget,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  const allowedParams = new Set(['folder', 'after', 'limit', 'wait']);
  for (const key of target.query.keys()) {
    if (!allowedParams.has(key)) {
      throw new ShyakeError('bad_request', 'Unknown query parameter.');
    }
  }

  const folderParam = target.query.get('folder');
  if (folderParam !== 'inbox' && folderParam !== 'sent') {
    throw new ShyakeError(
      'bad_request',
      'Invalid or missing folder parameter.',
    );
  }
  const folder: 1 | 2 = folderParam === 'inbox' ? 1 : 2;

  let limit = 100;
  const limitParam = target.query.get('limit');
  if (limitParam !== undefined) {
    try {
      limit = parseStrictIntegerToken(limitParam);
    } catch {
      throw new ShyakeError('bad_request', 'Invalid limit parameter.');
    }
    if (limit < 1 || limit > 500) {
      throw new ShyakeError('bad_request', 'limit must be between 1 and 500.');
    }
  }

  let waitSec = 0;
  const waitParam = target.query.get('wait');
  if (waitParam !== undefined) {
    try {
      waitSec = parseStrictIntegerToken(waitParam);
    } catch {
      throw new ShyakeError('bad_request', 'Invalid wait parameter.');
    }
    if (waitSec < 0 || waitSec > 30) {
      throw new ShyakeError('bad_request', 'wait must be between 0 and 30.');
    }
  }

  const after = target.query.get('after') ?? null;

  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'GET',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 120, 2, config);

  let listRes: DoResult<MailListResult>;
  if (waitSec > 0) {
    const u = new URL('http://do.internal/internal/list-mail');
    u.searchParams.set('address', auth.address);
    u.searchParams.set('folder', folderParam);
    if (after !== null) {
      u.searchParams.set('after', after);
    }
    u.searchParams.set('limit', String(limit));
    u.searchParams.set('wait', String(waitSec));
    const doResp = await stub.fetch(u.toString(), {signal: request.signal});
    listRes = (await doResp.json()) as DoResult<MailListResult>;
  } else {
    listRes = await stub.listMail({
      address: auth.address,
      folder,
      after,
      limit,
      waitSec: 0,
    });
  }

  const value = unwrapDo(listRes);
  return jsonResponse(200, {entries: value.entries, cursor: value.cursor});
}

async function handleGetMail(
  request: Request,
  target: ParsedTarget,
  rawMailId: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  try {
    decodeHex(rawMailId, 32);
  } catch {
    throw new ShyakeError('bad_request', 'Invalid mail_id.');
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'GET',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 120, 2, config);

  const mail = unwrapDo(
    await stub.getMail({address: auth.address, mailIdHex: rawMailId}),
  );
  return jsonResponse(200, {
    envelope: encodeBase64Url(mail.envelope),
    folders: mail.folders,
    received_at: mail.receivedAt,
  });
}

async function handlePostBurn(
  request: Request,
  target: ParsedTarget,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const obj = parseJsonBody(body);

  let stmtB64: string;
  let stmtBytes: Uint8Array;
  try {
    stmtB64 = requireString(obj, 'statement');
    stmtBytes = requireBase64Url(obj, 'statement');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid statement field.');
  }

  const auth = await authenticateRequest({
    request,
    method: 'POST',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 60, 1, config);

  // §11.1 step 3: strict decode, actor matches account, valid signature.
  let stmt;
  try {
    stmt = decodeBurnStatement(stmtBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed Burn Statement.');
  }
  if (stmt.actor !== auth.address) {
    throw new ShyakeError(
      'malformed_object',
      'Burn actor does not match authenticated account.',
    );
  }
  if (!(await verifyBurnStatement(stmt, auth.identityKey))) {
    throw new ShyakeError(
      'malformed_object',
      'Burn Statement signature is invalid.',
    );
  }

  const mailIdHex = encodeHex(stmt.mailId);
  const localBurn = unwrapDo(
    await stub.burnLocal({
      mailIdHex,
      actor: auth.address,
      statementBytes: stmtBytes,
      ownHost: config.host,
      nowSec,
    }),
  );

  if (localBurn.relay === 'none') {
    return jsonResponse(200, {relay: 'none'});
  }
  if (localBurn.relay === 'done') {
    return jsonResponse(200, {relay: 'done'});
  }

  // §11.1 step 6: relay burn to the other host, refusing without connecting if disallowed.
  let origin: string;
  try {
    origin = resolveOutboundOrigin(localBurn.targetHost, config);
  } catch {
    return jsonResponse(200, {relay: 'failed'});
  }
  const fetched = await outboundFetch(`${origin}/_shyake/v1/relay/burn`, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({statement: stmtB64}),
  });
  if (fetched.ok && fetched.status >= 200 && fetched.status < 300) {
    await stub.markBurnRelayed(mailIdHex);
    return jsonResponse(200, {relay: 'done'});
  }
  return jsonResponse(200, {relay: 'failed'});
}

async function handleGetBlocks(
  request: Request,
  target: ParsedTarget,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'GET',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 120, 2, config);

  const blocks = unwrapDo(await stub.listBlocks(auth.address));
  return jsonResponse(200, {blocks});
}

async function handlePutBlock(
  request: Request,
  target: ParsedTarget,
  rawTarget: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  let blockTarget: string;
  try {
    blockTarget = parseBlockTarget(rawTarget).canonical;
  } catch {
    throw new ShyakeError(
      'address_invalid',
      'Block target must be a canonical address or host.',
    );
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'PUT',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 60, 1, config);

  unwrapDo(await stub.putBlock(auth.address, blockTarget));
  return jsonResponse(200, {});
}

async function handleDeleteBlock(
  request: Request,
  target: ParsedTarget,
  rawTarget: string,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  let blockTarget: string;
  try {
    blockTarget = parseBlockTarget(rawTarget).canonical;
  } catch {
    throw new ShyakeError(
      'address_invalid',
      'Block target must be a canonical address or host.',
    );
  }
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const auth = await authenticateRequest({
    request,
    method: 'DELETE',
    target,
    body,
    config,
    stub,
    expectedKeyKind: 'identity',
    nowSec,
  });
  checkRateLimit(`acct:${auth.address}`, 60, 1, config);

  unwrapDo(await stub.deleteBlock(auth.address, blockTarget));
  return jsonResponse(200, {});
}

async function handlePostRelay(
  request: Request,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  checkRateLimit(`ip:${getClientIp(request)}`, 60, 1, config);
  const body = await readRequestBody(
    request,
    mailMaxBodyBytes(config),
    'envelope_too_large',
  );
  const obj = parseJsonBody(body);

  let envelopeBytes: Uint8Array;
  let powText: string | null;
  try {
    envelopeBytes = requireBase64Url(obj, 'envelope');
    powText = optionalString(obj, 'pow');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid relay body.');
  }

  // §10.4 step 1: size check.
  if (envelopeBytes.byteLength > config.maxEnvelopeSize) {
    throw new ShyakeError(
      'envelope_too_large',
      'Envelope exceeds max_envelope_size.',
    );
  }

  // §10.4 step 2: PoW with Mail ID as challenge.
  const mailId = await computeMailId(envelopeBytes);
  const mailIdHex = encodeHex(mailId);
  if (powText === null || !(await verifyPow(mailId, powText, config.powBits))) {
    throw new ShyakeError(
      'pow_invalid',
      'Proof of work is missing or too weak.',
    );
  }

  // §10.4 step 3: strict envelope decode.
  let env;
  try {
    env = decodeEnvelope(envelopeBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed envelope.');
  }

  const recipientAddr = parseCanonicalAddress(env.recipient);
  const senderAddr = parseCanonicalAddress(env.sender);

  // §10.4 step 4: recipient host is own host, account exists and is not destroyed.
  if (recipientAddr.host !== config.host) {
    throw new ShyakeError(
      'account_not_found',
      'Recipient is not hosted on this instance.',
    );
  }
  unwrapDo(
    await stub.preCheckRelay({
      mailIdHex,
      sender: env.sender,
      senderHost: senderAddr.host,
      recipient: env.recipient,
      nowSec,
    }),
  );

  // §10.4 step 5: sender host is not own host and federation policy allows it.
  if (
    senderAddr.host === config.host ||
    !isFederationAllowed(senderAddr.host, config)
  ) {
    throw new ShyakeError(
      'federation_refused',
      'Federation policy refuses sender host.',
    );
  }
  checkRateLimit(`host:${senderAddr.host}`, 60, 1, config);

  // §10.4 step 6: created_at within 300s, and not burned.
  if (absDiffBigInt(BigInt(nowSec), env.createdAt) > 300n) {
    throw new ShyakeError(
      'time_out_of_window',
      'Envelope created_at is outside the 300-second window.',
    );
  }

  // §10.4 step 6 (burn) and step 7 (block).
  unwrapDo(
    await stub.preCheckRelayBurnAndBlock({
      mailIdHex,
      sender: env.sender,
      senderHost: senderAddr.host,
      recipient: env.recipient,
      nowSec,
    }),
  );

  // §10.4 step 8: fetch sender identity from sender host and verify signature.
  const senderOrigin = resolveOutboundOrigin(senderAddr.host, config, {
    checkFederationPolicy: false,
  });
  const idResp = await outboundFetch(
    `${senderOrigin}/_shyake/v1/accounts/${env.sender}`,
    {method: 'GET'},
  );
  if (!idResp.ok || idResp.status < 200 || idResp.status >= 300) {
    throw new ShyakeError(
      'identity_unavailable',
      'Could not fetch sender identity.',
    );
  }
  let senderIdentity;
  try {
    senderIdentity = parseIdentityResponseBody(idResp.body, env.sender);
  } catch {
    throw new ShyakeError(
      'identity_unavailable',
      'Remote identity response was malformed.',
    );
  }

  if (!(await verifyEnvelopeSignature(env, senderIdentity.identityKey))) {
    throw new ShyakeError(
      'malformed_object',
      'Envelope signature does not verify.',
    );
  }

  // Atomic commit in DO re-checks recipient, burn, block, and quota.
  unwrapDo(
    await stub.commitRelay({
      mailIdHex,
      sender: env.sender,
      senderHost: senderAddr.host,
      recipient: env.recipient,
      createdAt: env.createdAt.toString(10),
      envelopeBytes,
      maxMailboxBytes: config.maxMailboxBytes,
      nowSec,
    }),
  );
  return jsonResponse(201, {mail_id: mailIdHex});
}

async function handlePostRelayBurn(
  request: Request,
  config: InstanceConfig,
  stub: DurableObjectStub<ShyakeInstance>,
  nowSec: number,
): Promise<Response> {
  checkRateLimit(`ip:${getClientIp(request)}`, 60, 1, config);
  const body = await readRequestBody(
    request,
    DEFAULT_MAX_BODY_BYTES,
    'bad_request',
  );
  const obj = parseJsonBody(body);

  let stmtBytes: Uint8Array;
  try {
    stmtBytes = requireBase64Url(obj, 'statement');
  } catch {
    throw new ShyakeError('bad_request', 'Invalid statement field.');
  }

  // §11.2 step 1: strict decode.
  let stmt;
  try {
    stmt = decodeBurnStatement(stmtBytes);
  } catch {
    throw new ShyakeError('malformed_object', 'Malformed Burn Statement.');
  }

  const mailIdHex = encodeHex(stmt.mailId);
  // §11.2 step 2: if instance does not hold the mail, answer 200 {} and stop.
  const mail = await stub.lookupForRelayBurn(mailIdHex);
  if (!mail.found) {
    return jsonResponse(200, {});
  }

  // §11.2 step 3: actor is sender or recipient, remote host, and federation allows it.
  if (stmt.actor !== mail.sender && stmt.actor !== mail.recipient) {
    throw new ShyakeError(
      'not_a_party',
      'Burn actor is neither sender nor recipient.',
    );
  }
  const actorAddr = parseCanonicalAddress(stmt.actor);
  if (
    actorAddr.host === config.host ||
    !isFederationAllowed(actorAddr.host, config)
  ) {
    throw new ShyakeError(
      'federation_refused',
      'Federation policy refuses actor host.',
    );
  }
  checkRateLimit(`host:${actorAddr.host}`, 60, 1, config);

  // §11.2 step 4: fetch actor identity (§10.5) and verify signature.
  const actorOrigin = resolveOutboundOrigin(actorAddr.host, config, {
    checkFederationPolicy: false,
  });
  const idResp = await outboundFetch(
    `${actorOrigin}/_shyake/v1/accounts/${stmt.actor}`,
    {method: 'GET'},
  );
  if (!idResp.ok || idResp.status < 200 || idResp.status >= 300) {
    throw new ShyakeError(
      'identity_unavailable',
      'Could not fetch actor identity.',
    );
  }
  let actorIdentity;
  try {
    actorIdentity = parseIdentityResponseBody(idResp.body, stmt.actor);
  } catch {
    throw new ShyakeError(
      'identity_unavailable',
      'Remote identity response was malformed.',
    );
  }

  if (!(await verifyBurnStatement(stmt, actorIdentity.identityKey))) {
    throw new ShyakeError(
      'malformed_object',
      'Burn Statement signature does not verify.',
    );
  }

  // §11.2 step 5: delete every entry and keep burn record.
  await stub.commitRelayBurn({mailIdHex, nowSec});
  return jsonResponse(200, {});
}

/**
 * Handles operator-only instance data export/import endpoints outside
 * /_shyake/v1/ (SPEC.md §16.3, DECISIONS.md D32). Disabled unless
 * SHYAKE_ADMIN_TOKEN is explicitly configured.
 */
export async function handleAdminRequest(params: {
  request: Request;
  rawPathAndQuery: string;
  config: InstanceConfig;
  stub: DurableObjectStub<ShyakeInstance>;
  nowSec: number;
}): Promise<{endpoint: string; response: Response} | null> {
  const {request, rawPathAndQuery, config, stub, nowSec} = params;
  if (
    rawPathAndQuery !== '/_admin/export' &&
    rawPathAndQuery !== '/_admin/import'
  ) {
    return null;
  }

  // DECISIONS.md D32: disabled unless operator sets SHYAKE_ADMIN_TOKEN.
  if (config.adminToken === null) {
    return null;
  }

  const endpoint =
    rawPathAndQuery === '/_admin/export' ? 'ADMIN export' : 'ADMIN import';

  const authHeader = request.headers.get('authorization') ?? '';
  const bearerPrefix = 'Bearer ';
  if (!authHeader.startsWith(bearerPrefix)) {
    return {
      endpoint,
      response: jsonResponse(401, {
        error: 'auth_failed',
        message: 'Unauthorized.',
      }),
    };
  }
  const provided = authHeader.slice(bearerPrefix.length);
  if (!(await timingSafeEqualStrings(provided, config.adminToken))) {
    return {
      endpoint,
      response: jsonResponse(401, {
        error: 'auth_failed',
        message: 'Unauthorized.',
      }),
    };
  }

  if (rawPathAndQuery === '/_admin/export' && request.method === 'GET') {
    const res = await stub.exportInstance(config.host, nowSec);
    if (!res.ok) {
      return {
        endpoint,
        response: jsonResponse(res.status, {
          error: 'internal_error',
          message: res.message,
        }),
      };
    }
    return {
      endpoint,
      response: new Response(res.data, {
        status: 200,
        headers: {'content-type': 'application/octet-stream'},
      }),
    };
  }

  if (rawPathAndQuery === '/_admin/import' && request.method === 'POST') {
    const body = await readRequestBody(
      request,
      MAX_ADMIN_IMPORT_BYTES,
      'bad_request',
    );
    const res = await stub.importInstance(body, config.host);
    if (!res.ok) {
      return {
        endpoint,
        response: jsonResponse(res.status, {
          error: 'bad_request',
          message: res.message,
        }),
      };
    }
    return {endpoint, response: jsonResponse(200, {})};
  }

  return {
    endpoint,
    response: jsonResponse(405, {
      error: 'bad_request',
      message: 'Method not allowed.',
    }),
  };
}
