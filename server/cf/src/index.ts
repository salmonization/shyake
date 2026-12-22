import {canonicalHost, hostOf, isAddress, isHost} from './address';
import {
  DecodeError,
  equal,
  fromBase64url,
  toBase64url,
  toHex,
  utf8,
} from './bytes';
import {
  Config,
  ConfigEnv,
  ConfigError,
  descriptor,
  federationAllows,
  loadConfig,
} from './config';
import {SIGNATURE_SIZE, fingerprint, sha256, verify} from './crypto';
import {ApiError, ERRORS, ErrorCode, Result, fail, isErrorCode} from './errors';
import {BodyError, identityBody, parseIdentity} from './identity';
import {JsonError, Members, binary, parseJsonObject} from './json';
import {TooManyLinks, checkLinkToStore, parseLinks} from './link';
import {
  MAX_VALIDITY,
  decodeBurn,
  decodeEndorsement,
  decodeEnvelope,
  decodeReplacement,
  endorsementCurrent,
  verifyBurn,
  verifyEndorsement,
  verifyReplacement,
} from './objects';
import {contact, mayContact, outboundAllowed, readLimited} from './outbound';
import {
  KeyKind,
  Target,
  isWebSocketUpgrade,
  parseTarget,
  powValid,
  requestSigningBytes,
} from './protocol';
import {RateLimiter} from './ratelimit';
import {Auth, Entry, InstanceStore, Mail} from './store';

export {InstanceStore};

export interface Env extends ConfigEnv {
  SHYAKE_STORE: DurableObjectNamespace<InstanceStore>;
}

const BASE = '/_shyake/v1/';
const ADMIN = '/_shyake-admin/';
const WINDOW = 300;
/** SPEC.md §9.1. */
const SMALL_BODY = 65536;
const LINKS_BODY = 131072;
const METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE']);

interface Ctx {
  req: Request;
  cfg: Config;
  store: DurableObjectStub<InstanceStore>;
  target: Target;
  path: string;
  body: Uint8Array;
  now: number;
}

type Handler = (c: Ctx) => Promise<Response>;

interface Route {
  endpoint: string;
  handler: Handler;
  params?: string[];
  mailBody?: boolean;
  bodyLimit?: number;
}

function json(status: number, value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: {'content-type': 'application/json'},
  });
}

function errorResponse(
  code: ErrorCode,
  status: number = ERRORS[code][0],
  retryAfter?: number,
): Response {
  const headers: Record<string, string> = {'content-type': 'application/json'};
  if (retryAfter !== undefined) headers['retry-after'] = String(retryAfter);
  return new Response(JSON.stringify({error: code, message: ERRORS[code][1]}), {
    status,
    headers,
  });
}

function unwrap<T>(r: Result<T>): T {
  if ('error' in r) fail(r.error);
  return r.ok;
}

function body(c: Ctx): Members {
  try {
    return new Members(parseJsonObject(c.body));
  } catch {
    fail('bad_request');
  }
}

function member<T>(get: () => T): T {
  try {
    return get();
  } catch (e) {
    if (e instanceof JsonError) fail('bad_request');
    throw e;
  }
}

function object<T>(decode: () => T): T {
  try {
    return decode();
  } catch (e) {
    if (e instanceof DecodeError) fail('malformed_object');
    throw e;
  }
}

function within(t: bigint | number, now: number): boolean {
  const d = Number(t) - now;
  return d >= -WINDOW && d <= WINDOW;
}

/** SPEC.md §9.3: `Shyake-Time` is an integer of §9.1, without a leading zero. */
function isTime(t: string | null): t is string {
  return (
    t !== null &&
    /^(?:0|[1-9][0-9]{0,15})$/.test(t) &&
    Number.isSafeInteger(Number(t))
  );
}

function pathAddress(s: string): string {
  if (!isAddress(s)) fail('address_invalid');
  return s;
}

/** The checks of SPEC.md §9.3, in order. */
async function authenticate(
  c: Ctx,
  want: KeyKind,
  pathAddr?: string,
): Promise<Auth> {
  const h = c.req.headers;
  const address = h.get('shyake-address');
  const kind = h.get('shyake-key');
  const time = h.get('shyake-time');
  const sig = fromBase64url(h.get('shyake-signature') ?? '!');
  if (
    address === null ||
    !isAddress(address) ||
    (kind !== 'identity' && kind !== 'recovery') ||
    !isTime(time) ||
    sig === null ||
    sig.length !== SIGNATURE_SIZE
  ) {
    fail('auth_failed');
  }
  if (!within(Number(time), c.now)) fail('time_out_of_window');
  const account = unwrap(await c.store.lookup(address));
  if (account.state !== 'active') {
    fail(account.state === 'destroyed' ? 'account_destroyed' : 'auth_failed');
  }
  if (pathAddr !== undefined && pathAddr !== address) fail('auth_failed');
  const key = kind === 'identity' ? account.identityKey : account.recoveryKey;
  await checkSignature(c, address, kind, BigInt(time), key, sig);
  if (kind !== want) fail('auth_failed');
  limit(accounts, address, c.cfg.accountRateLimit);
  return {address, kind, key};
}

async function checkSignature(
  c: Ctx,
  address: string,
  kind: KeyKind,
  time: bigint,
  key: Uint8Array,
  sig: Uint8Array,
): Promise<void> {
  const signed = requestSigningBytes({
    method: c.req.method,
    host: c.cfg.host,
    path: c.path,
    address,
    key: kind,
    time,
    bodyHash: await sha256(c.body),
  });
  if (!(await verify(key, signed, sig, 'shyake/v1/request'))) {
    fail('auth_failed');
  }
}

function pow(header: string | null): Uint8Array {
  const nonce = fromBase64url(header ?? '!');
  if (nonce === null || nonce.length !== 16) fail('pow_invalid');
  return nonce;
}

async function checkPow(c: Ctx, challenge: Uint8Array, nonce: Uint8Array) {
  if (!(await powValid(challenge, nonce, c.cfg.powBits))) fail('pow_invalid');
}

/** SPEC.md §9.5.4: the checks on an endorsement after its signature. */
async function checkEndorsement(c: Ctx, raw: Uint8Array, key: Uint8Array) {
  const e = object(() => decodeEndorsement(raw));
  if (!(await verifyEndorsement(e, key))) fail('malformed_object');
  if (e.notAfter - e.notBefore > MAX_VALIDITY) fail('malformed_object');
  if (!endorsementCurrent(e, BigInt(c.now))) fail('time_out_of_window');
  return e;
}

async function getInstance(c: Ctx): Promise<Response> {
  return json(200, descriptor(c.cfg));
}

/** SPEC.md §9.5.2. */
async function getAccount(c: Ctx): Promise<Response> {
  const address = pathAddress(c.target.segments[1]);
  const host = hostOf(address);
  if (host === c.cfg.host) {
    const id = unwrap(await c.store.identity(address));
    return json(200, identityBody(id, descriptor(c.cfg)));
  }
  await authenticate(c, 'identity');
  if (!mayContact(c.cfg, host)) fail('federation_refused');
  const answer = await contact(c.cfg, host, `accounts/${address}`, {
    method: 'GET',
  });
  if (answer === null || !passesThrough(answer.status)) {
    fail('identity_unavailable');
  }
  return new Response(answer.body, {
    status: answer.status,
    headers: {'content-type': 'application/json'},
  });
}

function passesThrough(status: number): boolean {
  if (status >= 200 && status < 300) return true;
  return status >= 400 && status < 500 && status !== 408 && status !== 429;
}

/** SPEC.md §9.5.3, checks in the order of the section. */
async function register(c: Ctx): Promise<Response> {
  const m = body(c);
  const identityKey = member(() => binary(m.string('identity_key'), 2592));
  const recoveryKey = member(() => binary(m.string('recovery_key'), 2592));
  const endorsement = member(() => binary(m.string('endorsement')));
  const invite = member(() => m.string('invite', false));
  const address = c.req.headers.get('shyake-address');
  if (
    address === null ||
    !isAddress(address) ||
    hostOf(address) !== c.cfg.host
  ) {
    fail('address_invalid');
  }
  const fp = await fingerprint(identityKey, recoveryKey);
  const nonce = pow(c.req.headers.get('shyake-pow'));
  const challenge = new Uint8Array(32 + address.length);
  challenge.set(fp);
  challenge.set(utf8(address), 32);
  await checkPow(c, challenge, nonce);
  const kind = c.req.headers.get('shyake-key');
  const time = c.req.headers.get('shyake-time') ?? '';
  const sig = fromBase64url(c.req.headers.get('shyake-signature') ?? '!');
  if (
    (kind !== 'identity' && kind !== 'recovery') ||
    !isTime(time) ||
    sig === null ||
    sig.length !== SIGNATURE_SIZE
  ) {
    fail('auth_failed');
  }
  if (!within(Number(time), c.now)) fail('time_out_of_window');
  await checkSignature(c, address, kind, BigInt(time), identityKey, sig);
  if (kind !== 'identity') fail('auth_failed');
  const e = await checkEndorsement(c, endorsement, identityKey);
  unwrap(
    await c.store.register({
      address,
      identityKey,
      recoveryKey,
      endorsement,
      notBefore: e.notBefore,
      invite,
    }),
  );
  return json(201, {});
}

/** SPEC.md §9.5.4. */
async function putEndorsement(c: Ctx): Promise<Response> {
  const address = pathAddress(c.target.segments[1]);
  const m = body(c);
  const raw = member(() => binary(m.string('endorsement')));
  const auth = await authenticate(c, 'identity', address);
  const e = await checkEndorsement(c, raw, auth.key);
  unwrap(await c.store.putEndorsement(auth, raw, e.notBefore));
  return json(200, {});
}

/** SPEC.md §9.5.5. */
async function replaceIdentity(c: Ctx): Promise<Response> {
  const address = pathAddress(c.target.segments[1]);
  const m = body(c);
  const raw = member(() => binary(m.string('statement')));
  const endorsement = member(() => binary(m.string('endorsement')));
  const auth = await authenticate(c, 'recovery', address);
  const account = unwrap(await c.store.lookup(address));
  if (account.state !== 'active') fail('auth_failed');
  const s = object(() => decodeReplacement(raw));
  const fp = await fingerprint(account.identityKey, auth.key);
  if (
    s.address !== address ||
    toHex(s.oldFingerprint) !== toHex(fp) ||
    !(await verifyReplacement(s, auth.key))
  ) {
    fail('malformed_object');
  }
  const e = await checkEndorsement(c, endorsement, s.newIdentityKey);
  unwrap(
    await c.store.replace(auth, {
      oldIdentityKey: account.identityKey,
      statement: raw,
      newIdentityKey: s.newIdentityKey,
      newRecoveryKey: s.newRecoveryKey,
      endorsement,
      notBefore: e.notBefore,
    }),
  );
  return json(200, {});
}

/** SPEC.md §9.5.12: the count with the body, each link after §9.3. */
async function putLinks(c: Ctx): Promise<Response> {
  const address = pathAddress(c.target.segments[1]);
  const m = body(c);
  const links = member(() => {
    try {
      return parseLinks(m.array('links'));
    } catch (e) {
      if (e instanceof TooManyLinks) fail('malformed_object');
      throw e;
    }
  });
  const auth = await authenticate(c, 'identity', address);
  const id = unwrap(await c.store.identity(address));
  if (!equal(id.identityKey, auth.key)) fail('auth_failed');
  const known = new Set([
    toHex(await fingerprint(id.identityKey, id.recoveryKey)),
    ...id.replacements.map(r => toHex(decodeReplacement(r).oldFingerprint)),
  ]);
  for (const l of links) {
    if ((await checkLinkToStore(address, l, known)) !== null) {
      fail('malformed_object');
    }
  }
  unwrap(await c.store.putLinks(auth, links));
  return json(200, {});
}

/** SPEC.md §9.5.6. */
async function destroyAccount(c: Ctx): Promise<Response> {
  const address = pathAddress(c.target.segments[1]);
  const auth = await authenticate(c, 'recovery', address);
  unwrap(await c.store.destroy(auth));
  return json(200, {});
}

function checkSize(c: Ctx, env: Uint8Array): void {
  if (env.length > c.cfg.maxEnvelopeSize) fail('envelope_too_large');
}

async function decodeMail(env: Uint8Array, mailId: Uint8Array) {
  const e = object(() => decodeEnvelope(env));
  const mail: Mail = {
    mailId,
    envelope: env,
    sender: e.sender,
    recipient: e.recipient,
    createdAt: Number(e.createdAt),
  };
  return {e, mail};
}

/** SPEC.md §10.1 to §10.3. */
async function submitMail(c: Ctx): Promise<Response> {
  const m = body(c);
  const env = member(() => binary(m.string('envelope')));
  checkSize(c, env);
  const mailId = await sha256(env);
  await checkPow(c, mailId, pow(c.req.headers.get('shyake-pow')));
  const auth = await authenticate(c, 'identity');
  const {e, mail} = await decodeMail(env, mailId);
  if (e.sender !== auth.address) fail('malformed_object');
  if (!within(e.createdAt, c.now)) fail('time_out_of_window');
  const answer = {mail_id: toHex(mailId)};
  const host = hostOf(e.recipient);
  if (host === c.cfg.host) {
    const r = unwrap(await c.store.deliverLocal(auth, mail));
    return json(r.held ? 200 : 201, answer);
  }
  if (unwrap(await c.store.submission(auth, mail)).held) {
    return json(200, answer);
  }
  if (!mayContact(c.cfg, host)) fail('federation_refused');
  const nonce = pow(c.req.headers.get('shyake-pow'));
  const res = await contact(c.cfg, host, 'relay', {
    method: 'POST',
    body: JSON.stringify({envelope: toBase64url(env), pow: toBase64url(nonce)}),
  });
  if (res === null) fail('relay_unreachable');
  if (res.status >= 200 && res.status < 300) {
    unwrap(await c.store.storeSent(auth, mail));
    return json(201, answer);
  }
  const forwardable =
    (res.status >= 400 &&
      res.status < 500 &&
      res.status !== 408 &&
      res.status !== 429) ||
    res.status === 507;
  const code = forwardable ? errorCodeOf(res.body) : null;
  if (code === null) fail('relay_unreachable');
  throw new ApiError(code, res.status);
}

function errorCodeOf(b: Uint8Array): ErrorCode | null {
  try {
    const code = new Members(parseJsonObject(b)).string('error');
    return isErrorCode(code) ? code : null;
  } catch {
    return null;
  }
}

const cursorRe = /^[A-Za-z0-9._~-]{1,128}$/;

function intParam(
  c: Ctx,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const v = c.target.params.get(name);
  if (v === undefined) return fallback;
  if (!/^(?:0|[1-9][0-9]{0,5})$/.test(v)) fail('bad_request');
  const n = Number(v);
  if (n < min || n > max) fail('bad_request');
  return n;
}

/** SPEC.md §9.5.8. */
async function listMail(c: Ctx): Promise<Response> {
  const folder = c.target.params.get('folder');
  if (folder !== 'inbox' && folder !== 'sent') fail('bad_request');
  const after = c.target.params.get('after');
  if (after !== undefined && !cursorRe.test(after)) fail('bad_request');
  const limit = intParam(c, 'limit', 100, 1, 500);
  const wait = intParam(c, 'wait', 0, 0, 30);
  const auth = await authenticate(c, 'identity');
  if (wait === 0) {
    return json(
      200,
      unwrap(await c.store.listMail(auth, folder, after, limit, 0)),
    );
  }
  const res = await c.store.fetch('https://store/list', {
    method: 'POST',
    body: JSON.stringify({
      address: auth.address,
      kind: auth.kind,
      key: toBase64url(auth.key),
      folder,
      after: after ?? null,
      limit,
      wait,
    }),
    signal: c.req.signal,
  });
  const r = (await res.json()) as Result<{entries: Entry[]; cursor: string}>;
  return json(200, unwrap(r));
}

/** SPEC.md §9.5.9. */
async function getMail(c: Ctx): Promise<Response> {
  const id = c.target.segments[1];
  if (!/^[0-9a-f]{64}$/.test(id)) fail('bad_request');
  const auth = await authenticate(c, 'identity');
  const r = unwrap(await c.store.getMail(auth, Uint8Array.fromHex(id)));
  return json(200, {
    envelope: toBase64url(r.envelope),
    folders: r.folders,
    received_at: r.receivedAt,
  });
}

/** SPEC.md §11.1. */
async function burnMail(c: Ctx): Promise<Response> {
  const m = body(c);
  const raw = member(() => binary(m.string('statement')));
  const auth = await authenticate(c, 'identity');
  const s = object(() => decodeBurn(raw));
  if (s.actor !== auth.address || !(await verifyBurn(s, auth.key))) {
    fail('malformed_object');
  }
  const {relayTo} = unwrap(await c.store.burn(auth, raw, s.mailId));
  if (relayTo === null) return json(200, {relay: 'none'});
  if (!mayContact(c.cfg, relayTo)) return json(200, {relay: 'failed'});
  const res = await contact(c.cfg, relayTo, 'relay/burn', {
    method: 'POST',
    body: JSON.stringify({statement: toBase64url(raw)}),
  });
  if (res === null || res.status < 200 || res.status >= 300) {
    return json(200, {relay: 'failed'});
  }
  unwrap(await c.store.burnRelayed(s.mailId));
  return json(200, {relay: 'done'});
}

async function listBlocks(c: Ctx): Promise<Response> {
  const auth = await authenticate(c, 'identity');
  return json(200, {blocks: unwrap(await c.store.blocks(auth))});
}

function blockTarget(c: Ctx): string {
  const t = c.target.segments[1];
  if (!isAddress(t) && !isHost(t)) fail('address_invalid');
  return t;
}

async function putBlock(c: Ctx): Promise<Response> {
  const t = blockTarget(c);
  const auth = await authenticate(c, 'identity');
  unwrap(await c.store.setBlock(auth, t, true));
  return json(200, {});
}

async function deleteBlock(c: Ctx): Promise<Response> {
  const t = blockTarget(c);
  const auth = await authenticate(c, 'identity');
  unwrap(await c.store.setBlock(auth, t, false));
  return json(200, {});
}

/** Fetches an identity key from its own host (SPEC.md §10.4 step 8). */
async function remoteIdentityKey(c: Ctx, address: string) {
  const host = hostOf(address);
  if (!outboundAllowed(c.cfg, host)) fail('federation_refused');
  const answer = await contact(c.cfg, host, `accounts/${address}`, {
    method: 'GET',
  });
  if (answer === null || answer.status < 200 || answer.status >= 300) {
    fail('identity_unavailable');
  }
  try {
    return parseIdentity(answer.body, address).identityKey;
  } catch (e) {
    if (
      e instanceof JsonError ||
      e instanceof BodyError ||
      e instanceof DecodeError
    ) {
      fail('identity_unavailable');
    }
    throw e;
  }
}

/** SPEC.md §10.4, checks in order. */
async function receiveRelay(c: Ctx): Promise<Response> {
  const m = body(c);
  const env = member(() => binary(m.string('envelope')));
  const nonce = member(() => binary(m.string('pow')));
  checkSize(c, env);
  const mailId = await sha256(env);
  await checkPow(c, mailId, nonce);
  const {e, mail} = await decodeMail(env, mailId);
  if (hostOf(e.recipient) !== c.cfg.host) fail('account_not_found');
  const checks = unwrap(
    await c.store.relayChecks(e.recipient, e.sender, mailId),
  );
  const senderHost = hostOf(e.sender);
  if (senderHost === c.cfg.host || !federationAllows(c.cfg, senderHost)) {
    fail('federation_refused');
  }
  if (!within(e.createdAt, c.now)) fail('time_out_of_window');
  if (checks.burned) fail('burned');
  if (checks.blocked) fail('blocked');
  const key = await remoteIdentityKey(c, e.sender);
  unwrap(await c.store.storeInbox(mail, key));
  return json(201, {mail_id: toHex(mailId)});
}

/** SPEC.md §11.2. */
async function receiveBurn(c: Ctx): Promise<Response> {
  const m = body(c);
  const raw = member(() => binary(m.string('statement')));
  const s = object(() => decodeBurn(raw));
  const parties = unwrap(await c.store.heldParties(s.mailId));
  if (parties === null) return json(200, {});
  if (s.actor !== parties.sender && s.actor !== parties.recipient) {
    fail('not_a_party');
  }
  const host = hostOf(s.actor);
  if (host === c.cfg.host || !federationAllows(c.cfg, host)) {
    fail('federation_refused');
  }
  const key = await remoteIdentityKey(c, s.actor);
  if (!(await verifyBurn(s, key))) fail('malformed_object');
  unwrap(await c.store.burnRelayedIn(s.mailId, s.actor));
  return json(200, {});
}

/**
 * SPEC.md §9.6. The object accepts the WebSocket with the Hibernation API, so
 * that an open channel costs nothing while no mail arrives (D42).
 */
async function openChannel(c: Ctx): Promise<Response> {
  if (!isWebSocketUpgrade(c.req.headers.get('upgrade'))) fail('bad_request');
  return c.store.fetch('https://store/notify', {
    headers: {upgrade: 'websocket'},
  });
}

/** The endpoints of SPEC.md §9.5 and §9.6, by method and path shape. */
function route(method: string, segments: string[]): Route | null {
  const [a, b, c] = segments;
  const n = segments.length;
  const key = `${method} ${a}/${n}${c === undefined ? '' : '/' + c}`;
  switch (key) {
    case 'GET instance/1':
      return {endpoint: 'GET instance', handler: getInstance};
    case 'POST accounts/1':
      return {endpoint: 'POST accounts', handler: register};
    case 'GET accounts/2':
      return {endpoint: 'GET accounts/<address>', handler: getAccount};
    case 'DELETE accounts/2':
      return {endpoint: 'DELETE accounts/<address>', handler: destroyAccount};
    case 'PUT accounts/3/endorsement':
      return {
        endpoint: 'PUT accounts/<address>/endorsement',
        handler: putEndorsement,
      };
    case 'PUT accounts/3/links':
      return {
        endpoint: 'PUT accounts/<address>/links',
        handler: putLinks,
        bodyLimit: LINKS_BODY,
      };
    case 'POST accounts/3/replacement':
      return {
        endpoint: 'POST accounts/<address>/replacement',
        handler: replaceIdentity,
      };
    case 'POST mail/1':
      return {endpoint: 'POST mail', handler: submitMail, mailBody: true};
    case 'GET mail/1':
      return {
        endpoint: 'GET mail',
        handler: listMail,
        params: ['folder', 'after', 'limit', 'wait'],
      };
    case 'GET mail/2':
      return {endpoint: 'GET mail/<mail_id>', handler: getMail};
    case 'POST burn/1':
      return {endpoint: 'POST burn', handler: burnMail};
    case 'GET blocks/1':
      return {endpoint: 'GET blocks', handler: listBlocks};
    case 'PUT blocks/2':
      return {endpoint: 'PUT blocks/<target>', handler: putBlock};
    case 'DELETE blocks/2':
      return {endpoint: 'DELETE blocks/<target>', handler: deleteBlock};
    case 'GET notify/1':
      return {endpoint: 'GET notify', handler: openChannel};
    case 'POST relay/1':
      return {endpoint: 'POST relay', handler: receiveRelay, mailBody: true};
    case 'POST relay/2':
      return b === 'burn'
        ? {endpoint: 'POST relay/burn', handler: receiveBurn}
        : null;
  }
  return null;
}

/** The request target exactly as the Worker sees it (SPEC.md §9.1, D38). */
function splitUrl(url: string): {host: string; path: string} {
  const start = url.indexOf('://') + 3;
  const slash = url.indexOf('/', start);
  return {host: url.slice(start, slash), path: url.slice(slash)};
}

const clients = new RateLimiter();
const accounts = new RateLimiter();

/** SPEC.md §13.4: `429 rate_limited` with the seconds until the next window. */
function limit(limiter: RateLimiter, key: string, perMinute: number): void {
  if (perMinute === 0) return;
  const wait = limiter.wait(key, perMinute);
  if (wait > 0) throw new ApiError('rate_limited', 429, wait);
}

async function api(
  req: Request,
  env: Env,
  cfg: Config,
  path: string,
  log: {endpoint: string},
): Promise<Response> {
  const t = path.slice(BASE.length);
  const target = parseTarget(t);
  if (target === null) fail('bad_request');
  const r = route(req.method, target.segments);
  if (r === null || (r.handler === openChannel && !cfg.notify)) {
    fail('bad_request');
  }
  log.endpoint = r.endpoint;
  for (const name of target.params.keys()) {
    if (!r.params?.includes(name)) fail('bad_request');
  }
  if (target.duplicateParam) fail('bad_request');
  limit(clients, req.headers.get('cf-connecting-ip') ?? '', cfg.rateLimit);
  const bodyLimit = r.mailBody
    ? Math.ceil((cfg.maxEnvelopeSize * 4) / 3) + 4096
    : (r.bodyLimit ?? SMALL_BODY);
  const body = await readLimited(req, bodyLimit);
  if (body === null) fail(r.mailBody ? 'envelope_too_large' : 'bad_request');
  const id = env.SHYAKE_STORE.idFromName('instance');
  return r.handler({
    req,
    cfg,
    store: env.SHYAKE_STORE.get(id),
    target,
    path: t,
    body,
    now: Math.floor(Date.now() / 1000),
  });
}

async function secretMatches(given: string, secret: string) {
  const [a, b] = await Promise.all([sha256(utf8(given)), sha256(utf8(secret))]);
  return crypto.subtle.timingSafeEqual(a, b);
}

/**
 * The operator's export and import (SPEC.md §16.3), outside the API. Off
 * unless SHYAKE_ADMIN_SECRET holds at least 32 characters.
 */
async function admin(
  req: Request,
  env: Env,
  cfg: Config,
  path: string,
  log: {endpoint: string},
): Promise<Response> {
  const action = path.slice(ADMIN.length);
  if (
    cfg.adminSecret.length < 32 ||
    (action !== 'export' && action !== 'import')
  ) {
    return new Response('Not Found', {status: 404});
  }
  log.endpoint = `admin ${action}`;
  const auth = req.headers.get('authorization') ?? '';
  const given = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!(await secretMatches(given, cfg.adminSecret))) {
    return new Response('Unauthorized', {status: 401});
  }
  const store = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  if (action === 'export' && req.method === 'GET') {
    const stream = await store.exportData();
    return new Response(stream, {
      headers: {'content-type': 'application/octet-stream'},
    });
  }
  if (action === 'import' && req.method === 'POST' && req.body !== null) {
    const r = await store.importData(req.body);
    if ('ok' in r) return json(200, {records: r.ok});
    return json(400, {error: 'rejected', message: r.rejected});
  }
  return new Response('Method Not Allowed', {status: 405});
}

async function handle(
  req: Request,
  env: Env,
  log: {endpoint: string},
): Promise<Response> {
  let cfg: Config;
  try {
    cfg = loadConfig(env);
  } catch (e) {
    if (e instanceof ConfigError) {
      console.error(`configuration: ${e.message} is not valid`);
      return errorResponse('internal_error');
    }
    throw e;
  }
  const {host, path} = splitUrl(req.url);
  if (canonicalHost(host) !== cfg.host) return errorResponse('wrong_host');
  if (path.startsWith(BASE)) return api(req, env, cfg, path, log);
  if (path.startsWith(ADMIN)) return admin(req, env, cfg, path, log);
  return new Response('Not Found', {status: 404});
}

export default {
  async fetch(req, env): Promise<Response> {
    const method = METHODS.has(req.method) ? req.method : 'other';
    const log = {endpoint: `${method} other`};
    let res: Response;
    try {
      res = await handle(req, env, log);
    } catch (e) {
      if (e instanceof ApiError) {
        res = errorResponse(e.code, e.status, e.retryAfter);
      } else {
        console.error(
          `${log.endpoint}: ${e instanceof Error ? e.name : 'error'}`,
        );
        res = errorResponse('internal_error');
      }
    }
    console.log(`${log.endpoint} ${res.status}`);
    return res;
  },
} satisfies ExportedHandler<Env>;
