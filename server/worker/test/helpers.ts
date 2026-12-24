import {SELF} from 'cloudflare:test';
import {Writer, toBase64url, utf8} from '../src/bytes';
import {fingerprint, sha256} from '../src/crypto';
import {padme} from '../src/objects';
import {leadingZeroBits, powHash, requestSigningBytes} from '../src/protocol';
import keys from '../../../conformance/vectors/keys.json';

export const HOST = 'eee.coffee';
const KEM_KEY = Uint8Array.fromHex(keys.ml_kem_1024[0].public_key);

export interface Account {
  address: string;
  identity: CryptoKeyPair;
  identityKey: Uint8Array;
  recovery: CryptoKeyPair;
  recoveryKey: Uint8Array;
}

let counter = 0;

async function keyPair(): Promise<[CryptoKeyPair, Uint8Array]> {
  const kp = (await crypto.subtle.generateKey({name: 'ML-DSA-87'}, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pub = await crypto.subtle.exportKey('raw-public', kp.publicKey);
  return [kp, new Uint8Array(pub as ArrayBuffer)];
}

export async function newAccount(local?: string): Promise<Account> {
  const [identity, identityKey] = await keyPair();
  const [recovery, recoveryKey] = await keyPair();
  local ??= `user_${Date.now() % 100000}_${counter++}`;
  return {
    address: `${local}@${HOST}`,
    identity,
    identityKey,
    recovery,
    recoveryKey,
  };
}

export async function sign(
  key: CryptoKey,
  context: string,
  data: Uint8Array,
): Promise<Uint8Array> {
  const sig = await crypto.subtle.sign(
    {name: 'ML-DSA-87', context: utf8(context)},
    key,
    data,
  );
  return new Uint8Array(sig);
}

export function now(): number {
  return Math.floor(Date.now() / 1000);
}

export async function endorsement(
  a: Account,
  notBefore = now(),
  identity = a.identity,
): Promise<Uint8Array> {
  const body = new Writer()
    .magic('SHYN')
    .bytes(KEM_KEY)
    .u64(BigInt(notBefore))
    .u64(BigInt(notBefore + 30 * 86400))
    .finish();
  const sig = await sign(identity.privateKey, 'shyake/v1/endorsement', body);
  return new Writer().bytes(body).bytes(sig).finish();
}

/** The largest padded length P of SPEC.md §6.5 in an envelope of size bytes. */
export function sealedFor(size: number, from: string, to: string): number {
  let p = size - (15 + from.length + to.length + 3248 + 4 + 16 + 4627);
  while (p > 1024 && padme(p) !== p) p--;
  return Math.max(p, 1024) + 16;
}

export async function envelope(
  from: Account,
  to: string,
  createdAt = now(),
  size = 0,
): Promise<Uint8Array> {
  const sealed = new Uint8Array(sealedFor(size, from.address, to));
  crypto.getRandomValues(sealed.subarray(0, 1024));
  const body = new Writer()
    .magic('SHYE')
    .ascii8(from.address)
    .ascii8(to)
    .u64(BigInt(createdAt))
    .bytes(crypto.getRandomValues(new Uint8Array(2 * 1624)))
    .var32(sealed)
    .finish();
  const sig = await sign(from.identity.privateKey, 'shyake/v1/envelope', body);
  return new Writer().bytes(body).bytes(sig).finish();
}

export async function burnStatement(
  actor: Account,
  mailId: Uint8Array,
): Promise<Uint8Array> {
  const body = new Writer()
    .magic('SHYB')
    .bytes(mailId)
    .ascii8(actor.address)
    .u64(BigInt(now()))
    .finish();
  const sig = await sign(actor.identity.privateKey, 'shyake/v1/burn', body);
  return new Writer().bytes(body).bytes(sig).finish();
}

export async function mintPow(challenge: Uint8Array, bits = 16) {
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce.subarray(0, 8));
  const view = new DataView(nonce.buffer);
  for (let i = 0; ; i++) {
    view.setUint32(12, i);
    if (leadingZeroBits(await powHash(challenge, nonce)) >= bits) return nonce;
  }
}

export interface Answer {
  status: number;
  body: Record<string, unknown>;
  retryAfter: string | null;
}

export async function call(
  method: string,
  path: string,
  opts: {
    as?: Account;
    key?: 'identity' | 'recovery';
    body?: unknown;
    pow?: Uint8Array;
    signal?: AbortSignal;
  } = {},
): Promise<Answer> {
  const body =
    opts.body === undefined
      ? new Uint8Array(0)
      : utf8(JSON.stringify(opts.body));
  const headers: Record<string, string> = {};
  if (opts.as) {
    const key = opts.key ?? 'identity';
    const time = now();
    const signed = requestSigningBytes({
      method,
      host: HOST,
      path,
      address: opts.as.address,
      key,
      time: BigInt(time),
      bodyHash: await sha256(body),
    });
    const pair = key === 'identity' ? opts.as.identity : opts.as.recovery;
    const sig = await sign(pair.privateKey, 'shyake/v1/request', signed);
    headers['shyake-address'] = opts.as.address;
    headers['shyake-key'] = key;
    headers['shyake-time'] = String(time);
    headers['shyake-signature'] = toBase64url(sig);
  }
  if (opts.pow) headers['shyake-pow'] = toBase64url(opts.pow);
  const res = await SELF.fetch(`https://${HOST}/_shyake/v1/${path}`, {
    method,
    headers,
    body: method === 'GET' || method === 'HEAD' ? undefined : body,
    signal: opts.signal,
  });
  return {
    status: res.status,
    body: await res.json(),
    retryAfter: res.headers.get('retry-after'),
  };
}

/** A registration with its proof of work done, to send later. */
export async function prepareRegister(
  a: Account,
  invite = 'many',
): Promise<() => Promise<Answer>> {
  const fp = await fingerprint(a.identityKey, a.recoveryKey);
  const pow = await mintPow(new Uint8Array([...fp, ...utf8(a.address)]));
  const body = {
    identity_key: toBase64url(a.identityKey),
    recovery_key: toBase64url(a.recoveryKey),
    endorsement: toBase64url(await endorsement(a)),
    invite,
  };
  return () => call('POST', 'accounts', {as: a, pow, body});
}

export async function register(a: Account, invite = 'many'): Promise<Answer> {
  return (await prepareRegister(a, invite))();
}

/** A submission with its proof of work done, to send later. */
export async function prepareSend(
  from: Account,
  env: Uint8Array,
): Promise<() => Promise<Answer>> {
  const pow = await mintPow(await sha256(env));
  const body = {envelope: toBase64url(env)};
  return () => call('POST', 'mail', {as: from, pow, body});
}

export async function send(from: Account, env: Uint8Array): Promise<Answer> {
  return (await prepareSend(from, env))();
}
