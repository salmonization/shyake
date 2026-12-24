import {asciiLower, isAddress, isHost} from './address';
import {Writer, concat, utf8} from './bytes';
import {sha256} from './crypto';

/** A request target that matches the grammar of SPEC.md §9.1. */
export interface Target {
  segments: string[];
  params: Map<string, string>;
  duplicateParam: boolean;
}

const segmentRe = /^[A-Za-z0-9\-._~@:]+$/;

/** Parses a request target after the base URL (SPEC.md §9.1), or null. */
export function parseTarget(t: string): Target | null {
  const q = t.indexOf('?');
  const path = q < 0 ? t : t.slice(0, q);
  const segments = path.split('/');
  for (const s of segments) {
    if (!segmentRe.test(s) || s === '.' || s === '..') return null;
  }
  const params = new Map<string, string>();
  let duplicateParam = false;
  if (q >= 0) {
    for (const p of t.slice(q + 1).split('&')) {
      const parts = p.split('=');
      if (parts.length !== 2) return null;
      const [name, value] = parts;
      if (!segmentRe.test(name) || !segmentRe.test(value)) return null;
      if (params.has(name)) duplicateParam = true;
      params.set(name, value);
    }
  }
  return {segments, params, duplicateParam};
}

/**
 * Whether an `Upgrade` value is the single token `websocket`, compared
 * without regard to ASCII case (SPEC.md §9.6).
 */
export function isWebSocketUpgrade(v: string | null): boolean {
  return v !== null && asciiLower(v) === 'websocket';
}

export type KeyKind = 'identity' | 'recovery';

const METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE']);

/** The bytes a request signature covers (SPEC.md §9.3). */
export interface SignedRequest {
  method: string;
  host: string;
  path: string;
  address: string;
  key: KeyKind;
  time: bigint;
  bodyHash: Uint8Array;
}

/** Encodes the signing bytes of SPEC.md §9.3, or throws for fields that no
 * client may sign. */
export function requestSigningBytes(r: SignedRequest): Uint8Array {
  if (!METHODS.has(r.method)) throw new RangeError('method');
  if (!isHost(r.host)) throw new RangeError('host');
  if (parseTarget(r.path) === null) throw new RangeError('path');
  if (!isAddress(r.address)) throw new RangeError('address');
  if (r.key !== 'identity' && r.key !== 'recovery') {
    throw new RangeError('key');
  }
  return new Writer()
    .ascii8(r.method)
    .ascii8(r.host)
    .var16(utf8(r.path))
    .ascii8(r.address)
    .u8(r.key === 'identity' ? 1 : 2)
    .u64(r.time)
    .bytes(r.bodyHash)
    .finish();
}

const powLabel = utf8('shyake/v1/pow');

/** The proof-of-work hash of SPEC.md §13.1. */
export function powHash(
  challenge: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  return sha256(concat(powLabel, challenge, nonce));
}

export function leadingZeroBits(h: Uint8Array): number {
  let n = 0;
  for (const b of h) {
    if (b === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(b) - 24;
  }
  return n;
}

/** Whether a 16-byte nonce meets bits for challenge (SPEC.md §13.1). */
export async function powValid(
  challenge: Uint8Array,
  nonce: Uint8Array,
  bits: number,
): Promise<boolean> {
  if (nonce.length !== 16) return false;
  return leadingZeroBits(await powHash(challenge, nonce)) >= bits;
}

/** The bytes a login to the notification channel signs (SPEC.md §9.6). */
export function notifyLoginBytes(
  host: string,
  address: string,
  challenge: Uint8Array,
): Uint8Array {
  return new Writer().ascii8(host).ascii8(address).bytes(challenge).finish();
}
