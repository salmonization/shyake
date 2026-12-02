// SPEC.md §9.1, §9.3.

import {CTX_REQUEST, sha256, verifyMlDsa87} from '../crypto';
import {parseCanonicalAddress, parseCanonicalHost} from './address';
import {ByteWriter, DecodeError} from './bytes';

/** Supported HTTP methods for Shyake endpoints (SPEC.md §9.3, §9.5). */
export type RequestMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

/** Key selector for Shyake-Key header (SPEC.md §9.3). */
export type RequestKeyKind = 'identity' | 'recovery';

/** Parsed and validated request target (SPEC.md §9.1). */
export interface ParsedTarget {
  readonly raw: string;
  readonly path: string;
  readonly segments: readonly string[];
  readonly query: ReadonlyMap<string, string>;
}

/** Input fields for request signing bytes (SPEC.md §9.3). */
export interface RequestSigningInput {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly address: string;
  readonly key: string;
  readonly time: bigint;
  readonly bodyHash: Uint8Array;
}

const VALID_METHODS = new Set<string>(['GET', 'POST', 'PUT', 'DELETE']);

function isPchar(c: number): boolean {
  return (
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    (c >= 0x30 && c <= 0x39) ||
    c === 0x2d ||
    c === 0x2e ||
    c === 0x5f ||
    c === 0x7e ||
    c === 0x40 ||
    c === 0x3a
  );
}

function isAllPchar(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    if (!isPchar(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

/**
 * Validates a raw request target after /_shyake/v1/ against the ABNF grammar
 * of SPEC.md §9.1 without decoding or normalizing it.
 */
export function parseRequestTarget(
  raw: string,
  options?: {allowDuplicateQueryParams?: boolean},
): ParsedTarget {
  if (raw.length === 0 || raw.length > 0xffff) {
    throw new DecodeError('bad_target');
  }
  const qIdx = raw.indexOf('?');
  let pathPart = raw;
  let queryPart: string | null = null;
  if (qIdx !== -1) {
    if (raw.indexOf('?', qIdx + 1) !== -1) {
      throw new DecodeError('bad_target');
    }
    pathPart = raw.slice(0, qIdx);
    queryPart = raw.slice(qIdx + 1);
    if (queryPart.length === 0) {
      throw new DecodeError('bad_target');
    }
  }

  if (pathPart.length === 0) {
    throw new DecodeError('bad_target');
  }
  const segments = pathPart.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..' || !isAllPchar(seg)) {
      throw new DecodeError('bad_target');
    }
  }

  const query = new Map<string, string>();
  if (queryPart !== null) {
    const pairs = queryPart.split('&');
    for (const pair of pairs) {
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1 || pair.indexOf('=', eqIdx + 1) !== -1) {
        throw new DecodeError('bad_target');
      }
      const k = pair.slice(0, eqIdx);
      const v = pair.slice(eqIdx + 1);
      if (!isAllPchar(k) || !isAllPchar(v)) {
        throw new DecodeError('bad_target');
      }
      if (!options?.allowDuplicateQueryParams && query.has(k)) {
        throw new DecodeError('duplicate_param');
      }
      query.set(k, v);
    }
  }

  return {raw, path: pathPart, segments, query};
}

/** Encodes the canonical signing bytes for an HTTP request (SPEC.md §9.3). */
export function encodeRequestSigningBytes(
  input: RequestSigningInput,
): Uint8Array {
  if (!VALID_METHODS.has(input.method)) {
    throw new DecodeError('bad_method');
  }
  const host = parseCanonicalHost(input.host).canonical;
  // SPEC.md §9.3: path matches target grammar of §9.1.
  parseRequestTarget(input.path, {allowDuplicateQueryParams: true});
  const address = parseCanonicalAddress(input.address).canonical;

  let keyByte: number;
  if (input.key === 'identity') {
    keyByte = 1;
  } else if (input.key === 'recovery') {
    keyByte = 2;
  } else {
    throw new DecodeError('bad_key');
  }

  if (input.bodyHash.byteLength !== 32) {
    throw new DecodeError('length');
  }

  const w = new ByteWriter();
  w.writeAscii8(input.method);
  w.writeAscii8(host);
  w.writeText16(input.path);
  w.writeAscii8(address);
  w.writeU8(keyByte);
  w.writeU64(input.time);
  w.writeBytes(input.bodyHash);
  return w.toUint8Array();
}

/** Verifies an HTTP request ML-DSA-87 signature (SPEC.md §9.3). */
export async function verifyRequestSignature(
  input: RequestSigningInput,
  signature: Uint8Array,
  publicKey: Uint8Array,
): Promise<boolean> {
  const bytes = encodeRequestSigningBytes(input);
  return verifyMlDsa87(publicKey, bytes, signature, CTX_REQUEST);
}

/** Computes the SHA-256 hash of a request body (empty bytes when absent) (§9.3). */
export async function hashRequestBody(body: Uint8Array): Promise<Uint8Array> {
  return sha256(body);
}
