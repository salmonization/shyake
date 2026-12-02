// SPEC.md §4.1.3, §6.4, §7.2.

import {
  CTX_ENDORSEMENT,
  ML_DSA_87_SIGNATURE_LEN,
  ML_KEM_1024_PUBLIC_KEY_LEN,
  sha256,
  verifyMlDsa87,
} from '../crypto';
import {ByteReader, ByteWriter, DecodeError} from './bytes';
import {checkMlKem1024EncapsKey} from './mlkem_check';

const MAGIC = [0x53, 0x48, 0x59, 0x4e] as const;
const VERSION = 1;

/** Maximum endorsement validity period: 90 days in seconds (SPEC.md §7.2). */
export const MAX_ENDORSEMENT_VALIDITY_SEC = 90n * 86400n;

/** Clock skew tolerance in seconds (SPEC.md §7.2). */
export const ENDORSEMENT_CLOCK_SKEW_SEC = 300n;

/** Encoded Key Endorsement size in bytes (SPEC.md §6.4). */
export const ENDORSEMENT_SIZE = 6216;

/** Decoded Key Endorsement (SPEC.md §6.4). */
export interface KeyEndorsement {
  readonly kemKey: Uint8Array;
  readonly notBefore: bigint;
  readonly notAfter: bigint;
  readonly signature: Uint8Array;
  readonly signedBytes: Uint8Array;
}

/** Decodes a Key Endorsement strictly (SPEC.md §6.1, §6.4). */
export function decodeEndorsement(raw: Uint8Array): KeyEndorsement {
  const r = new ByteReader(raw);
  const magic = r.readBytes(4);
  if (
    magic[0] !== MAGIC[0] ||
    magic[1] !== MAGIC[1] ||
    magic[2] !== MAGIC[2] ||
    magic[3] !== MAGIC[3]
  ) {
    throw new DecodeError('bad_magic');
  }
  const version = r.readU8();
  if (version !== VERSION) {
    throw new DecodeError('bad_version');
  }
  const kemKey = r.readBytes(ML_KEM_1024_PUBLIC_KEY_LEN);
  const notBefore = r.readU64();
  const notAfter = r.readU64();
  const signedEnd = r.offset;
  const signature = r.readBytes(ML_DSA_87_SIGNATURE_LEN);
  r.ensureEOF();

  if (notAfter <= notBefore) {
    throw new DecodeError('not_after_before_not_before');
  }
  if (!checkMlKem1024EncapsKey(kemKey)) {
    throw new DecodeError('kem_key_check');
  }

  return {
    kemKey,
    notBefore,
    notAfter,
    signature,
    signedBytes: raw.slice(0, signedEnd),
  };
}

/** Encodes a Key Endorsement canonically (SPEC.md §6.4). */
export function encodeEndorsement(e: {
  kemKey: Uint8Array;
  notBefore: bigint;
  notAfter: bigint;
  signature: Uint8Array;
}): Uint8Array {
  if (e.notAfter <= e.notBefore) {
    throw new DecodeError('not_after_before_not_before');
  }
  if (!checkMlKem1024EncapsKey(e.kemKey)) {
    throw new DecodeError('kem_key_check');
  }
  if (e.signature.byteLength !== ML_DSA_87_SIGNATURE_LEN) {
    throw new DecodeError('length');
  }
  const w = new ByteWriter();
  w.writeBytes(new Uint8Array(MAGIC));
  w.writeU8(VERSION);
  w.writeBytes(e.kemKey);
  w.writeU64(e.notBefore);
  w.writeU64(e.notAfter);
  w.writeBytes(e.signature);
  return w.toUint8Array();
}

/** Computes the 8-byte kem_key_id: first 8 bytes of SHA-256(kem_key) (§5.7). */
export async function computeKemKeyId(kemKey: Uint8Array): Promise<Uint8Array> {
  const hash = await sha256(kemKey);
  return hash.slice(0, 8);
}

/**
 * Verifies a Key Endorsement's max_validity rule and ML-DSA-87 signature
 * against an identity public key (SPEC.md §6.4, §7.2).
 */
export async function verifyEndorsement(
  endorsement: KeyEndorsement,
  identityKey: Uint8Array,
): Promise<
  {ok: true} | {ok: false; reason: 'validity_too_long' | 'signature_invalid'}
> {
  if (
    endorsement.notAfter - endorsement.notBefore >
    MAX_ENDORSEMENT_VALIDITY_SEC
  ) {
    return {ok: false, reason: 'validity_too_long'};
  }
  const valid = await verifyMlDsa87(
    identityKey,
    endorsement.signedBytes,
    endorsement.signature,
    CTX_ENDORSEMENT,
  );
  if (!valid) {
    return {ok: false, reason: 'signature_invalid'};
  }
  return {ok: true};
}

/** Checks sender-side endorsement validity window with 300s skew (SPEC.md §7.2). */
export function isEndorsementInValidityWindow(
  notBefore: bigint,
  notAfter: bigint,
  now: bigint,
): boolean {
  return (
    now + ENDORSEMENT_CLOCK_SKEW_SEC >= notBefore &&
    now <= notAfter + ENDORSEMENT_CLOCK_SKEW_SEC
  );
}

/**
 * Checks instance-side endorsement upload times: rejects expired not_after or
 * not_before more than 300 seconds in the future (SPEC.md §9.5.4).
 */
export function isEndorsementTimeAcceptableForUpload(
  notBefore: bigint,
  notAfter: bigint,
  now: bigint,
): boolean {
  return notAfter >= now && notBefore <= now + ENDORSEMENT_CLOCK_SKEW_SEC;
}
