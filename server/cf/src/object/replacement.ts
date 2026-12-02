// SPEC.md §6.8, §7.5.

import {
  CTX_REPLACE,
  ML_DSA_87_PUBLIC_KEY_LEN,
  ML_DSA_87_SIGNATURE_LEN,
  SHA256_LEN,
  verifyMlDsa87,
} from '../crypto';
import {parseCanonicalAddress} from './address';
import {ByteReader, ByteWriter, DecodeError} from './bytes';

const MAGIC = [0x53, 0x48, 0x59, 0x52] as const;
const VERSION = 1;

/** Decoded Identity Replacement Statement (SPEC.md §6.8). */
export interface ReplacementStatement {
  readonly address: string;
  readonly oldFingerprint: Uint8Array;
  readonly newIdentityKey: Uint8Array;
  readonly newRecoveryKey: Uint8Array;
  readonly issuedAt: bigint;
  readonly signature: Uint8Array;
  readonly signedBytes: Uint8Array;
}

/** Decodes an Identity Replacement Statement strictly (SPEC.md §6.1, §6.8). */
export function decodeReplacementStatement(
  raw: Uint8Array,
): ReplacementStatement {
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
  const addrStr = r.readAscii8();
  const address = parseCanonicalAddress(addrStr).canonical;
  const oldFingerprint = r.readBytes(SHA256_LEN);
  const newIdentityKey = r.readBytes(ML_DSA_87_PUBLIC_KEY_LEN);
  const newRecoveryKey = r.readBytes(ML_DSA_87_PUBLIC_KEY_LEN);
  const issuedAt = r.readU64();
  const signedEnd = r.offset;
  const signature = r.readBytes(ML_DSA_87_SIGNATURE_LEN);
  r.ensureEOF();

  return {
    address,
    oldFingerprint,
    newIdentityKey,
    newRecoveryKey,
    issuedAt,
    signature,
    signedBytes: raw.slice(0, signedEnd),
  };
}

/** Encodes an Identity Replacement Statement canonically (SPEC.md §6.8). */
export function encodeReplacementStatement(s: {
  address: string;
  oldFingerprint: Uint8Array;
  newIdentityKey: Uint8Array;
  newRecoveryKey: Uint8Array;
  issuedAt: bigint;
  signature: Uint8Array;
}): Uint8Array {
  const address = parseCanonicalAddress(s.address).canonical;
  if (
    s.oldFingerprint.byteLength !== SHA256_LEN ||
    s.newIdentityKey.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN ||
    s.newRecoveryKey.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN ||
    s.signature.byteLength !== ML_DSA_87_SIGNATURE_LEN
  ) {
    throw new DecodeError('length');
  }
  const w = new ByteWriter();
  w.writeBytes(new Uint8Array(MAGIC));
  w.writeU8(VERSION);
  w.writeAscii8(address);
  w.writeBytes(s.oldFingerprint);
  w.writeBytes(s.newIdentityKey);
  w.writeBytes(s.newRecoveryKey);
  w.writeU64(s.issuedAt);
  w.writeBytes(s.signature);
  return w.toUint8Array();
}

/**
 * Verifies an Identity Replacement Statement signature against the old
 * recovery public key (SPEC.md §6.8).
 */
export async function verifyReplacementStatement(
  statement: ReplacementStatement,
  oldRecoveryKey: Uint8Array,
): Promise<boolean> {
  return verifyMlDsa87(
    oldRecoveryKey,
    statement.signedBytes,
    statement.signature,
    CTX_REPLACE,
  );
}
