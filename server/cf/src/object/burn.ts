// SPEC.md §6.7, §11.

import {
  CTX_BURN,
  ML_DSA_87_SIGNATURE_LEN,
  SHA256_LEN,
  verifyMlDsa87,
} from '../crypto';
import {parseCanonicalAddress} from './address';
import {ByteReader, ByteWriter, DecodeError} from './bytes';

const MAGIC = [0x53, 0x48, 0x59, 0x42] as const;
const VERSION = 1;

/** Decoded Burn Statement (SPEC.md §6.7). */
export interface BurnStatement {
  readonly mailId: Uint8Array;
  readonly actor: string;
  readonly issuedAt: bigint;
  readonly signature: Uint8Array;
  readonly signedBytes: Uint8Array;
}

/** Decodes a Burn Statement strictly (SPEC.md §6.1, §6.7). */
export function decodeBurnStatement(raw: Uint8Array): BurnStatement {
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
  const mailId = r.readBytes(SHA256_LEN);
  const actorStr = r.readAscii8();
  const actor = parseCanonicalAddress(actorStr).canonical;
  const issuedAt = r.readU64();
  const signedEnd = r.offset;
  const signature = r.readBytes(ML_DSA_87_SIGNATURE_LEN);
  r.ensureEOF();

  return {
    mailId,
    actor,
    issuedAt,
    signature,
    signedBytes: raw.slice(0, signedEnd),
  };
}

/** Encodes a Burn Statement canonically (SPEC.md §6.7). */
export function encodeBurnStatement(s: {
  mailId: Uint8Array;
  actor: string;
  issuedAt: bigint;
  signature: Uint8Array;
}): Uint8Array {
  if (s.mailId.byteLength !== SHA256_LEN) {
    throw new DecodeError('length');
  }
  const actor = parseCanonicalAddress(s.actor).canonical;
  if (s.signature.byteLength !== ML_DSA_87_SIGNATURE_LEN) {
    throw new DecodeError('length');
  }
  const w = new ByteWriter();
  w.writeBytes(new Uint8Array(MAGIC));
  w.writeU8(VERSION);
  w.writeBytes(s.mailId);
  w.writeAscii8(actor);
  w.writeU64(s.issuedAt);
  w.writeBytes(s.signature);
  return w.toUint8Array();
}

/** Verifies a Burn Statement signature with the actor's identity key (§6.7). */
export async function verifyBurnStatement(
  statement: BurnStatement,
  actorIdentityKey: Uint8Array,
): Promise<boolean> {
  return verifyMlDsa87(
    actorIdentityKey,
    statement.signedBytes,
    statement.signature,
    CTX_BURN,
  );
}
