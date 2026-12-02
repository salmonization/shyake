// SPEC.md §4.1.4, §4.1.5, §4.1.7, §5.7, §6.5.

import {
  CTX_ENVELOPE,
  ML_DSA_87_SIGNATURE_LEN,
  ML_KEM_1024_CIPHERTEXT_LEN,
  sha256,
  verifyMlDsa87,
} from '../crypto';
import {parseCanonicalAddress} from './address';
import {ByteReader, ByteWriter, DecodeError} from './bytes';
import {isValidSealedContentLength} from './padme';

const MAGIC = [0x53, 0x48, 0x59, 0x45] as const;
const VERSION = 1;
const KEM_KEY_ID_LEN = 8;
const WRAPPED_KEY_LEN = 48;

/** Decoded Key Slot inside an Envelope (SPEC.md §4.1.5, §6.5). */
export interface KeySlot {
  readonly kemKeyId: Uint8Array;
  readonly kemCiphertext: Uint8Array;
  readonly wrappedKey: Uint8Array;
}

/** Decoded Envelope (SPEC.md §6.5). */
export interface Envelope {
  readonly sender: string;
  readonly recipient: string;
  readonly createdAt: bigint;
  readonly recipientSlot: KeySlot;
  readonly senderSlot: KeySlot;
  readonly sealedContent: Uint8Array;
  readonly signature: Uint8Array;
  readonly headerBytes: Uint8Array;
  readonly signedBytes: Uint8Array;
}

function readKeySlot(r: ByteReader): KeySlot {
  const kemKeyId = r.readBytes(KEM_KEY_ID_LEN);
  const kemCiphertext = r.readBytes(ML_KEM_1024_CIPHERTEXT_LEN);
  const wrappedKey = r.readBytes(WRAPPED_KEY_LEN);
  return {kemKeyId, kemCiphertext, wrappedKey};
}

function writeKeySlot(w: ByteWriter, slot: KeySlot): void {
  if (
    slot.kemKeyId.byteLength !== KEM_KEY_ID_LEN ||
    slot.kemCiphertext.byteLength !== ML_KEM_1024_CIPHERTEXT_LEN ||
    slot.wrappedKey.byteLength !== WRAPPED_KEY_LEN
  ) {
    throw new DecodeError('length');
  }
  w.writeBytes(slot.kemKeyId);
  w.writeBytes(slot.kemCiphertext);
  w.writeBytes(slot.wrappedKey);
}

/** Decodes an Envelope strictly, enforcing Padmé length rules (SPEC.md §6.1, §6.5). */
export function decodeEnvelope(raw: Uint8Array): Envelope {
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
  const senderStr = r.readAscii8();
  const sender = parseCanonicalAddress(senderStr).canonical;
  const recipientStr = r.readAscii8();
  const recipient = parseCanonicalAddress(recipientStr).canonical;
  const createdAt = r.readU64();
  const headerEnd = r.offset;

  const recipientSlot = readKeySlot(r);
  const senderSlot = readKeySlot(r);
  const sealedContent = r.readVar32();
  if (!isValidSealedContentLength(sealedContent.byteLength)) {
    throw new DecodeError('sealed_content_length');
  }
  const signedEnd = r.offset;
  const signature = r.readBytes(ML_DSA_87_SIGNATURE_LEN);
  r.ensureEOF();

  return {
    sender,
    recipient,
    createdAt,
    recipientSlot,
    senderSlot,
    sealedContent,
    signature,
    headerBytes: raw.slice(0, headerEnd),
    signedBytes: raw.slice(0, signedEnd),
  };
}

/** Encodes an Envelope canonically (SPEC.md §6.5). */
export function encodeEnvelope(env: {
  sender: string;
  recipient: string;
  createdAt: bigint;
  recipientSlot: KeySlot;
  senderSlot: KeySlot;
  sealedContent: Uint8Array;
  signature: Uint8Array;
}): Uint8Array {
  const sender = parseCanonicalAddress(env.sender).canonical;
  const recipient = parseCanonicalAddress(env.recipient).canonical;
  if (!isValidSealedContentLength(env.sealedContent.byteLength)) {
    throw new DecodeError('sealed_content_length');
  }
  if (env.signature.byteLength !== ML_DSA_87_SIGNATURE_LEN) {
    throw new DecodeError('length');
  }
  const w = new ByteWriter();
  w.writeBytes(new Uint8Array(MAGIC));
  w.writeU8(VERSION);
  w.writeAscii8(sender);
  w.writeAscii8(recipient);
  w.writeU64(env.createdAt);
  writeKeySlot(w, env.recipientSlot);
  writeKeySlot(w, env.senderSlot);
  w.writeVar32(env.sealedContent);
  w.writeBytes(env.signature);
  return w.toUint8Array();
}

/** Computes the 32-byte Mail ID: SHA-256 over the complete encoded envelope (§5.7). */
export async function computeMailId(
  envelopeBytes: Uint8Array,
): Promise<Uint8Array> {
  return sha256(envelopeBytes);
}

/** Verifies an Envelope's ML-DSA-87 signature with the sender's identity key (§6.5). */
export async function verifyEnvelopeSignature(
  envelope: Envelope,
  senderIdentityKey: Uint8Array,
): Promise<boolean> {
  return verifyMlDsa87(
    senderIdentityKey,
    envelope.signedBytes,
    envelope.signature,
    CTX_ENVELOPE,
  );
}
