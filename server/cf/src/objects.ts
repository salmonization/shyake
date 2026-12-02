import {DecodeError, Reader, Writer} from './bytes';
import {PUBLIC_KEY_SIZE, SIGNATURE_SIZE, sha256, verify} from './crypto';

export const KEM_KEY_SIZE = 1568;
export const ENDORSEMENT_SIZE = 6216;
const KEY_SLOT_SIZE = 8 + 1568 + 48;
const TAG_SIZE = 16;

/** SPEC.md §7.2. */
export const MAX_VALIDITY = 90n * 24n * 3600n;

/** A Key Endorsement (SPEC.md §6.4). */
export interface Endorsement {
  kemKey: Uint8Array;
  notBefore: bigint;
  notAfter: bigint;
  signed: Uint8Array;
  signature: Uint8Array;
}

/** An Envelope (SPEC.md §6.5). */
export interface Envelope {
  sender: string;
  recipient: string;
  createdAt: bigint;
  recipientSlot: Uint8Array;
  senderSlot: Uint8Array;
  sealedContent: Uint8Array;
  signed: Uint8Array;
  signature: Uint8Array;
}

/** A Burn Statement (SPEC.md §6.7). */
export interface BurnStatement {
  mailId: Uint8Array;
  actor: string;
  issuedAt: bigint;
  signed: Uint8Array;
  signature: Uint8Array;
}

/** An Identity Replacement Statement (SPEC.md §6.8). */
export interface ReplacementStatement {
  address: string;
  oldFingerprint: Uint8Array;
  newIdentityKey: Uint8Array;
  newRecoveryKey: Uint8Array;
  issuedAt: bigint;
  signed: Uint8Array;
  signature: Uint8Array;
}

/**
 * The encapsulation key check of FIPS 203, Section 7.2: every 12-bit
 * coefficient of the encoded vector is below q = 3329.
 */
export function kemKeyValid(ek: Uint8Array): boolean {
  if (ek.length !== KEM_KEY_SIZE) return false;
  for (let i = 0; i < 1536; i += 3) {
    const a = ek[i] | ((ek[i + 1] & 0x0f) << 8);
    const b = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
    if (a >= 3329 || b >= 3329) return false;
  }
  return true;
}

/** The Padmé function of SPEC.md §6.6. */
export function padme(l: number): number {
  const e = 31 - Math.clz32(l);
  const s = 32 - Math.clz32(e);
  const step = 2 ** Math.max(e - s, 0);
  return Math.ceil(l / step) * step;
}

/** The rule of SPEC.md §6.5 on the length of sealed content. */
export function sealedLengthValid(sealedLength: number): boolean {
  const p = sealedLength - TAG_SIZE;
  return p >= 1024 && padme(p) === p;
}

function signedPart(buf: Uint8Array, r: Reader) {
  if (r.remaining < SIGNATURE_SIZE) throw new DecodeError('truncated');
  if (r.remaining > SIGNATURE_SIZE) throw new DecodeError('trailing_bytes');
  return {
    signed: buf.subarray(0, buf.length - SIGNATURE_SIZE),
    signature: r.bytes(SIGNATURE_SIZE),
  };
}

export function decodeEndorsement(buf: Uint8Array): Endorsement {
  const r = new Reader(buf);
  r.magic('SHYN');
  const kemKey = r.bytes(KEM_KEY_SIZE);
  const notBefore = r.u64();
  const notAfter = r.u64();
  const s = signedPart(buf, r);
  if (notAfter <= notBefore) {
    throw new DecodeError('not_after_before_not_before');
  }
  if (!kemKeyValid(kemKey)) throw new DecodeError('kem_key_check');
  return {kemKey, notBefore, notAfter, ...s};
}

export function encodeEndorsement(e: Endorsement): Uint8Array {
  return new Writer()
    .magic('SHYN')
    .bytes(e.kemKey)
    .u64(e.notBefore)
    .u64(e.notAfter)
    .bytes(e.signature)
    .finish();
}

export function decodeEnvelope(buf: Uint8Array): Envelope {
  const r = new Reader(buf);
  r.magic('SHYE');
  const sender = r.address();
  const recipient = r.address();
  const createdAt = r.u64();
  const recipientSlot = r.bytes(KEY_SLOT_SIZE);
  const senderSlot = r.bytes(KEY_SLOT_SIZE);
  const sealedContent = r.var32();
  const s = signedPart(buf, r);
  if (!sealedLengthValid(sealedContent.length)) {
    throw new DecodeError('sealed_content_length');
  }
  return {
    sender,
    recipient,
    createdAt,
    recipientSlot,
    senderSlot,
    sealedContent,
    ...s,
  };
}

export function encodeEnvelope(e: Envelope): Uint8Array {
  return new Writer()
    .magic('SHYE')
    .ascii8(e.sender)
    .ascii8(e.recipient)
    .u64(e.createdAt)
    .bytes(e.recipientSlot)
    .bytes(e.senderSlot)
    .var32(e.sealedContent)
    .bytes(e.signature)
    .finish();
}

export function decodeBurn(buf: Uint8Array): BurnStatement {
  const r = new Reader(buf);
  r.magic('SHYB');
  const mailId = r.bytes(32);
  const actor = r.address();
  const issuedAt = r.u64();
  return {mailId, actor, issuedAt, ...signedPart(buf, r)};
}

export function encodeBurn(b: BurnStatement): Uint8Array {
  return new Writer()
    .magic('SHYB')
    .bytes(b.mailId)
    .ascii8(b.actor)
    .u64(b.issuedAt)
    .bytes(b.signature)
    .finish();
}

export function decodeReplacement(buf: Uint8Array): ReplacementStatement {
  const r = new Reader(buf);
  r.magic('SHYR');
  const address = r.address();
  const oldFingerprint = r.bytes(32);
  const newIdentityKey = r.bytes(PUBLIC_KEY_SIZE);
  const newRecoveryKey = r.bytes(PUBLIC_KEY_SIZE);
  const issuedAt = r.u64();
  return {
    address,
    oldFingerprint,
    newIdentityKey,
    newRecoveryKey,
    issuedAt,
    ...signedPart(buf, r),
  };
}

export function encodeReplacement(s: ReplacementStatement): Uint8Array {
  return new Writer()
    .magic('SHYR')
    .ascii8(s.address)
    .bytes(s.oldFingerprint)
    .bytes(s.newIdentityKey)
    .bytes(s.newRecoveryKey)
    .u64(s.issuedAt)
    .bytes(s.signature)
    .finish();
}

export function verifyEndorsement(e: Endorsement, key: Uint8Array) {
  return verify(key, e.signed, e.signature, 'shyake/v1/endorsement');
}

export function verifyEnvelope(e: Envelope, key: Uint8Array) {
  return verify(key, e.signed, e.signature, 'shyake/v1/envelope');
}

export function verifyBurn(b: BurnStatement, key: Uint8Array) {
  return verify(key, b.signed, b.signature, 'shyake/v1/burn');
}

export function verifyReplacement(s: ReplacementStatement, key: Uint8Array) {
  return verify(key, s.signed, s.signature, 'shyake/v1/replace');
}

/** SPEC.md §4.1.7. */
export function mailIdOf(envelope: Uint8Array): Promise<Uint8Array> {
  return sha256(envelope);
}

/** Whether now is in the validity period, with the skew of SPEC.md §7.2. */
export function endorsementCurrent(e: Endorsement, now: bigint): boolean {
  return e.notBefore <= now + 300n && now <= e.notAfter + 300n;
}
