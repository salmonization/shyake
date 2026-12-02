// SPEC.md §13.1.

import {PREFIX_POW, SHA256_LEN, sha256} from '../crypto';
import {parseCanonicalAddress} from './address';
import {concatBytes, decodeBase64Url, DecodeError, encodeUtf8} from './bytes';

/** Length of a proof-of-work nonce in bytes (SPEC.md §13.1). */
export const POW_NONCE_LEN = 16;

const POW_PREFIX = encodeUtf8(PREFIX_POW);

/** Decodes a proof-of-work nonce from strict unpadded base64url (§13.1). */
export function decodePowNonce(text: string): Uint8Array {
  const bytes = decodeBase64Url(text);
  if (bytes.byteLength !== POW_NONCE_LEN) {
    throw new DecodeError('length');
  }
  return bytes;
}

/** Builds the registration PoW challenge: fingerprint || address (SPEC.md §13.1). */
export function registrationPowChallenge(
  fingerprint: Uint8Array,
  address: string,
): Uint8Array {
  if (fingerprint.byteLength !== SHA256_LEN) {
    throw new DecodeError('length');
  }
  const canonical = parseCanonicalAddress(address).canonical;
  return concatBytes(fingerprint, encodeUtf8(canonical));
}

/** Computes SHA-256("shyake/v1/pow" || challenge || nonce) (SPEC.md §13.1). */
export async function computePowHash(
  challenge: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  if (nonce.byteLength !== POW_NONCE_LEN) {
    throw new DecodeError('length');
  }
  return sha256(POW_PREFIX, challenge, nonce);
}

/** Returns true when hash begins with at least bits zero bits (SPEC.md §13.1). */
export function hasLeadingZeroBits(hash: Uint8Array, bits: number): boolean {
  if (!Number.isInteger(bits) || bits < 0 || bits > hash.byteLength * 8) {
    return false;
  }
  const fullBytes = bits >> 3;
  const remBits = bits & 7;
  for (let i = 0; i < fullBytes; i++) {
    if (hash[i] !== 0) {
      return false;
    }
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((hash[fullBytes]! & mask) !== 0) {
      return false;
    }
  }
  return true;
}

/** Verifies a proof-of-work nonce against challenge and difficulty bits (§13.1). */
export async function verifyPow(
  challenge: Uint8Array,
  nonceText: string,
  bits: number,
): Promise<boolean> {
  let nonce: Uint8Array;
  try {
    nonce = decodePowNonce(nonceText);
  } catch {
    return false;
  }
  const hash = await computePowHash(challenge, nonce);
  return hasLeadingZeroBits(hash, bits);
}
