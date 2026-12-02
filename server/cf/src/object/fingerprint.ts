// SPEC.md §5.7, §8.5.

import {ML_DSA_87_PUBLIC_KEY_LEN, PREFIX_FINGERPRINT, sha256} from '../crypto';
import {DecodeError, encodeUtf8} from './bytes';

const FINGERPRINT_PREFIX = encodeUtf8(PREFIX_FINGERPRINT);

/**
 * Computes the 32-byte identity fingerprint
 * SHA-256("shyake/v1/fingerprint" || identity_key || recovery_key) (§5.7).
 */
export async function computeFingerprint(
  identityKey: Uint8Array,
  recoveryKey: Uint8Array,
): Promise<Uint8Array> {
  if (
    identityKey.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN ||
    recoveryKey.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN
  ) {
    throw new DecodeError('length');
  }
  return sha256(FINGERPRINT_PREFIX, identityKey, recoveryKey);
}

/** Formats a 32-byte fingerprint as six 5-digit decimal groups (SPEC.md §8.5). */
export function formatFingerprintDisplay(fp: Uint8Array): string {
  if (fp.byteLength !== 32) {
    throw new DecodeError('length');
  }
  const groups: string[] = [];
  for (let i = 0; i < 6; i++) {
    const off = i * 5;
    const n =
      BigInt(fp[off]!) * 0x100000000n +
      BigInt(fp[off + 1]!) * 0x1000000n +
      BigInt(fp[off + 2]!) * 0x10000n +
      BigInt(fp[off + 3]!) * 0x100n +
      BigInt(fp[off + 4]!);
    const group = (n % 100000n).toString(10).padStart(5, '0');
    groups.push(group);
  }
  return groups.join(' ');
}
