// SPEC.md §6.5, §6.6.

const MIN_PADDED_LEN = 1024;
const AEAD_TAG_LEN = 16;

/** Computes the Padmé padded length for positive length L (SPEC.md §6.6). */
export function padme(length: number): number {
  if (!Number.isSafeInteger(length) || length <= 0) {
    return 0;
  }
  if (length <= 1) {
    return length;
  }
  const e = Math.floor(Math.log2(length));
  const s = Math.floor(Math.log2(e)) + 1;
  const z = e - s;
  if (z <= 0) {
    return length;
  }
  const step = 2 ** z;
  const rem = length % step;
  return rem === 0 ? length : length + (step - rem);
}

/** Returns padme(max(L, 1024)) for Sealed Content (SPEC.md §6.6). */
export function paddedLength(length: number): number {
  return padme(Math.max(length, MIN_PADDED_LEN));
}

/**
 * Checks the envelope sealed_content length rule: P = len - 16 satisfies
 * P >= 1024 and padme(P) === P (SPEC.md §6.5).
 */
export function isValidSealedContentLength(sealedLen: number): boolean {
  if (
    !Number.isSafeInteger(sealedLen) ||
    sealedLen < MIN_PADDED_LEN + AEAD_TAG_LEN
  ) {
    return false;
  }
  const p = sealedLen - AEAD_TAG_LEN;
  return padme(p) === p;
}
