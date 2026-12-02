// SPEC.md §6.4, FIPS 203 §7.2 (ML-KEM-1024 encapsulation key check).

import {ML_KEM_1024_PUBLIC_KEY_LEN} from '../crypto';

const ML_KEM_Q = 3329;
const T_HAT_BYTES = 384 * 4;

/**
 * Validates an ML-KEM-1024 encapsulation key per FIPS 203 §7.2: exact length
 * 1568 bytes and all 1024 12-bit coefficients strictly below q = 3329 (SPEC.md §6.4).
 */
export function checkMlKem1024EncapsKey(ek: Uint8Array): boolean {
  if (ek.byteLength !== ML_KEM_1024_PUBLIC_KEY_LEN) {
    return false;
  }
  for (let i = 0; i < T_HAT_BYTES; i += 3) {
    const b0 = ek[i]!;
    const b1 = ek[i + 1]!;
    const b2 = ek[i + 2]!;
    const d0 = b0 | ((b1 & 0x0f) << 8);
    const d1 = (b1 >> 4) | (b2 << 4);
    if (d0 >= ML_KEM_Q || d1 >= ML_KEM_Q) {
      return false;
    }
  }
  return true;
}
