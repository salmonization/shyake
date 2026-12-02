import {describe, expect, it} from 'vitest';

import endorsementVectors from '../../../conformance/vectors/endorsement.json';
import keysVectors from '../../../conformance/vectors/keys.json';
import replacementVectors from '../../../conformance/vectors/replacement.json';
import {decodeHex} from '../src/object/bytes';
import {decodeEndorsement, verifyEndorsement} from '../src/object/endorsement';
import {
  decodeReplacementStatement,
  verifyReplacementStatement,
} from '../src/object/replacement';

function dsaKey(name: string): Uint8Array {
  const found = keysVectors.ml_dsa_87.find(k => k.name === name);
  if (!found) {
    throw new Error(`missing key ${name}`);
  }
  return decodeHex(found.public_key);
}

describe('ML-DSA-87 verification timing in workerd', () => {
  it('verifies 1, 2, 3, and 64 ML-DSA-87 signatures (worst-case 64-statement chain)', async () => {
    const endVec = endorsementVectors.valid[0]!;
    const endDec = decodeEndorsement(decodeHex(endVec.encoded));
    const endKey = dsaKey(endVec.identity);

    const repVec = replacementVectors.valid[0]!;
    const repDec = decodeReplacementStatement(decodeHex(repVec.encoded));
    const repKey = dsaKey(repVec.old_recovery_key);

    // Warm up Web Crypto importKey/verify.
    expect((await verifyEndorsement(endDec, endKey)).ok).toBe(true);

    // 3 verifications (worst-case normal API request: POST replacement).
    let ok3 = 0;
    for (let i = 0; i < 3; i++) {
      if (await verifyReplacementStatement(repDec, repKey)) {
        ok3++;
      }
    }
    expect(ok3).toBe(3);

    // 64 verifications (worst-case single account import: 1 endorsement + 63 statements).
    let ok64 = 0;
    if ((await verifyEndorsement(endDec, endKey)).ok) {
      ok64++;
    }
    for (let i = 0; i < 63; i++) {
      if (await verifyReplacementStatement(repDec, repKey)) {
        ok64++;
      }
    }
    expect(ok64).toBe(64);
  });
});
