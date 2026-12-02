import {describe, expect, it} from 'vitest';

import addressVectors from '../../../conformance/vectors/address.json';
import burnVectors from '../../../conformance/vectors/burn.json';
import endorsementVectors from '../../../conformance/vectors/endorsement.json';
import envelopeVectors from '../../../conformance/vectors/envelope.json';
import fingerprintVectors from '../../../conformance/vectors/fingerprint.json';
import jsonBodiesVectors from '../../../conformance/vectors/json_bodies.json';
import keysVectors from '../../../conformance/vectors/keys.json';
import padmeVectors from '../../../conformance/vectors/padme.json';
import powVectors from '../../../conformance/vectors/pow.json';
import primitivesVectors from '../../../conformance/vectors/primitives.json';
import replacementVectors from '../../../conformance/vectors/replacement.json';
import requestVectors from '../../../conformance/vectors/request.json';
import reservedVectors from '../../../conformance/vectors/reserved_addresses.json';
import textFormVectors from '../../../conformance/vectors/text_form.json';
import {verifyMlDsa87} from '../src/crypto';
import {
  canonicalizeAddress,
  canonicalizeHost,
  parseCanonicalAddress,
  parseCanonicalHost,
} from '../src/object/address';
import {
  decodeBurnStatement,
  encodeBurnStatement,
  verifyBurnStatement,
} from '../src/object/burn';
import {
  decodeBase64Url,
  DecodeError,
  decodeHex,
  encodeBase64Url,
  encodeHex,
  encodeUtf8,
} from '../src/object/bytes';
import {
  computeKemKeyId,
  decodeEndorsement,
  encodeEndorsement,
  isEndorsementInValidityWindow,
  verifyEndorsement,
} from '../src/object/endorsement';
import {
  computeMailId,
  decodeEnvelope,
  encodeEnvelope,
  verifyEnvelopeSignature,
} from '../src/object/envelope';
import {
  computeFingerprint,
  formatFingerprintDisplay,
} from '../src/object/fingerprint';
import {
  parseIdentityResponseBody,
  parseInstanceDescriptorBody,
} from '../src/object/json';
import {checkMlKem1024EncapsKey} from '../src/object/mlkem_check';
import {
  isValidSealedContentLength,
  paddedLength,
  padme,
} from '../src/object/padme';
import {
  computePowHash,
  decodePowNonce,
  hasLeadingZeroBits,
  registrationPowChallenge,
} from '../src/object/pow';
import {
  decodeReplacementStatement,
  encodeReplacementStatement,
  verifyReplacementStatement,
} from '../src/object/replacement';
import {
  encodeRequestSigningBytes,
  hashRequestBody,
  verifyRequestSignature,
} from '../src/object/request';
import {checkReservedIpAddress} from '../src/object/reserved';

const dsaPubKeys = new Map<string, Uint8Array>(
  keysVectors.ml_dsa_87.map(k => [k.name, decodeHex(k.public_key)]),
);
const kemPubKeys = new Map<string, Uint8Array>(
  keysVectors.ml_kem_1024.map(k => [k.name, decodeHex(k.public_key)]),
);

function mustDsaKey(name: string): Uint8Array {
  const k = dsaPubKeys.get(name);
  if (!k) {
    throw new Error(`unknown dsa key: ${name}`);
  }
  return k;
}

function mustKemKey(name: string): Uint8Array {
  const k = kemPubKeys.get(name);
  if (!k) {
    throw new Error(`unknown kem key: ${name}`);
  }
  return k;
}

function getBodyBytes(v: {body?: string; body_hex?: string}): Uint8Array {
  if (v.body_hex !== undefined) {
    return decodeHex(v.body_hex);
  }
  return encodeUtf8(v.body ?? '');
}

describe('conformance vectors: primitives.json', () => {
  it('verifies ML-DSA-87 ACVP vectors with context strings', async () => {
    for (const v of primitivesVectors.ml_dsa_sign) {
      const pk = decodeHex(v.pk);
      const msg = decodeHex(v.message);
      const sig = decodeHex(v.signature);
      const ctx = decodeHex(v.context);
      if (ctx.byteLength === 0) {
        // SPEC.md §5.3 forbids empty context strings; test non-empty ones here.
        continue;
      }
      const ok = await verifyMlDsa87(pk, msg, sig, ctx);
      expect(ok, v.name).toBe(true);

      const flipped = sig.slice();
      flipped[0] = flipped[0]! ^ 1;
      const bad = await verifyMlDsa87(pk, msg, flipped, ctx);
      expect(bad, `${v.name} flipped`).toBe(false);
    }
  });

  it('checks ML-KEM-1024 encapsulation keys per FIPS 203 §7.2', () => {
    for (const v of primitivesVectors.ml_kem_encaps_key_check) {
      const ek = decodeHex(v.ek);
      expect(checkMlKem1024EncapsKey(ek), v.name).toBe(v.valid);
    }
  });
});

describe('conformance vectors: address.json', () => {
  it('accepts valid canonical addresses', () => {
    for (const v of addressVectors.valid) {
      expect(parseCanonicalAddress(v.input).canonical, v.name).toBe(
        v.canonical,
      );
      expect(canonicalizeAddress(v.input).canonical, v.name).toBe(v.canonical);
    }
  });

  it('rejects noncanonical addresses strictly and canonicalizes them', () => {
    for (const v of addressVectors.noncanonical) {
      expect(() => parseCanonicalAddress(v.input), v.name).toThrow(DecodeError);
      expect(canonicalizeAddress(v.input).canonical, v.name).toBe(v.canonical);
    }
  });

  it('rejects invalid addresses before and after canonicalization', () => {
    for (const v of addressVectors.invalid) {
      expect(() => parseCanonicalAddress(v.input), v.name).toThrow(DecodeError);
      expect(() => canonicalizeAddress(v.input), v.name).toThrow(DecodeError);
    }
  });

  it('handles valid and noncanonical hosts', () => {
    for (const v of addressVectors.host_valid) {
      if (v.input === v.canonical) {
        expect(parseCanonicalHost(v.input).canonical, v.name).toBe(v.canonical);
      } else {
        expect(() => parseCanonicalHost(v.input), v.name).toThrow(DecodeError);
      }
      expect(canonicalizeHost(v.input).canonical, v.name).toBe(v.canonical);
    }
  });

  it('rejects invalid hosts', () => {
    for (const v of addressVectors.host_invalid) {
      expect(() => parseCanonicalHost(v.input), v.name).toThrow(DecodeError);
      expect(() => canonicalizeHost(v.input), v.name).toThrow(DecodeError);
    }
  });
});

describe('conformance vectors: text_form.json', () => {
  it('encodes and decodes valid base64url', () => {
    for (const v of textFormVectors.base64url_valid) {
      const raw = decodeHex(v.bytes);
      expect(encodeBase64Url(raw), v.name).toBe(v.text);
      expect(encodeHex(decodeBase64Url(v.text)), v.name).toBe(v.bytes);
    }
  });

  it('rejects invalid base64url', () => {
    for (const v of textFormVectors.base64url_invalid) {
      expect(() => decodeBase64Url(v.text), v.name).toThrow(DecodeError);
    }
  });

  it('encodes and decodes valid hex', () => {
    for (const v of textFormVectors.hex_valid) {
      const raw = decodeHex(v.text);
      expect(encodeHex(raw), v.name).toBe(v.bytes);
    }
  });

  it('rejects invalid hex', () => {
    for (const v of textFormVectors.hex_invalid) {
      const len = 'length' in v ? (v.length as number) : undefined;
      expect(() => decodeHex(v.text, len), v.name).toThrow(DecodeError);
    }
  });
});

describe('conformance vectors: padme.json', () => {
  it('computes padme', () => {
    for (const v of padmeVectors.padme) {
      expect(padme(v.length), v.name).toBe(v.padded);
    }
  });

  it('computes padded_length', () => {
    for (const v of padmeVectors.padded_length) {
      expect(paddedLength(v.length), v.name).toBe(v.padded);
    }
  });

  it('checks envelope_rule', () => {
    for (const v of padmeVectors.envelope_rule) {
      expect(isValidSealedContentLength(v.p + 16), v.name).toBe(v.valid);
    }
  });
});

describe('conformance vectors: endorsement.json', () => {
  it('decodes, re-encodes, and verifies valid endorsements', async () => {
    for (const v of endorsementVectors.valid) {
      const raw = decodeHex(v.encoded);
      const dec = decodeEndorsement(raw);
      expect(encodeHex(dec.kemKey), v.name).toBe(
        encodeHex(mustKemKey(v.kem_key)),
      );
      expect(dec.notBefore, v.name).toBe(BigInt(v.not_before));
      expect(dec.notAfter, v.name).toBe(BigInt(v.not_after));
      expect(encodeHex(await computeKemKeyId(dec.kemKey)), v.name).toBe(
        v.kem_key_id,
      );
      expect(encodeHex(encodeEndorsement(dec)), v.name).toBe(v.encoded);

      const res = await verifyEndorsement(dec, mustDsaKey(v.identity));
      expect(res.ok, v.name).toBe(true);
    }
  });

  it('rejects invalid_decode endorsements', () => {
    for (const v of endorsementVectors.invalid_decode) {
      const raw = decodeHex(v.encoded);
      expect(() => decodeEndorsement(raw), v.name).toThrow(DecodeError);
    }
  });

  it('rejects invalid_verify endorsements', async () => {
    for (const v of endorsementVectors.invalid_verify) {
      const dec = decodeEndorsement(decodeHex(v.encoded));
      const res = await verifyEndorsement(dec, mustDsaKey(v.key));
      expect(res.ok, v.name).toBe(false);
      if (!res.ok) {
        expect(res.reason, v.name).toBe(v.reason);
      }
    }
  });

  it('checks validity_window', () => {
    for (const v of endorsementVectors.validity_window) {
      expect(
        isEndorsementInValidityWindow(
          BigInt(v.not_before),
          BigInt(v.not_after),
          BigInt(v.now),
        ),
        v.name,
      ).toBe(v.valid);
    }
  });
});

describe('conformance vectors: envelope.json', () => {
  it('decodes, re-encodes, hashes, and verifies valid envelopes', async () => {
    for (const v of envelopeVectors.valid) {
      const raw = decodeHex(v.envelope);
      const dec = decodeEnvelope(raw);
      expect(dec.sender, v.name).toBe(v.sender);
      expect(dec.recipient, v.name).toBe(v.recipient);
      expect(dec.createdAt, v.name).toBe(BigInt(v.created_at));
      expect(encodeHex(dec.headerBytes), v.name).toBe(v.header);
      expect(encodeHex(await computeMailId(raw)), v.name).toBe(v.mail_id);
      expect(encodeHex(encodeEnvelope(dec)), v.name).toBe(v.envelope);
      expect(
        await verifyEnvelopeSignature(dec, mustDsaKey(v.sender_identity)),
        v.name,
      ).toBe(true);
    }
  });

  it('rejects invalid_decode envelopes', () => {
    for (const v of envelopeVectors.invalid_decode) {
      const raw = decodeHex(v.encoded);
      expect(() => decodeEnvelope(raw), v.name).toThrow(DecodeError);
    }
  });

  it('rejects invalid_verify envelopes', async () => {
    for (const v of envelopeVectors.invalid_verify) {
      const dec = decodeEnvelope(decodeHex(v.encoded));
      expect(
        await verifyEnvelopeSignature(dec, mustDsaKey(v.key)),
        v.name,
      ).toBe(false);
    }
  });
});

describe('conformance vectors: burn.json', () => {
  it('decodes, re-encodes, and verifies valid burn statements', async () => {
    for (const v of burnVectors.valid) {
      const raw = decodeHex(v.encoded);
      const dec = decodeBurnStatement(raw);
      expect(encodeHex(dec.mailId), v.name).toBe(v.mail_id);
      expect(dec.actor, v.name).toBe(v.actor);
      expect(dec.issuedAt, v.name).toBe(BigInt(v.issued_at));
      expect(encodeHex(encodeBurnStatement(dec)), v.name).toBe(v.encoded);
      expect(
        await verifyBurnStatement(dec, mustDsaKey(v.identity)),
        v.name,
      ).toBe(true);
    }
  });

  it('rejects invalid_decode burn statements', () => {
    for (const v of burnVectors.invalid_decode) {
      expect(() => decodeBurnStatement(decodeHex(v.encoded)), v.name).toThrow(
        DecodeError,
      );
    }
  });

  it('rejects invalid_verify burn statements', async () => {
    for (const v of burnVectors.invalid_verify) {
      const dec = decodeBurnStatement(decodeHex(v.encoded));
      expect(await verifyBurnStatement(dec, mustDsaKey(v.key)), v.name).toBe(
        false,
      );
    }
  });
});

describe('conformance vectors: replacement.json', () => {
  it('decodes, re-encodes, and verifies valid replacement statements', async () => {
    for (const v of replacementVectors.valid) {
      const raw = decodeHex(v.encoded);
      const dec = decodeReplacementStatement(raw);
      expect(dec.address, v.name).toBe(v.address);
      expect(encodeHex(dec.oldFingerprint), v.name).toBe(v.old_fingerprint);
      expect(encodeHex(dec.newIdentityKey), v.name).toBe(
        encodeHex(mustDsaKey(v.new_identity_key)),
      );
      expect(encodeHex(dec.newRecoveryKey), v.name).toBe(
        encodeHex(mustDsaKey(v.new_recovery_key)),
      );
      expect(dec.issuedAt, v.name).toBe(BigInt(v.issued_at));
      expect(encodeHex(encodeReplacementStatement(dec)), v.name).toBe(
        v.encoded,
      );
      expect(
        encodeHex(
          await computeFingerprint(dec.newIdentityKey, dec.newRecoveryKey),
        ),
        v.name,
      ).toBe(v.new_fingerprint);
      expect(
        await verifyReplacementStatement(dec, mustDsaKey(v.old_recovery_key)),
        v.name,
      ).toBe(true);
    }
  });

  it('rejects invalid_decode replacement statements', () => {
    for (const v of replacementVectors.invalid_decode) {
      expect(
        () => decodeReplacementStatement(decodeHex(v.encoded)),
        v.name,
      ).toThrow(DecodeError);
    }
  });

  it('rejects invalid_verify replacement statements', async () => {
    for (const v of replacementVectors.invalid_verify) {
      const dec = decodeReplacementStatement(decodeHex(v.encoded));
      expect(
        await verifyReplacementStatement(dec, mustDsaKey(v.key)),
        v.name,
      ).toBe(false);
    }
  });
});

describe('conformance vectors: fingerprint.json', () => {
  it('computes fingerprints and display form', async () => {
    for (const v of fingerprintVectors.valid) {
      const fp = await computeFingerprint(
        mustDsaKey(v.identity_key),
        mustDsaKey(v.recovery_key),
      );
      expect(encodeHex(fp), v.name).toBe(v.fingerprint);
      expect(formatFingerprintDisplay(fp), v.name).toBe(v.display);
    }
    for (const v of fingerprintVectors.display) {
      expect(formatFingerprintDisplay(decodeHex(v.fingerprint)), v.name).toBe(
        v.display,
      );
    }
  });
});

describe('conformance vectors: request.json', () => {
  it('encodes signing bytes and verifies valid request signatures', async () => {
    for (const v of requestVectors.valid) {
      const bodyHash = await hashRequestBody(decodeHex(v.request.body));
      const input = {
        method: v.request.method,
        host: v.request.host,
        path: v.request.path,
        address: v.request.address,
        key: v.request.key,
        time: BigInt(v.request.time),
        bodyHash,
      };
      const bytes = encodeRequestSigningBytes(input);
      expect(encodeHex(bytes), v.name).toBe(v.signing_bytes);
      const sig = decodeBase64Url(v.signature_header);
      expect(encodeHex(sig), v.name).toBe(v.signature);
      expect(
        await verifyRequestSignature(input, sig, mustDsaKey(v.signer)),
        v.name,
      ).toBe(true);
    }
  });

  it('rejects invalid_encode requests', async () => {
    for (const v of requestVectors.invalid_encode) {
      const bodyHash = await hashRequestBody(decodeHex(v.request.body));
      expect(
        () =>
          encodeRequestSigningBytes({
            method: v.request.method,
            host: v.request.host,
            path: v.request.path,
            address: v.request.address,
            key: v.request.key,
            time: BigInt(v.request.time),
            bodyHash,
          }),
        v.name,
      ).toThrow(DecodeError);
    }
  });

  it('rejects invalid_verify requests', async () => {
    for (const v of requestVectors.invalid_verify) {
      const bodyHash = await hashRequestBody(decodeHex(v.request.body));
      const input = {
        method: v.request.method,
        host: v.request.host,
        path: v.request.path,
        address: v.request.address,
        key: v.request.key,
        time: BigInt(v.request.time),
        bodyHash,
      };
      const sig = decodeHex(v.signature);
      expect(
        await verifyRequestSignature(input, sig, mustDsaKey(v.signer)),
        v.name,
      ).toBe(false);
    }
  });
});

describe('conformance vectors: pow.json', () => {
  it('computes PoW hashes and checks leading zero bits', async () => {
    for (const v of powVectors.hash) {
      const h = await computePowHash(
        decodeHex(v.challenge),
        decodeHex(v.nonce),
      );
      expect(encodeHex(h), v.name).toBe(v.hash);
      expect(hasLeadingZeroBits(h, v.leading_zero_bits), v.name).toBe(true);
      expect(hasLeadingZeroBits(h, v.leading_zero_bits + 1), v.name).toBe(
        false,
      );
    }

    for (const v of powVectors.check) {
      const h = await computePowHash(
        decodeHex(v.challenge),
        decodeHex(v.nonce),
      );
      expect(hasLeadingZeroBits(h, v.pow_bits), v.name).toBe(v.valid);
    }

    for (const v of powVectors.registration_challenge) {
      const ch = registrationPowChallenge(decodeHex(v.fingerprint), v.address);
      expect(encodeHex(ch), v.name).toBe(v.challenge);
    }

    for (const v of powVectors.nonce_text_valid) {
      expect(encodeHex(decodePowNonce(v.text)), v.name).toBe(v.nonce);
    }

    for (const v of powVectors.nonce_text_invalid) {
      expect(() => decodePowNonce(v.text), v.name).toThrow(DecodeError);
    }
  });
});

describe('conformance vectors: json_bodies.json', () => {
  it('parses valid descriptors', () => {
    for (const v of jsonBodiesVectors.descriptor_valid) {
      const d = parseInstanceDescriptorBody(getBodyBytes(v));
      expect(d.protocol, v.name).toBe(v.descriptor.protocol);
      expect(d.host, v.name).toBe(v.descriptor.host);
      expect(d.registration, v.name).toBe(v.descriptor.registration);
      expect(d.federation, v.name).toBe(v.descriptor.federation);
      expect(d.maxEnvelopeSize, v.name).toBe(v.descriptor.max_envelope_size);
      expect(d.powBits, v.name).toBe(v.descriptor.pow_bits);
      expect(d.implementation, v.name).toBe(v.descriptor.implementation);
    }
  });

  it('rejects invalid descriptors', () => {
    for (const v of jsonBodiesVectors.descriptor_invalid) {
      expect(
        () => parseInstanceDescriptorBody(getBodyBytes(v)),
        v.name,
      ).toThrow(DecodeError);
    }
  });

  it('parses valid identity responses', () => {
    for (const v of jsonBodiesVectors.identity_valid) {
      const id = parseIdentityResponseBody(getBodyBytes(v), v.asked_address);
      expect(id.address, v.name).toBe(v.identity.address);
      expect(encodeHex(id.identityKey), v.name).toBe(
        encodeHex(mustDsaKey(v.identity.identity_key)),
      );
      expect(encodeHex(id.recoveryKey), v.name).toBe(
        encodeHex(mustDsaKey(v.identity.recovery_key)),
      );
      expect(encodeHex(id.endorsement), v.name).toBe(v.identity.endorsement);
      expect(id.replacements.map(encodeHex), v.name).toEqual(
        v.identity.replacements,
      );
      expect(id.instance.host, v.name).toBe(v.identity.instance.host);
    }
  });

  it('rejects invalid identity responses', () => {
    for (const v of jsonBodiesVectors.identity_invalid) {
      expect(
        () => parseIdentityResponseBody(getBodyBytes(v), v.asked_address),
        v.name,
      ).toThrow(DecodeError);
    }
  });
});

describe('conformance vectors: reserved_addresses.json', () => {
  it('matches every IPv4 and IPv6 reserved address vector', () => {
    for (const v of reservedVectors.addresses) {
      const res = checkReservedIpAddress(v.address);
      expect(res, v.address).not.toBeNull();
      expect(res!.reserved, v.address).toBe(v.reserved);
      expect(res!.block, v.address).toBe(v.block);
    }
  });
});
