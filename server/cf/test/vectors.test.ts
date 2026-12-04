import {describe, expect, it} from 'vitest';
import {
  canonicalAddress,
  canonicalHost,
  ipv4Of,
  isAddress,
  isHost,
} from '../src/address';
import {fromBase64url, fromHex, toBase64url, toHex, utf8} from '../src/bytes';
import {fingerprint, sha256, verify, verifyWithContext} from '../src/crypto';
import {parseDescriptor, parseIdentity} from '../src/identity';
import {Members, parseJsonObject} from '../src/json';
import {
  MAX_VALIDITY,
  decodeBurn,
  decodeEndorsement,
  decodeEnvelope,
  decodeReplacement,
  encodeBurn,
  encodeEndorsement,
  encodeEnvelope,
  encodeReplacement,
  endorsementCurrent,
  kemKeyValid,
  padme,
  sealedLengthValid,
  verifyBurn,
  verifyEndorsement,
  verifyEnvelope,
  verifyReplacement,
} from '../src/objects';
import {reservedIPv4} from '../src/outbound';
import {
  KeyKind,
  leadingZeroBits,
  powHash,
  powValid,
  requestSigningBytes,
} from '../src/protocol';
import address from '../../../conformance/vectors/address.json';
import burn from '../../../conformance/vectors/burn.json';
import endorsement from '../../../conformance/vectors/endorsement.json';
import envelope from '../../../conformance/vectors/envelope.json';
import fp from '../../../conformance/vectors/fingerprint.json';
import jsonBodies from '../../../conformance/vectors/json_bodies.json';
import keys from '../../../conformance/vectors/keys.json';
import padmeVectors from '../../../conformance/vectors/padme.json';
import pow from '../../../conformance/vectors/pow.json';
import primitives from '../../../conformance/vectors/primitives.json';
import replacement from '../../../conformance/vectors/replacement.json';
import request from '../../../conformance/vectors/request.json';
import reserved from '../../../conformance/vectors/reserved_addresses.json';
import textForm from '../../../conformance/vectors/text_form.json';

const hex = (s: string) => Uint8Array.fromHex(s);
const dsa = new Map(keys.ml_dsa_87.map(k => [k.name, hex(k.public_key)]));
const key = (name: string) => dsa.get(name)!;

describe('address.json', () => {
  for (const v of address.valid) {
    it(`valid ${v.name}`, () => {
      expect(isAddress(v.input)).toBe(true);
      expect(canonicalAddress(v.input)).toBe(v.canonical);
    });
  }
  for (const v of address.noncanonical) {
    it(`noncanonical ${v.name}`, () => {
      expect(isAddress(v.input)).toBe(false);
      expect(canonicalAddress(v.input)).toBe(v.canonical);
    });
  }
  for (const v of address.invalid) {
    it(`invalid ${v.name}`, () => {
      expect(isAddress(v.input)).toBe(false);
      expect(canonicalAddress(v.input)).toBe(null);
    });
  }
  for (const v of address.host_valid) {
    it(`host_valid ${v.name}`, () => {
      expect(isHost(v.input)).toBe(v.input === v.canonical);
      expect(canonicalHost(v.input)).toBe(v.canonical);
    });
  }
  for (const v of address.host_invalid) {
    it(`host_invalid ${v.name}`, () => {
      expect(isHost(v.input)).toBe(false);
      expect(canonicalHost(v.input)).toBe(null);
    });
  }
});

describe('text_form.json', () => {
  for (const v of textForm.base64url_valid) {
    it(`base64url_valid ${v.name}`, () => {
      expect(toHex(fromBase64url(v.text)!)).toBe(v.bytes);
      expect(toBase64url(hex(v.bytes))).toBe(v.text);
    });
  }
  for (const v of textForm.base64url_invalid) {
    it(`base64url_invalid ${v.name}`, () => {
      expect(fromBase64url(v.text)).toBe(null);
    });
  }
  for (const v of textForm.hex_valid) {
    it(`hex_valid ${v.name}`, () => {
      expect(toHex(fromHex(v.text)!)).toBe(v.bytes);
    });
  }
  for (const v of textForm.hex_invalid) {
    it(`hex_invalid ${v.name}`, () => {
      expect(fromHex(v.text, v.length)).toBe(null);
    });
  }
});

describe('padme.json', () => {
  for (const v of padmeVectors.padme) {
    it(`padme ${v.name}`, () => expect(padme(v.length)).toBe(v.padded));
  }
  for (const v of padmeVectors.padded_length) {
    it(`padded_length ${v.name}`, () => {
      expect(padme(Math.max(v.length, 1024))).toBe(v.padded);
    });
  }
  for (const v of padmeVectors.envelope_rule) {
    it(`envelope_rule ${v.name}`, () => {
      expect(sealedLengthValid(v.p + 16)).toBe(v.valid);
    });
  }
});

describe('endorsement.json', () => {
  for (const v of endorsement.valid) {
    it(`valid ${v.name}`, async () => {
      const b = hex(v.encoded);
      const e = decodeEndorsement(b);
      expect(toHex(encodeEndorsement(e))).toBe(v.encoded);
      expect(e.notBefore).toBe(BigInt(v.not_before));
      expect(e.notAfter).toBe(BigInt(v.not_after));
      expect(toHex(e.kemKey)).toBe(
        keys.ml_kem_1024.find(k => k.name === v.kem_key)!.public_key,
      );
      expect(toHex((await sha256(e.kemKey)).subarray(0, 8))).toBe(v.kem_key_id);
      expect(await verifyEndorsement(e, key(v.identity))).toBe(true);
    });
  }
  for (const v of endorsement.invalid_decode) {
    it(`invalid_decode ${v.name}`, () => {
      expect(() => decodeEndorsement(hex(v.encoded))).toThrow(v.reason);
    });
  }
  for (const v of endorsement.invalid_verify) {
    it(`invalid_verify ${v.name}`, async () => {
      const e = decodeEndorsement(hex(v.encoded));
      const ok =
        (await verifyEndorsement(e, key(v.key))) &&
        e.notAfter - e.notBefore <= MAX_VALIDITY;
      expect(ok).toBe(false);
    });
  }
  for (const v of endorsement.validity_window) {
    it(`validity_window ${v.name}`, () => {
      const e = {
        notBefore: BigInt(v.not_before),
        notAfter: BigInt(v.not_after),
      };
      expect(
        endorsementCurrent(
          e as Parameters<typeof endorsementCurrent>[0],
          BigInt(v.now),
        ),
      ).toBe(v.valid);
    });
  }
});

describe('envelope.json', () => {
  for (const v of envelope.valid) {
    it(`valid ${v.name}`, async () => {
      const b = hex(v.envelope);
      const e = decodeEnvelope(b);
      expect(toHex(encodeEnvelope(e))).toBe(v.envelope);
      expect(e.sender).toBe(v.sender);
      expect(e.recipient).toBe(v.recipient);
      expect(e.createdAt).toBe(BigInt(v.created_at));
      expect(toHex(await sha256(b))).toBe(v.mail_id);
      expect(toHex(b.subarray(0, v.header.length / 2))).toBe(v.header);
      expect(await verifyEnvelope(e, key(v.sender_identity))).toBe(true);
    });
  }
  for (const v of envelope.invalid_decode) {
    it(`invalid_decode ${v.name}`, () => {
      expect(() => decodeEnvelope(hex(v.encoded))).toThrow(v.reason);
    });
  }
  for (const v of envelope.invalid_verify) {
    it(`invalid_verify ${v.name}`, async () => {
      const e = decodeEnvelope(hex(v.encoded));
      expect(await verifyEnvelope(e, key(v.key))).toBe(false);
    });
  }
  for (const v of envelope.invalid_open) {
    it(`invalid_open ${v.name} is accepted by an instance`, async () => {
      const e = decodeEnvelope(hex(v.envelope));
      expect(await verifyEnvelope(e, key(v.sender_identity))).toBe(true);
    });
  }
});

describe('burn.json', () => {
  for (const v of burn.valid) {
    it(`valid ${v.name}`, async () => {
      const s = decodeBurn(hex(v.encoded));
      expect(toHex(encodeBurn(s))).toBe(v.encoded);
      expect(toHex(s.mailId)).toBe(v.mail_id);
      expect(s.actor).toBe(v.actor);
      expect(s.issuedAt).toBe(BigInt(v.issued_at));
      expect(await verifyBurn(s, key(v.identity))).toBe(true);
    });
  }
  for (const v of burn.invalid_decode) {
    it(`invalid_decode ${v.name}`, () => {
      expect(() => decodeBurn(hex(v.encoded))).toThrow(v.reason);
    });
  }
  for (const v of burn.invalid_verify) {
    it(`invalid_verify ${v.name}`, async () => {
      expect(await verifyBurn(decodeBurn(hex(v.encoded)), key(v.key))).toBe(
        false,
      );
    });
  }
});

describe('replacement.json', () => {
  for (const v of replacement.valid) {
    it(`valid ${v.name}`, async () => {
      const s = decodeReplacement(hex(v.encoded));
      expect(toHex(encodeReplacement(s))).toBe(v.encoded);
      expect(s.address).toBe(v.address);
      expect(toHex(s.oldFingerprint)).toBe(v.old_fingerprint);
      expect(s.newIdentityKey).toEqual(key(v.new_identity_key));
      expect(s.newRecoveryKey).toEqual(key(v.new_recovery_key));
      const newFp = await fingerprint(s.newIdentityKey, s.newRecoveryKey);
      expect(toHex(newFp)).toBe(v.new_fingerprint);
      expect(await verifyReplacement(s, key(v.old_recovery_key))).toBe(true);
    });
  }
  for (const v of replacement.invalid_decode) {
    it(`invalid_decode ${v.name}`, () => {
      expect(() => decodeReplacement(hex(v.encoded))).toThrow(v.reason);
    });
  }
  for (const v of replacement.invalid_verify) {
    it(`invalid_verify ${v.name}`, async () => {
      const s = decodeReplacement(hex(v.encoded));
      expect(await verifyReplacement(s, key(v.key))).toBe(false);
    });
  }
});

describe('fingerprint.json', () => {
  for (const v of fp.valid) {
    it(`valid ${v.name}`, async () => {
      const f = await fingerprint(key(v.identity_key), key(v.recovery_key));
      expect(toHex(f)).toBe(v.fingerprint);
    });
  }
});

type RequestVector = (typeof request.valid)[number]['request'];

async function signingBytes(r: RequestVector) {
  return requestSigningBytes({
    method: r.method,
    host: r.host,
    path: r.path,
    address: r.address,
    key: r.key as KeyKind,
    time: BigInt(r.time),
    bodyHash: await sha256(hex(r.body)),
  });
}

describe('request.json', () => {
  for (const v of request.valid) {
    it(`valid ${v.name}`, async () => {
      const b = await signingBytes(v.request);
      expect(toHex(b)).toBe(v.signing_bytes);
      expect(toBase64url(hex(v.signature))).toBe(v.signature_header);
      const sig = fromBase64url(v.signature_header)!;
      expect(await verify(key(v.signer), b, sig, 'shyake/v1/request')).toBe(
        true,
      );
    });
  }
  for (const v of request.invalid_encode) {
    it(`invalid_encode ${v.name}`, async () => {
      await expect(signingBytes(v.request)).rejects.toThrow();
    });
  }
  for (const v of request.invalid_verify) {
    it(`invalid_verify ${v.name}`, async () => {
      const b = await signingBytes(v.request);
      const sig = hex(v.signature);
      expect(await verify(key(v.signer), b, sig, 'shyake/v1/request')).toBe(
        false,
      );
    });
  }
});

describe('pow.json', () => {
  for (const v of pow.hash) {
    it(`hash ${v.name}`, async () => {
      const h = await powHash(hex(v.challenge), hex(v.nonce));
      expect(toHex(h)).toBe(v.hash);
      expect(leadingZeroBits(h)).toBe(v.leading_zero_bits);
    });
  }
  for (const v of pow.check) {
    it(`check ${v.name}`, async () => {
      expect(await powValid(hex(v.challenge), hex(v.nonce), v.pow_bits)).toBe(
        v.valid,
      );
    });
  }
  for (const v of pow.registration_challenge) {
    it(`registration_challenge ${v.name}`, () => {
      expect(v.fingerprint + toHex(utf8(v.address))).toBe(v.challenge);
    });
  }
  for (const v of pow.nonce_text_valid) {
    it(`nonce_text_valid ${v.name}`, () => {
      expect(toHex(fromBase64url(v.text)!)).toBe(v.nonce);
    });
  }
  for (const v of pow.nonce_text_invalid) {
    it(`nonce_text_invalid ${v.name}`, () => {
      const n = fromBase64url(v.text);
      expect(n === null || n.length !== 16).toBe(true);
    });
  }
});

function bodyOf(v: {body?: string; body_hex?: string}): Uint8Array {
  return v.body !== undefined ? utf8(v.body) : hex(v.body_hex!);
}

describe('json_bodies.json', () => {
  for (const v of jsonBodies.descriptor_valid) {
    it(`descriptor_valid ${v.name}`, () => {
      const d = parseDescriptor(new Members(parseJsonObject(bodyOf(v))));
      const want: Record<string, unknown> = {...v.descriptor};
      if (want.implementation === null) delete want.implementation;
      // SPEC.md §4.1.10: an absent notify means false.
      expect({notify: false, ...d}).toEqual(want);
    });
  }
  for (const v of jsonBodies.descriptor_invalid) {
    it(`descriptor_invalid ${v.name}`, () => {
      expect(() =>
        parseDescriptor(new Members(parseJsonObject(bodyOf(v)))),
      ).toThrow();
    });
  }
  for (const v of jsonBodies.identity_valid) {
    it(`identity_valid ${v.name}`, () => {
      const id = parseIdentity(bodyOf(v), v.asked_address);
      const want = v.identity;
      expect(id.address).toBe(want.address);
      expect(id.identityKey).toEqual(key(want.identity_key));
      expect(id.recoveryKey).toEqual(key(want.recovery_key));
      expect(toHex(encodeEndorsement(id.endorsement))).toBe(want.endorsement);
      expect(id.replacements.map(r => toHex(encodeReplacement(r)))).toEqual(
        want.replacements,
      );
    });
  }
  for (const v of jsonBodies.identity_invalid) {
    it(`identity_invalid ${v.name}`, () => {
      expect(() => parseIdentity(bodyOf(v), v.asked_address)).toThrow();
    });
  }
});

describe('primitives.json', () => {
  for (const v of primitives.ml_dsa_sign) {
    it(`ml_dsa_sign ${v.name} verifies`, async () => {
      const ok = await verifyWithContext(
        hex(v.pk),
        hex(v.message),
        hex(v.signature),
        hex(v.context),
      );
      expect(ok).toBe(true);
    });
  }
  for (const v of primitives.ml_kem_encaps_key_check) {
    it(`ml_kem_encaps_key_check ${v.name}`, () => {
      expect(kemKeyValid(hex(v.ek))).toBe(v.valid);
    });
  }
});

/** The IPv4 address an IPv4 or IPv4-mapped IPv6 text holds, or null. */
function ipv4In(text: string): number[] | null {
  const m = /^(?:::ffff:)?([0-9.]+)$/.exec(text);
  return m ? ipv4Of(m[1]) : null;
}

describe('reserved_addresses.json (IPv4 and IPv4-mapped)', () => {
  for (const v of reserved.addresses) {
    const v4 = ipv4In(v.address);
    if (v4 === null) continue;
    it(v.address, () => expect(reservedIPv4(v4)).toBe(v.reserved));
  }
});
