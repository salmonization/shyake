import {describe, expect, it} from 'vitest';

import burnVectors from '../../../conformance/vectors/burn.json';
import endorsementVectors from '../../../conformance/vectors/endorsement.json';
import envelopeVectors from '../../../conformance/vectors/envelope.json';
import keysVectors from '../../../conformance/vectors/keys.json';
import replacementVectors from '../../../conformance/vectors/replacement.json';
import {parseCanonicalAddress, parseCanonicalHost} from '../src/object/address';
import {decodeBurnStatement, encodeBurnStatement} from '../src/object/burn';
import {
  bytesEqual,
  decodeBase64Url,
  DecodeError,
  decodeHex,
  encodeBase64Url,
  encodeHex,
  encodeUtf8,
} from '../src/object/bytes';
import {decodeEndorsement, encodeEndorsement} from '../src/object/endorsement';
import {
  computeMailId,
  decodeEnvelope,
  encodeEnvelope,
} from '../src/object/envelope';
import {
  decodeAndVerifyInstanceExport,
  encodeInstanceExport,
} from '../src/object/export';
import {parseStrictJsonObject} from '../src/object/json';
import {
  decodeReplacementStatement,
  encodeReplacementStatement,
} from '../src/object/replacement';
import {parseRequestTarget} from '../src/object/request';

class Prng {
  private state: number;

  constructor(seed: number) {
    this.state = seed >>> 0;
  }

  nextU32(): number {
    let x = this.state;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    this.state = x >>> 0;
    return this.state;
  }

  int(max: number): number {
    return this.nextU32() % max;
  }

  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = this.nextU32() & 0xff;
    }
    return out;
  }
}

function mutateBytes(seed: Uint8Array, rng: Prng): Uint8Array {
  const op = rng.int(6);
  if (op === 0 && seed.byteLength > 0) {
    // Flip a random bit.
    const out = seed.slice();
    const idx = rng.int(out.byteLength);
    out[idx] = out[idx]! ^ (1 << rng.int(8));
    return out;
  }
  if (op === 1 && seed.byteLength > 0) {
    // Truncate at a random point.
    return seed.slice(0, rng.int(seed.byteLength));
  }
  if (op === 2) {
    // Append random trailing bytes.
    const extra = rng.bytes(1 + rng.int(8));
    const out = new Uint8Array(seed.byteLength + extra.byteLength);
    out.set(seed);
    out.set(extra, seed.byteLength);
    return out;
  }
  if (op === 3 && seed.byteLength > 2) {
    // Splice out a slice.
    const start = rng.int(seed.byteLength - 1);
    const end = start + 1 + rng.int(Math.min(16, seed.byteLength - start));
    const out = new Uint8Array(seed.byteLength - (end - start));
    out.set(seed.subarray(0, start));
    out.set(seed.subarray(end), start);
    return out;
  }
  if (op === 4 && seed.byteLength > 0) {
    // Overwrite 1..4 bytes with random values.
    const out = seed.slice();
    const count = 1 + rng.int(4);
    for (let i = 0; i < count; i++) {
      out[rng.int(out.byteLength)] = rng.int(256);
    }
    return out;
  }
  return rng.bytes(rng.int(64));
}

function mutateString(seed: string, rng: Prng): string {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_~.:@/?&=+%=\\"\' \t\n\0';
  const op = rng.int(4);
  if (op === 0 && seed.length > 0) {
    const idx = rng.int(seed.length);
    return (
      seed.slice(0, idx) +
      alphabet[rng.int(alphabet.length)]! +
      seed.slice(idx + 1)
    );
  }
  if (op === 1 && seed.length > 0) {
    const idx = rng.int(seed.length);
    return seed.slice(0, idx) + seed.slice(idx + 1);
  }
  if (op === 2) {
    const idx = rng.int(seed.length + 1);
    return (
      seed.slice(0, idx) + alphabet[rng.int(alphabet.length)]! + seed.slice(idx)
    );
  }
  let out = '';
  const len = rng.int(48);
  for (let i = 0; i < len; i++) {
    out += alphabet[rng.int(alphabet.length)]!;
  }
  return out;
}

describe('mutation fuzzing: binary decoders round-trip byte-for-byte', () => {
  it('fuzzes decodeEndorsement', () => {
    const rng = new Prng(0x1001);
    const seed = decodeHex(endorsementVectors.valid[0]!.encoded);
    let accepted = 0;
    for (let i = 0; i < 400; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const decoded = decodeEndorsement(candidate);
        const reencoded = encodeEndorsement(decoded);
        expect(bytesEqual(reencoded, candidate)).toBe(true);
        accepted++;
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
    expect(accepted).toBeGreaterThan(0);
  });

  it('fuzzes decodeEnvelope', () => {
    const rng = new Prng(0x2002);
    const seed = decodeHex(envelopeVectors.valid[0]!.envelope);
    let accepted = 0;
    for (let i = 0; i < 400; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const decoded = decodeEnvelope(candidate);
        const reencoded = encodeEnvelope(decoded);
        expect(bytesEqual(reencoded, candidate)).toBe(true);
        accepted++;
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
    expect(accepted).toBeGreaterThan(0);
  });

  it('fuzzes decodeBurnStatement', () => {
    const rng = new Prng(0x3003);
    const seed = decodeHex(burnVectors.valid[0]!.encoded);
    let accepted = 0;
    for (let i = 0; i < 400; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const decoded = decodeBurnStatement(candidate);
        const reencoded = encodeBurnStatement(decoded);
        expect(bytesEqual(reencoded, candidate)).toBe(true);
        accepted++;
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
    expect(accepted).toBeGreaterThan(0);
  });

  it('fuzzes decodeReplacementStatement', () => {
    const rng = new Prng(0x4004);
    const seed = decodeHex(replacementVectors.valid[0]!.encoded);
    let accepted = 0;
    for (let i = 0; i < 400; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const decoded = decodeReplacementStatement(candidate);
        const reencoded = encodeReplacementStatement(decoded);
        expect(bytesEqual(reencoded, candidate)).toBe(true);
        accepted++;
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
    expect(accepted).toBeGreaterThan(0);
  });

  it('fuzzes decodeAndVerifyInstanceExport', async () => {
    const rng = new Prng(0x5005);
    const salmonId = decodeHex(
      keysVectors.ml_dsa_87.find(k => k.name === 'salmon_identity')!.public_key,
    );
    const salmonRec = decodeHex(
      keysVectors.ml_dsa_87.find(k => k.name === 'salmon_recovery')!.public_key,
    );
    const endorsement = decodeHex(endorsementVectors.valid[0]!.encoded);
    const envRaw = decodeHex(envelopeVectors.valid[1]!.envelope);
    const envDec = decodeEnvelope(envRaw);
    const envMailId = await computeMailId(envRaw);
    const burnRaw = decodeHex(burnVectors.valid[0]!.encoded);
    const burnDec = decodeBurnStatement(burnRaw);

    const seed = await encodeInstanceExport({
      host: 'eee.coffee',
      exportedAt: 1764300100n,
      accounts: [
        {
          address: 'salmon@eee.coffee',
          identityKey: salmonId,
          recoveryKey: salmonRec,
          endorsement,
          statements: [],
          replacedKeys: [],
        },
      ],
      destroyedAddresses: ['gone_user@eee.coffee'],
      envelopes: [
        {
          mailIdHex: encodeHex(envMailId),
          sender: envDec.sender,
          recipient: envDec.recipient,
          createdAt: envDec.createdAt,
          data: envRaw,
        },
      ],
      entries: [
        {
          address: 'salmon@eee.coffee',
          folder: envDec.sender === 'salmon@eee.coffee' ? 2 : 1,
          mailId: envMailId,
          mailIdHex: encodeHex(envMailId),
          receivedAt: 1764300010n,
        },
      ],
      blocks: [{address: 'salmon@eee.coffee', target: 'spam.example'}],
      burns: [
        {
          mailId: burnDec.mailId,
          mailIdHex: encodeHex(burnDec.mailId),
          sender: burnDec.actor,
          recipient: 'flat_white@shyake-latte.workers.dev',
          createdAt: 1764300000n,
          burnedAt: 1764300050n,
          relay: 1,
          statement: burnRaw,
        },
      ],
    });

    // Exact round-trip on the unmutated seed.
    const decodedSeed = await decodeAndVerifyInstanceExport(seed, 'eee.coffee');
    const reencodedSeed = await encodeInstanceExport(decodedSeed);
    expect(bytesEqual(reencodedSeed, seed)).toBe(true);

    // Every single mutation to a valid SHYI export changes hash or structure and must fail,
    // or if accepted must re-encode byte-for-byte identically.
    for (let i = 0; i < 150; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const decoded = await decodeAndVerifyInstanceExport(
          candidate,
          'eee.coffee',
        );
        const reencoded = await encodeInstanceExport(decoded);
        expect(bytesEqual(reencoded, candidate)).toBe(true);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
  });
});

describe('mutation fuzzing: text and JSON decoders', () => {
  it('fuzzes base64url and hex decoders for canonical round-trip', () => {
    const rng = new Prng(0x6006);
    for (let i = 0; i < 1000; i++) {
      const s = mutateString('SGVsbG8td29ybGRfMTIz', rng);
      try {
        const raw = decodeBase64Url(s);
        expect(encodeBase64Url(raw)).toBe(s);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }

      const h = mutateString('0123456789abcdef', rng);
      try {
        const raw = decodeHex(h);
        expect(encodeHex(raw)).toBe(h);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
  });

  it('fuzzes canonical address, host, and request target parsers', () => {
    const rng = new Prng(0x7007);
    for (let i = 0; i < 1000; i++) {
      const addr = mutateString('salmon@eee.coffee:8787', rng);
      try {
        const parsed = parseCanonicalAddress(addr);
        expect(parsed.canonical).toBe(addr);
        expect(`${parsed.local}@${parsed.host}`).toBe(addr);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }

      const host = mutateString('127.0.0.1:8787', rng);
      try {
        const parsed = parseCanonicalHost(host);
        expect(parsed.canonical).toBe(host);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }

      const target = mutateString('mail?folder=inbox&limit=50', rng);
      try {
        const parsed = parseRequestTarget(target);
        expect(parsed.raw).toBe(target);
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
  });

  it('fuzzes strict JSON parser', () => {
    const rng = new Prng(0x8008);
    const seed = encodeUtf8(
      '{"a":1,"b":"hello\\u0041\\ud83d\\ude00","c":[true,false,null,{}]}',
    );
    for (let i = 0; i < 1000; i++) {
      const candidate = mutateBytes(seed, rng);
      try {
        const obj = parseStrictJsonObject(candidate);
        expect(obj.type).toBe('object');
      } catch (e) {
        expect(e).toBeInstanceOf(DecodeError);
      }
    }
  });
});
