import {describe, expect, it} from 'vitest';
import {
  canonicalAddress,
  canonicalHost,
  isAddress,
  isHost,
} from '../src/address';
import {
  DecodeError,
  concat,
  equal,
  fromBase64url,
  toBase64url,
  utf8,
} from '../src/bytes';
import {
  ExportParser,
  ExportRecord,
  encodeHeader,
  encodeRecord,
} from '../src/exportfmt';
import {JsonError, parseJson} from '../src/json';
import {
  decodeBurn,
  decodeEndorsement,
  decodeEnvelope,
  decodeReplacement,
  encodeBurn,
  encodeEndorsement,
  encodeEnvelope,
  encodeReplacement,
} from '../src/objects';
import {parseTarget} from '../src/protocol';
import address from '../../../conformance/vectors/address.json';
import burn from '../../../conformance/vectors/burn.json';
import endorsement from '../../../conformance/vectors/endorsement.json';
import envelope from '../../../conformance/vectors/envelope.json';
import jsonBodies from '../../../conformance/vectors/json_bodies.json';
import keys from '../../../conformance/vectors/keys.json';
import replacement from '../../../conformance/vectors/replacement.json';
import request from '../../../conformance/vectors/request.json';

const ROUNDS = 20000;
const hex = (s: string) => Uint8Array.fromHex(s);

/** A seeded xorshift generator, so that a failure can be reproduced. */
class Rand {
  constructor(private s: number) {}
  next(): number {
    this.s ^= this.s << 13;
    this.s ^= this.s >>> 17;
    this.s ^= this.s << 5;
    return (this.s >>> 0) / 2 ** 32;
  }
  int(n: number): number {
    return Math.floor(this.next() * n);
  }
}

function splice(b: Uint8Array, at: number, drop: number, add: Uint8Array) {
  const out = new Uint8Array(b.length - drop + add.length);
  out.set(b.subarray(0, at));
  out.set(add, at);
  out.set(b.subarray(at + drop), at + add.length);
  return out;
}

function mutate(r: Rand, input: Uint8Array): Uint8Array {
  let b = input.slice();
  const steps = 1 + r.int(3);
  for (let i = 0; i < steps; i++) {
    const at = r.int(b.length + 1);
    const inside = at < b.length;
    switch (r.int(7)) {
      case 0:
        if (inside) b[at] ^= 1 << r.int(8);
        break;
      case 1:
        if (inside) b[at] = r.int(256);
        break;
      case 2:
        b = splice(b, at, 0, Uint8Array.of(r.int(256)));
        break;
      case 3:
        b = splice(
          b,
          at,
          Math.min(1 + r.int(4), b.length - at),
          new Uint8Array(),
        );
        break;
      case 4:
        b = b.slice(0, at);
        break;
      case 5: {
        const from = r.int(b.length + 1);
        b = splice(b, at, 0, b.slice(from, from + 8));
        break;
      }
      default:
        if (inside) b[at] = [0, 1, 0x7f, 0x80, 0xff][r.int(5)];
    }
  }
  return b;
}

function roundTrip(
  name: string,
  seeds: Uint8Array[],
  decode: (b: Uint8Array) => Uint8Array,
) {
  it(`${name}: accepted input encodes back to the same bytes`, () => {
    const r = new Rand(0x5eed + name.length);
    let accepted = 0;
    for (let i = 0; i < ROUNDS; i++) {
      const input = mutate(r, seeds[r.int(seeds.length)]);
      let out: Uint8Array;
      try {
        out = decode(input);
      } catch (e) {
        if (e instanceof DecodeError) continue;
        throw e;
      }
      accepted++;
      expect(equal(out, input)).toBe(true);
    }
    for (const s of seeds) expect(equal(decode(s), s)).toBe(true);
    expect(accepted).toBeLessThan(ROUNDS);
  });
}

function exportSeed(): Uint8Array {
  const ik = hex(keys.ml_dsa_87[0].public_key);
  const rk = hex(keys.ml_dsa_87[1].public_key);
  const env = hex(envelope.valid[0].envelope);
  const records: ExportRecord[] = [
    {
      kind: 1,
      address: 'salmon@eee.coffee',
      identityKey: ik,
      recoveryKey: rk,
      endorsement: hex(endorsement.valid[0].encoded),
      statements: [hex(replacement.valid[0].encoded)],
      replacedKeys: [rk],
      links: [],
    },
    {kind: 2, address: 'gone@eee.coffee'},
    {kind: 3, envelope: env},
    {
      kind: 4,
      address: 'salmon@eee.coffee',
      folder: 2,
      mailId: new Uint8Array(32),
      receivedAt: 1764300002n,
    },
    {kind: 5, address: 'salmon@eee.coffee', target: 'eee.coffee'},
    {
      kind: 6,
      mailId: new Uint8Array(32).fill(7),
      sender: 'salmon@eee.coffee',
      recipient: 'flat_white@shyake-latte.workers.dev',
      createdAt: 1764300000n,
      burnedAt: 1764300100n,
      relay: 1,
      statement: hex(burn.valid[0].encoded),
    },
    {kind: 7, records: 6n, hash: new Uint8Array(32)},
  ];
  return concat(
    encodeHeader('eee.coffee', 1764300200n),
    ...records.map(encodeRecord),
  );
}

function reencodeExport(b: Uint8Array): Uint8Array {
  const p = new ExportParser();
  p.push(b);
  const h = p.header();
  if (h === null) throw new DecodeError('truncated');
  const out = [encodeHeader(h.host, h.exportedAt)];
  for (let n = p.next(); n !== null; n = p.next())
    out.push(encodeRecord(n.record));
  if (p.pending > 0) throw new DecodeError('truncated');
  return concat(...out);
}

describe('mutated objects', () => {
  roundTrip(
    'endorsement',
    endorsement.valid.map(v => hex(v.encoded)),
    b => encodeEndorsement(decodeEndorsement(b)),
  );
  roundTrip(
    'envelope',
    envelope.valid.map(v => hex(v.envelope)),
    b => encodeEnvelope(decodeEnvelope(b)),
  );
  roundTrip(
    'burn statement',
    burn.valid.map(v => hex(v.encoded)),
    b => encodeBurn(decodeBurn(b)),
  );
  roundTrip(
    'replacement statement',
    replacement.valid.map(v => hex(v.encoded)),
    b => encodeReplacement(decodeReplacement(b)),
  );
  roundTrip('instance export', [exportSeed()], reencodeExport);
});

describe('mutated text', () => {
  it('JSON: anything accepted is also RFC 8259 JSON', () => {
    const r = new Rand(77);
    const seeds = [
      ...jsonBodies.descriptor_valid.map(v => utf8(v.body)),
      utf8('{"a":"\\ud83d\\ude00","b":[1,2.5e3,-0,{"c":null}],"d":true}'),
    ];
    for (let i = 0; i < ROUNDS; i++) {
      const input = mutate(r, seeds[r.int(seeds.length)]);
      try {
        parseJson(input);
      } catch (e) {
        if (e instanceof JsonError) continue;
        throw e;
      }
      expect(() => JSON.parse(new TextDecoder().decode(input))).not.toThrow();
    }
  });

  it('target: an accepted target is its own parts joined', () => {
    const r = new Rand(99);
    const seeds = request.valid.map(v => utf8(v.request.path));
    for (let i = 0; i < ROUNDS; i++) {
      const input = new TextDecoder().decode(
        mutate(r, seeds[r.int(seeds.length)]),
      );
      const t = parseTarget(input);
      if (t === null || t.duplicateParam) continue;
      const query = [...t.params].map(([k, v]) => `${k}=${v}`).join('&');
      expect(t.segments.join('/') + (query ? `?${query}` : '')).toBe(input);
    }
  });

  it('base64url: an accepted text is the one text of its bytes', () => {
    const r = new Rand(5);
    const seeds = [utf8('AAEC_-8'), utf8('SGVsbG8'), utf8('YWJjZA')];
    for (let i = 0; i < ROUNDS; i++) {
      const input = new TextDecoder().decode(
        mutate(r, seeds[r.int(seeds.length)]),
      );
      const b = fromBase64url(input);
      if (b !== null) expect(toBase64url(b)).toBe(input);
    }
  });

  it('address and host: an accepted text is canonical', () => {
    const r = new Rand(11);
    const seeds = [...address.valid, ...address.host_valid].map(v =>
      utf8(v.input),
    );
    for (let i = 0; i < ROUNDS; i++) {
      const input = new TextDecoder().decode(
        mutate(r, seeds[r.int(seeds.length)]),
      );
      if (isAddress(input)) expect(canonicalAddress(input)).toBe(input);
      if (isHost(input)) expect(canonicalHost(input)).toBe(input);
    }
  });
});
