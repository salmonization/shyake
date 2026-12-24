import {afterEach, describe, expect, it, vi} from 'vitest';
import {utf8} from '../src/bytes';
import {IMPLEMENTATION} from '../src/config';
import {BodyError, MAX_IMPLEMENTATION, parseDescriptor} from '../src/identity';
import {Members, parseJsonObject} from '../src/json';
import {readLimited} from '../src/outbound';
import {call, newAccount, register} from './helpers';

const LIMIT = 1048576;

afterEach(() => vi.restoreAllMocks());

describe('implementation of a descriptor (SPEC.md §4.1.10)', () => {
  const parse = (implementation: string) =>
    parseDescriptor(
      new Members(
        parseJsonObject(
          utf8(
            JSON.stringify({
              protocol: 1,
              host: 'eee.coffee',
              registration: 'open',
              federation: 'open',
              max_envelope_size: 262144,
              pow_bits: 22,
              implementation,
            }),
          ),
        ),
      ),
    );
  const accepted: [string, string][] = [
    ['128 ASCII bytes', 'i'.repeat(128)],
    ['128 bytes of 3-byte characters', '鮭'.repeat(42) + 'ii'],
    ['128 bytes of 4-byte characters', '🍣'.repeat(32)],
  ];
  for (const [name, v] of accepted) {
    it(`accepts ${name}`, () => {
      expect(utf8(v)).toHaveLength(128);
      expect(parse(v).implementation).toBe(v);
    });
  }
  const refused: [string, string][] = [
    ['129 ASCII bytes', 'i'.repeat(129)],
    ['129 bytes in 43 characters', '鮭'.repeat(43)],
    ['129 bytes in 65 UTF-16 units', '🍣'.repeat(32) + 'i'],
  ];
  for (const [name, v] of refused) {
    it(`refuses ${name}`, () => {
      expect(utf8(v)).toHaveLength(129);
      expect(() => parse(v)).toThrow(BodyError);
    });
  }

  it('holds for the descriptor of this instance', async () => {
    const d = (await call('GET', 'instance')).body;
    expect(d.implementation).toBe(IMPLEMENTATION);
    expect(utf8(IMPLEMENTATION).length).toBeLessThanOrEqual(MAX_IMPLEMENTATION);
  });
});

/** A JSON object of exactly n bytes, in chunks of at most size bytes. */
function answer(n: number, size: number): ReadableStream<Uint8Array> {
  const b = utf8('{"x":"' + 'x'.repeat(n - 8) + '"}');
  let at = 0;
  return new ReadableStream({
    pull(ctrl) {
      if (at === b.length) return ctrl.close();
      ctrl.enqueue(b.slice(at, at + size));
      at = Math.min(at + size, b.length);
    },
  });
}

describe('the size of an answer from another instance (SPEC.md §10.5)', () => {
  for (const size of [65536, 2 * LIMIT]) {
    it(`reads 1048576 bytes in chunks of up to ${size}, and no more`, async () => {
      const read = (n: number) =>
        readLimited(new Response(answer(n, size)), LIMIT);
      expect(await read(LIMIT)).toHaveLength(LIMIT);
      expect(await read(LIMIT + 1)).toBeNull();
    });
  }

  it('proxies 1048576 bytes, and answers 502 to one byte more', async () => {
    const a = await newAccount();
    expect((await register(a)).status).toBe(201);
    for (const status of [200, 404]) {
      for (const n of [LIMIT, LIMIT + 1]) {
        const fetched = vi
          .spyOn(globalThis, 'fetch')
          .mockImplementation(
            async () => new Response(answer(n, 65536), {status}),
          );
        const r = await call(
          'GET',
          'accounts/flat_white@shyake-latte.workers.dev',
          {as: a},
        );
        expect(fetched).toHaveBeenCalledOnce();
        vi.restoreAllMocks();
        if (n === LIMIT) {
          expect(r.status).toBe(status);
          expect(r.body.x).toHaveLength(LIMIT - 8);
        } else {
          expect([r.status, r.body.error]).toEqual([
            502,
            'identity_unavailable',
          ]);
        }
      }
    }
  });
});
