import {SELF} from 'cloudflare:test';
import {describe, expect, it} from 'vitest';
import {toBase64url, utf8} from '../src/bytes';
import {HOST, call, newAccount, register} from './helpers';

const big = toBase64url(new Uint8Array(786433));
const small = toBase64url(new Uint8Array(100));

describe('POST relay body (SPEC.md §9.1, §9.5.11)', () => {
  const cases: [string, Record<string, string>, number, string][] = [
    ['pow missing', {envelope: small}, 400, 'bad_request'],
    ['pow not base64url', {envelope: small, pow: 'AA=='}, 400, 'bad_request'],
    [
      'pow of 15 bytes',
      {envelope: small, pow: 'A'.repeat(20)},
      403,
      'pow_invalid',
    ],
    ['large envelope, pow missing', {envelope: big}, 400, 'bad_request'],
    ['large envelope, bad pow', {envelope: big, pow: '!'}, 400, 'bad_request'],
    [
      'large envelope, pow of 16 bytes',
      {envelope: big, pow: 'A'.repeat(22)},
      413,
      'envelope_too_large',
    ],
  ];
  for (const [name, body, status, code] of cases) {
    it(name, async () => {
      const r = await call('POST', 'relay', {body});
      expect([r.status, r.body.error]).toEqual([status, code]);
    });
  }
});

describe('Shyake-Time (SPEC.md §9.3)', () => {
  for (const time of ['9007199254740992', '9999999999999999', '01', '+1', '']) {
    it(`${JSON.stringify(time)} is auth_failed`, async () => {
      const a = await newAccount();
      expect((await register(a)).status).toBe(201);
      const res = await SELF.fetch(`https://${HOST}/_shyake/v1/blocks`, {
        headers: {
          'shyake-address': a.address,
          'shyake-key': 'identity',
          'shyake-time': time,
          'shyake-signature': toBase64url(new Uint8Array(4627)),
        },
      });
      expect(res.status).toBe(401);
      expect(((await res.json()) as {error: string}).error).toBe('auth_failed');
    });
  }

  it('9007199254740991 is checked as a time', async () => {
    const res = await SELF.fetch(`https://${HOST}/_shyake/v1/blocks`, {
      headers: {
        'shyake-address': `nobody@${HOST}`,
        'shyake-key': 'identity',
        'shyake-time': '9007199254740991',
        'shyake-signature': toBase64url(new Uint8Array(4627)),
      },
    });
    expect(((await res.json()) as {error: string}).error).toBe(
      'time_out_of_window',
    );
  });
});

describe('JSON nesting in a request (SPEC.md §9.1)', () => {
  const relay = async (arrays: number) => {
    const x = '['.repeat(arrays) + ']'.repeat(arrays);
    const body = `{"envelope":"${small}","pow":"${'A'.repeat(22)}","x":${x}}`;
    const res = await SELF.fetch(`https://${HOST}/_shyake/v1/relay`, {
      method: 'POST',
      body: utf8(body),
    });
    return ((await res.json()) as {error: string}).error;
  };
  it('reaches the endpoint with 64 levels', async () => {
    expect(await relay(63)).toBe('pow_invalid');
  });
  it('answers bad_request to 65 levels', async () => {
    expect(await relay(64)).toBe('bad_request');
  });
});
