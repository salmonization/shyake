import {SELF, env} from 'cloudflare:test';
import {describe, expect, it} from 'vitest';
import {fromBase64url, toHex, utf8} from '../src/bytes';
import {sha256} from '../src/crypto';
import {InstanceStore} from '../src/store';
import {
  Account,
  HOST,
  call,
  envelope,
  newAccount,
  now,
  prepareSend,
  register,
  send,
} from './helpers';

const MAX = 786432;
const SECRET = 'test-secret-test-secret-test-secret-0';

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

describe('the largest inputs SPEC.md allows', () => {
  it('stores and serves an envelope of max_envelope_size', async () => {
    const [a, b] = [await registered(), await registered()];
    const env1 = await envelope(a, b.address, now(), MAX);
    expect(env1.length).toBeGreaterThan(MAX - 16384);
    expect(env1.length).toBeLessThanOrEqual(MAX);
    const submit = await prepareSend(a, env1);
    const t = performance.now();
    const r = await submit();
    const sendMs = performance.now() - t;
    expect(r.status).toBe(201);
    const id = toHex(await sha256(env1));
    const got = await call('GET', `mail/${id}`, {as: b});
    expect(fromBase64url(got.body.envelope as string)).toEqual(env1);
    console.log(
      `POST mail of ${env1.length} bytes, whole request: ${sendMs.toFixed(0)} ms`,
    );
  });

  it('reads a body of the largest size and refuses one byte more', async () => {
    const limit = Math.ceil((MAX * 4) / 3) + 4096;
    const at = (n: number) => {
      const head = '{"envelope":"AA","pow":"AAAAAAAAAAAAAAAAAAAAAA","x":"';
      return utf8(head + 'x'.repeat(n - head.length - 2) + '"}');
    };
    const post = async (b: Uint8Array) => {
      const res = await SELF.fetch(`https://${HOST}/_shyake/v1/relay`, {
        method: 'POST',
        body: b,
      });
      return ((await res.json()) as {error: string}).error;
    };
    expect(await post(at(limit))).toBe('pow_invalid');
    expect(await post(at(limit + 1))).toBe('envelope_too_large');
  });

  it('moves an export larger than one RPC message (32 MiB)', async () => {
    const from = await registered();
    const recipients: Account[] = [];
    for (let i = 0; i < 12; i++) recipients.push(await registered());
    for (let i = 0; i < 45; i++) {
      const to = recipients[i % recipients.length];
      const r = await send(from, await envelope(from, to.address, now(), MAX));
      expect(r.status).toBe(201);
    }
    const t = performance.now();
    const res = await SELF.fetch(`https://${HOST}/_shyake-admin/export`, {
      headers: {authorization: `Bearer ${SECRET}`},
    });
    expect(res.status).toBe(200);
    const [counted, forward] = res.body!.tee();
    const other = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('other'));
    const imported = (other as DurableObjectStub<InstanceStore>).importData(
      forward,
    );
    let size = 0;
    for await (const chunk of counted) size += chunk.length;
    const result = await imported;
    const ms = performance.now() - t;
    expect(size).toBeGreaterThan(32 << 20);
    expect(result).toHaveProperty('ok');
    console.log(`export and import of ${size} bytes: ${ms.toFixed(0)} ms`);
  });
});
