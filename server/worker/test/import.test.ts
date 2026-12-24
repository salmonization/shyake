import {SELF, env, runInDurableObject} from 'cloudflare:test';
import {describe, expect, it, vi} from 'vitest';
import {Writer, concat, fromBase64url, toBase64url} from '../src/bytes';
import {sha256} from '../src/crypto';
import {ExportRecord, encodeHeader, encodeRecord} from '../src/exportfmt';
import {decodeEndorsement} from '../src/objects';
import {InstanceStore} from '../src/store';
import keys from '../../../conformance/vectors/keys.json';
import {
  Account,
  HOST,
  call,
  endorsement,
  newAccount,
  now,
  sign,
} from './helpers';

const SECRET = 'test-secret-test-secret-test-secret-0';
const KEM = Uint8Array.fromHex(keys.ml_kem_1024[0].public_key);
const DAY = 86400n;

async function endorse(a: Account, notBefore: bigint, notAfter: bigint) {
  const body = new Writer()
    .magic('SHYN')
    .bytes(KEM)
    .u64(notBefore)
    .u64(notAfter)
    .finish();
  return concat(
    body,
    await sign(a.identity.privateKey, 'shyake/v1/endorsement', body),
  );
}

async function exportOf(
  accounts: [Account, Uint8Array][],
): Promise<Uint8Array> {
  const parts = [encodeHeader(HOST, BigInt(now()))];
  for (const [a, e] of accounts) {
    const rec: ExportRecord = {
      kind: 1,
      address: a.address,
      identityKey: a.identityKey,
      recoveryKey: a.recoveryKey,
      endorsement: e,
      statements: [],
      replacedKeys: [],
      links: [],
    };
    parts.push(encodeRecord(rec));
  }
  const before = concat(...parts);
  const end = encodeRecord({
    kind: 7,
    records: BigInt(accounts.length),
    hash: await sha256(before),
  });
  return concat(before, end);
}

async function importExport(b: Uint8Array) {
  const res = await SELF.fetch(`https://${HOST}/_shyake-admin/import`, {
    method: 'POST',
    headers: {authorization: `Bearer ${SECRET}`},
    body: b,
  });
  return {status: res.status, body: (await res.json()) as {message?: string}};
}

function store() {
  return env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
}

describe('import check 3 and check 1 (SPEC.md §16.3, §6.4)', () => {
  it('rejects an endorsement longer than max_validity, and stays empty', async () => {
    const a = await newAccount();
    const t = BigInt(now());
    const r = await importExport(
      await exportOf([[a, await endorse(a, t, t + 91n * DAY)]]),
    );
    expect(r.status).toBe(400);
    expect((await call('GET', `accounts/${a.address}`)).status).toBe(404);
  });

  it('leaves nothing when storage fails in the middle', async () => {
    const [a, b] = [await newAccount(), await newAccount()];
    const t = BigInt(now());
    const exp = await exportOf([
      [a, await endorse(a, t, t + 30n * DAY)],
      [b, await endorse(b, t, t + 30n * DAY)],
    ]);
    await runInDurableObject(store(), (o: InstanceStore) => {
      const sql = (o as unknown as {sql: SqlStorage}).sql;
      const exec = sql.exec.bind(sql);
      let accounts = 0;
      vi.spyOn(sql, 'exec').mockImplementation((q: string, ...args) => {
        if (q.includes('INSERT INTO accounts') && ++accounts === 2) {
          throw new Error('injected storage failure');
        }
        return exec(q, ...args);
      });
    });
    expect((await importExport(exp)).status).toBe(400);
    await runInDurableObject(store(), (o: InstanceStore) => {
      vi.restoreAllMocks();
      const sql = (o as unknown as {sql: SqlStorage}).sql;
      const n = sql.exec('SELECT count(*) AS n FROM accounts').one().n;
      expect(n).toBe(0);
    });
    expect((await call('GET', `accounts/${a.address}`)).status).toBe(404);
  });

  it('keeps a not_before above 2^53 - 1 and compares it as a u64', async () => {
    const a = await newAccount();
    const nb = (1n << 62n) + 1n;
    const e = await endorse(a, nb, nb + 30n * DAY);
    const r = await importExport(await exportOf([[a, e]]));
    expect(r.status).toBe(200);
    const path = `accounts/${a.address}/endorsement`;
    const current = toBase64url(await endorsement(a));
    expect(
      (await call('PUT', path, {as: a, body: {endorsement: current}})).status,
    ).toBe(200);
    const id = await call('GET', `accounts/${a.address}`);
    const stored = decodeEndorsement(
      fromBase64url(id.body.endorsement as string)!,
    );
    expect(stored.notBefore).toBe(nb);
  });
});
