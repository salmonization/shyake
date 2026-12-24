import {env, runInDurableObject} from 'cloudflare:test';
import {expect, it, vi} from 'vitest';
import {toHex} from '../src/bytes';
import {sha256} from '../src/crypto';
import {InstanceStore} from '../src/store';
import {call, envelope, newAccount, prepareSend, register} from './helpers';

interface Inside {
  sql: SqlStorage;
  stored: string[];
  waiters: Map<string, Set<unknown>>;
}

function inside<T>(fn: (o: Inside) => T): Promise<T> {
  const stub = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  return runInDurableObject(stub, (o: InstanceStore) =>
    fn(o as unknown as Inside),
  );
}

it('leaves no half-written mail when storage fails', async () => {
  const [a, b] = [await newAccount(), await newAccount()];
  expect((await register(a)).status).toBe(201);
  expect((await register(b)).status).toBe(201);
  const env1 = await envelope(a, b.address);
  const id = toHex(await sha256(env1));
  const submit = await prepareSend(a, env1);
  const waiting = call('GET', 'mail?folder=inbox&wait=3', {as: b});
  await new Promise(r => setTimeout(r, 300));
  await inside(o => {
    const exec = o.sql.exec.bind(o.sql);
    let entries = 0;
    vi.spyOn(o.sql, 'exec').mockImplementation((q: string, ...args) => {
      if (q.includes('INSERT INTO entries') && ++entries === 2) {
        throw new Error('injected storage failure');
      }
      return exec(q, ...args);
    });
  });
  const failed = await submit();
  await inside(() => vi.restoreAllMocks());
  expect([failed.status, failed.body.error]).toEqual([500, 'internal_error']);
  const counts = await inside(o => ({
    envelopes: o.sql.exec('SELECT count(*) AS n FROM envelopes').one().n,
    entries: o.sql.exec('SELECT count(*) AS n FROM entries').one().n,
    seq: o.sql.exec('SELECT sum(last_seq) AS n FROM accounts').one().n,
    inbox: o.sql.exec('SELECT sum(inbox_bytes) AS n FROM accounts').one().n,
    stored: o.stored.length,
    waiting: o.waiters.size,
  }));
  expect(counts).toEqual({
    envelopes: 0,
    entries: 0,
    seq: 0,
    inbox: 0,
    stored: 0,
    waiting: 1,
  });
  expect((await call('GET', `mail/${id}`, {as: a})).status).toBe(404);
  expect((await submit()).status).toBe(201);
  expect((await waiting).body.entries).toHaveLength(1);
});
