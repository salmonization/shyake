import {env, runInDurableObject} from 'cloudflare:test';
import {describe, expect, it, vi} from 'vitest';
import {Mail, checkEnvelope, hashEnvelope} from '../src/mail';
import {InstanceStore} from '../src/store';
import {Account, call, envelope, newAccount, register, send} from './helpers';

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

interface Inside {
  waiters: Map<string, Set<unknown>>;
  listAfter: (...args: unknown[]) => unknown;
  listMail: InstanceStore['listMail'];
  run: (write: boolean, fn: () => void) => unknown;
  store: (m: Mail, folders: [string, number][]) => void;
}

function inside<T>(fn: (store: Inside) => T | Promise<T>): Promise<T> {
  const stub = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  return runInDurableObject(stub, (o: InstanceStore) =>
    fn(o as unknown as Inside),
  );
}

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

describe('waiting for mail (SPEC.md §9.5.8)', () => {
  it('ends the wait in the object when the client goes', async () => {
    const a = await registered();
    const ctl = new AbortController();
    const waiting = call('GET', 'mail?folder=inbox&wait=25', {
      as: a,
      signal: ctl.signal,
    }).catch(() => null);
    await sleep(500);
    expect(await inside(s => s.waiters.size)).toBe(1);
    ctl.abort();
    await waiting;
    await sleep(500);
    expect(await inside(s => s.waiters.size)).toBe(0);
  });

  it('sees an entry stored right after the query found none', async () => {
    const a = await registered();
    const {mail} = checkEnvelope(
      await hashEnvelope(await envelope(a, a.address)),
    );
    const auth = {
      address: a.address,
      kind: 'identity' as const,
      key: a.identityKey,
    };
    const start = Date.now();
    const r = await inside(s => {
      const list = s.listAfter.bind(s);
      vi.spyOn(s, 'listAfter').mockImplementationOnce((...args) => {
        queueMicrotask(() =>
          s.run(true, () => s.store(mail, [[a.address, 1]])),
        );
        return list(...args);
      });
      return s.listMail(auth, 'inbox', undefined, 10, 10);
    });
    vi.restoreAllMocks();
    expect(r).toMatchObject({ok: {entries: [{sender: a.address}]}});
    expect(Date.now() - start).toBeLessThan(5000);
  });

  it('wakes a wait on the inbox for inbox entries only', async () => {
    const [a, b] = [await registered(), await registered()];
    const env1 = await envelope(a, b.address);
    const waiting = call('GET', 'mail?folder=inbox&wait=3', {as: a});
    await sleep(500);
    const spy = await inside(s => vi.spyOn(s, 'listAfter'));
    expect((await send(a, env1)).status).toBe(201);
    await sleep(300);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
    const r = await waiting;
    expect(r.body.entries).toHaveLength(0);
  });
});
