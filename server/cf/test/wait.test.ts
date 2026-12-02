import {env, runInDurableObject} from 'cloudflare:test';
import {describe, expect, it, vi} from 'vitest';
import {InstanceStore} from '../src/store';
import {Account, call, envelope, newAccount, register, send} from './helpers';

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));

interface Inside {
  waiters: Map<string, Set<unknown>>;
  listOnce: (...args: unknown[]) => unknown;
}

function inside<T>(fn: (store: Inside) => T): Promise<T> {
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

  it('wakes a wait on the inbox for inbox entries only', async () => {
    const [a, b] = [await registered(), await registered()];
    const env1 = await envelope(a, b.address);
    const waiting = call('GET', 'mail?folder=inbox&wait=3', {as: a});
    await sleep(500);
    const spy = await inside(s => vi.spyOn(s, 'listOnce'));
    expect((await send(a, env1)).status).toBe(201);
    await sleep(300);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
    const r = await waiting;
    expect(r.body.entries).toHaveLength(0);
  });
});
