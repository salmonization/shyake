import {
  SELF,
  env,
  evictDurableObject,
  runInDurableObject,
} from 'cloudflare:test';
import {describe, expect, it, vi} from 'vitest';
import {Writer, concat, toBase64url, utf8} from '../src/bytes';
import {parseDescriptor} from '../src/identity';
import {Members, parseJsonObject} from '../src/json';
import {fingerprint} from '../src/crypto';
import worker from '../src/index';
import {isWebSocketUpgrade} from '../src/protocol';
import {InstanceStore} from '../src/store';
import {UPGRADE, login, loginMessage, open} from './channel';
import {
  Account,
  HOST,
  call,
  endorsement,
  envelope,
  newAccount,
  now,
  prepareSend,
  register,
  send,
  sign,
} from './helpers';

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

function store() {
  return env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
}

describe('opening the channel (SPEC.md §9.6)', () => {
  it('is in the descriptor', async () => {
    expect((await call('GET', 'instance')).body.notify).toBe(true);
  });

  it('is not served when SHYAKE_NOTIFY is off', async () => {
    const off = {...env, SHYAKE_NOTIFY: 'off'};
    const get = (path: string, headers = {}) =>
      worker.fetch(
        new Request(`https://${HOST}/_shyake/v1/${path}`, {headers}),
        off,
      );
    const d = (await (await get('instance')).json()) as object;
    expect('notify' in d).toBe(false);
    const r = await get('notify', UPGRADE);
    expect(r.status).toBe(400);
    expect(((await r.json()) as {error: string}).error).toBe('bad_request');
  });

  it('answers bad_request to a request that is not an upgrade', async () => {
    const r = await call('GET', 'notify');
    expect([r.status, r.body.error]).toEqual([400, 'bad_request']);
  });

  it('answers bad_request to a query', async () => {
    const res = await SELF.fetch(`https://${HOST}/_shyake/v1/notify?a=b`, {
      headers: UPGRADE,
    });
    expect(res.status).toBe(400);
  });

  it('opens for a request from another origin', async () => {
    const res = await SELF.fetch(`https://${HOST}/_shyake/v1/notify`, {
      headers: {...UPGRADE, origin: 'https://other.coffee'},
    });
    expect(res.status).toBe(101);
    res.webSocket!.accept();
    res.webSocket!.close();
  });

  for (const upgrade of [undefined, 'h2c', 'websocket2', 'h2c, websocket']) {
    it(`answers bad_request to a handshake with Upgrade ${upgrade}`, async () => {
      const headers = new Headers(UPGRADE);
      if (upgrade === undefined) headers.delete('upgrade');
      else headers.set('upgrade', upgrade);
      const res = await SELF.fetch(`https://${HOST}/_shyake/v1/notify`, {
        headers,
      });
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({error: 'bad_request'});
    });
  }

  it('reads Upgrade case-insensitively and Connection as a list', async () => {
    const res = await SELF.fetch(`https://${HOST}/_shyake/v1/notify`, {
      headers: {
        ...UPGRADE,
        connection: 'keep-alive, Upgrade',
        upgrade: 'WebSocket',
      },
    });
    expect(res.status).toBe(101);
    res.webSocket!.accept();
    res.webSocket!.close();
  });

  it('compares the Upgrade token without regard to ASCII case only', () => {
    expect(isWebSocketUpgrade('websocket')).toBe(true);
    expect(isWebSocketUpgrade('WebSocket')).toBe(true);
    for (const v of [
      'websoc\u212Aet',
      'web\u017Focket',
      'h2c, websocket',
      '',
      null,
    ]) {
      expect(isWebSocketUpgrade(v)).toBe(false);
    }
  });

  it('sends a new challenge for each channel', async () => {
    const [x, y] = [await open(), await open()];
    expect(x.challenge).not.toEqual(y.challenge);
    x.ch.ws.close();
    y.ch.ws.close();
  });
});

describe('login (SPEC.md §9.6)', () => {
  it('answers ready to a valid login', async () => {
    const ch = await login(await registered());
    ch.ws.close();
  });

  it('closes with 4001 on a wrong signature', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    ch.ws.send(await loginMessage(a, challenge, a.recovery.privateKey));
    expect(await ch.closed).toBe(4001);
  });

  it('closes with 4001 on another challenge', async () => {
    const a = await registered();
    const {ch} = await open();
    const other = (await open()).challenge;
    ch.ws.send(await loginMessage(a, other));
    expect(await ch.closed).toBe(4001);
  });

  it('closes with 4001 on an unknown or remote account', async () => {
    for (const address of ['nobody_here@eee.coffee', 'salmon@other.coffee']) {
      const a = {...(await newAccount()), address};
      const {ch, challenge} = await open();
      ch.ws.send(await loginMessage(a, challenge));
      expect(await ch.closed).toBe(4001);
    }
  });

  it('closes with 4001 on a destroyed account', async () => {
    const a = await registered();
    const del = await call('DELETE', `accounts/${a.address}`, {
      as: a,
      key: 'recovery',
    });
    expect(del.status).toBe(200);
    const {ch, challenge} = await open();
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.closed).toBe(4001);
  });

  it('closes with 4001 when no login comes in 10 seconds', async () => {
    const {ch} = await open();
    const start = Date.now();
    expect(await ch.closed).toBe(4001);
    const took = Date.now() - start;
    expect(took).toBeGreaterThan(9000);
    expect(took).toBeLessThan(15000);
  }, 30_000);

  const bad: [string, string | Uint8Array][] = [
    ['binary', new Uint8Array([123, 125])],
    ['not JSON', 'hello'],
    ['an array', '[]'],
    ['no signature', '{"address":"salmon@eee.coffee"}'],
    ['a number for address', '{"address":1,"signature":"AA"}'],
    ['a duplicate member', '{"address":"a","address":"b","signature":"AA"}'],
    ['pong', 'pong'],
  ];
  for (const [name, message] of bad) {
    it(`closes with 4000 on ${name}`, async () => {
      const {ch} = await open();
      ch.ws.send(message);
      expect(await ch.closed).toBe(4000);
    });
  }

  it('closes with 4000 on a message after ready', async () => {
    const a = await registered();
    const ch = await login(a);
    ch.ws.send('{}');
    expect(await ch.closed).toBe(4000);
  });

  it('closes with 4000 on a second login before the answer', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    const m = await loginMessage(a, challenge);
    ch.ws.send(m);
    ch.ws.send(m);
    expect(await ch.closed).toBe(4000);
  });

  it('closes with 4001 on a login more than 10 seconds late', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    await runInDurableObject(store(), (o: InstanceStore) => {
      const sql = (o as unknown as {sql: SqlStorage}).sql;
      sql.exec(
        'UPDATE channels SET opened = opened - 11000 WHERE address IS NULL',
      );
    });
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.closed).toBe(4001);
  });

  it('takes a login of exactly 8192 bytes', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    const m = await loginMessage(a, challenge);
    ch.ws.send(m + ' '.repeat(8192 - m.length));
    expect(await ch.next()).toBe('{"ready":true}');
    ch.ws.close();
  });

  it('closes with 4000 on a login of 8193 bytes', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    const m = await loginMessage(a, challenge);
    ch.ws.send(m + ' '.repeat(8193 - m.length));
    expect(await ch.closed).toBe(4000);
  });

  it('counts the length in UTF-8 bytes', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    const m = await loginMessage(a, challenge);
    const pad = 'é'.repeat(1000);
    const long = `${m.slice(0, -1)},"pad":"${pad}"}`;
    expect(long.length).toBeLessThan(8192);
    expect(utf8(long).length).toBeGreaterThan(8192);
    ch.ws.send(long);
    expect(await ch.closed).toBe(4000);
  });

  it('closes the ninth channel of an account with 4003', async () => {
    const a = await registered();
    const chs = [];
    for (let i = 0; i < 8; i++) chs.push(await login(a));
    const {ch, challenge} = await open();
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.closed).toBe(4003);
    chs[0].ws.close();
    await new Promise(r => setTimeout(r, 200));
    chs[0] = await login(a);
    for (const c of chs) c.ws.close();
  });
});

async function addClosedChannel(address: string, tag: string) {
  await runInDurableObject(store(), (o: InstanceStore) => {
    (o as unknown as {sql: SqlStorage}).sql.exec(
      'INSERT INTO channels (tag, address, opened) VALUES (?, ?, 0)',
      tag,
      address,
    );
  });
}

function channelRows(address: string): Promise<number> {
  return runInDurableObject(
    store(),
    (o: InstanceStore) =>
      (o as unknown as {sql: SqlStorage}).sql
        .exec('SELECT count(*) AS n FROM channels WHERE address = ?', address)
        .one().n as number,
  );
}

describe('rows of channels whose WebSocket is gone', () => {
  it('do not count toward the limit of an account', async () => {
    const a = await registered();
    const chs = [];
    for (let i = 0; i < 7; i++) chs.push(await login(a));
    await addClosedChannel(a.address, 'gone-1');
    await addClosedChannel(a.address, 'gone-2');
    chs.push(await login(a));
    expect(await channelRows(a.address)).toBe(8);
    const {ch, challenge} = await open();
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.closed).toBe(4003);
    for (const c of chs) c.ws.close();
  });

  it('are deleted when a mail is announced', async () => {
    const a = await registered();
    const ch = await login(a);
    await addClosedChannel(a.address, 'gone-3');
    expect((await send(a, await envelope(a, a.address))).status).toBe(201);
    expect(await ch.drain()).toHaveLength(2);
    expect(await channelRows(a.address)).toBe(1);
    ch.ws.close();
  });
});

describe('notifications (SPEC.md §9.6)', () => {
  it('names only the folder that got an entry', async () => {
    const [from, to] = [await registered(), await registered()];
    const [chFrom, chTo] = [await login(from), await login(to)];
    expect((await send(from, await envelope(from, to.address))).status).toBe(
      201,
    );
    expect(await chTo.drain()).toEqual(['{"folder":"inbox"}']);
    expect(await chFrom.drain()).toEqual(['{"folder":"sent"}']);
  });

  it('names both folders for mail to oneself', async () => {
    const a = await registered();
    const ch = await login(a);
    expect((await send(a, await envelope(a, a.address))).status).toBe(201);
    expect((await ch.drain()).sort()).toEqual([
      '{"folder":"inbox"}',
      '{"folder":"sent"}',
    ]);
  });

  it('reaches every channel of the account and no other', async () => {
    const [from, to, other] = [
      await registered(),
      await registered(),
      await registered(),
    ];
    const chs = [await login(to), await login(to)];
    const chOther = await login(other);
    expect((await send(from, await envelope(from, to.address))).status).toBe(
      201,
    );
    for (const ch of chs) {
      expect(await ch.drain()).toEqual(['{"folder":"inbox"}']);
    }
    expect(await chOther.drain()).toEqual([]);
  });

  it('answers pong to ping, before and after login', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    ch.ws.send('ping');
    expect(await ch.next()).toBe('pong');
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.next()).toBe('{"ready":true}');
    ch.ws.send('ping');
    expect(await ch.next()).toBe('pong');
  });

  it('still notifies after the object hibernates', async () => {
    const [from, to] = [await registered(), await registered()];
    const ch = await login(to);
    const before = await runInDurableObject(store(), (o: InstanceStore) => o);
    await evictDurableObject(store());
    const after = await runInDurableObject(store(), (o: InstanceStore) => o);
    expect(after).not.toBe(before);
    expect((await send(from, await envelope(from, to.address))).status).toBe(
      201,
    );
    expect(await ch.drain()).toEqual(['{"folder":"inbox"}']);
  });

  it('logs in after the object hibernates between challenge and login', async () => {
    const a = await registered();
    const {ch, challenge} = await open();
    await evictDurableObject(store());
    ch.ws.send(await loginMessage(a, challenge));
    expect(await ch.next()).toBe('{"ready":true}');
  });

  it('sends nothing when the delivery fails to store', async () => {
    const [from, to] = [await registered(), await registered()];
    const ch = await login(to);
    const submit = await prepareSend(from, await envelope(from, to.address));
    await runInDurableObject(store(), (o: InstanceStore) => {
      const sql = (o as unknown as {sql: SqlStorage}).sql;
      const exec = sql.exec.bind(sql);
      vi.spyOn(sql, 'exec').mockImplementation((q: string, ...args) => {
        if (q.includes('INSERT INTO entries')) {
          throw new Error('injected storage failure');
        }
        return exec(q, ...args);
      });
    });
    const failed = await submit();
    await runInDurableObject(store(), () => vi.restoreAllMocks());
    expect(failed.status).toBe(500);
    expect(await ch.drain()).toEqual([]);
    expect((await submit()).status).toBe(201);
    expect(await ch.drain()).toEqual(['{"folder":"inbox"}']);
  });
});

async function replacement(a: Account): Promise<Account> {
  const next = await newAccount(a.address.split('@')[0]);
  const body = new Writer()
    .magic('SHYR')
    .ascii8(a.address)
    .bytes(await fingerprint(a.identityKey, a.recoveryKey))
    .bytes(next.identityKey)
    .bytes(next.recoveryKey)
    .u64(BigInt(now()))
    .finish();
  const sig = await sign(a.recovery.privateKey, 'shyake/v1/replace', body);
  const r = await call('POST', `accounts/${a.address}/replacement`, {
    as: a,
    key: 'recovery',
    body: {
      statement: toBase64url(concat(body, sig)),
      endorsement: toBase64url(await endorsement(next)),
    },
  });
  expect(r.status).toBe(200);
  return next;
}

describe('closing with 4002 (SPEC.md §9.6)', () => {
  it('closes every channel when the identity is replaced', async () => {
    const a = await registered();
    const [x, y] = [await login(a), await login(a)];
    const pending = await open();
    const next = await replacement(a);
    expect(await x.closed).toBe(4002);
    expect(await y.closed).toBe(4002);
    pending.ch.ws.send(await loginMessage(a, pending.challenge));
    expect(await pending.ch.closed).toBe(4001);
    (await login(next)).ws.close();
  });

  it('closes every channel when the account is destroyed', async () => {
    const [a, b] = [await registered(), await registered()];
    const [x, y, other] = [await login(a), await login(a), await login(b)];
    const r = await call('DELETE', `accounts/${a.address}`, {
      as: a,
      key: 'recovery',
    });
    expect(r.status).toBe(200);
    expect(await x.closed).toBe(4002);
    expect(await y.closed).toBe(4002);
    expect(await other.drain()).toEqual([]);
  });
});

describe('notify in a descriptor of another instance (SPEC.md §4.1.10)', () => {
  const base = {
    protocol: 1,
    host: 'other.coffee',
    registration: 'open',
    federation: 'open',
    max_envelope_size: 65536,
    pow_bits: 22,
  };
  const parse = (v: unknown) =>
    parseDescriptor(
      new Members(parseJsonObject(utf8(JSON.stringify({...base, notify: v})))),
    );
  it('takes a boolean', () => {
    expect(parse(true).notify).toBe(true);
    expect(parse(false).notify).toBe(false);
    expect(parse(undefined).notify).toBeUndefined();
  });
  for (const v of ['true', 1, 0, null, [], {}]) {
    it(`rejects ${JSON.stringify(v)}`, () => {
      expect(() => parse(v)).toThrow();
    });
  }
});
