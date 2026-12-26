import {env, evictDurableObject, runInDurableObject} from 'cloudflare:test';
import {beforeEach, describe, expect, it} from 'vitest';
import {hostOf} from '../src/address';
import {toBase64url, toHex} from '../src/bytes';
import {ConfigEnv, ConfigError, loadConfig} from '../src/config';
import {sha256} from '../src/crypto';
import {checkEnvelope, hashEnvelope} from '../src/mail';
import {InstanceStore} from '../src/store';
import {
  Account,
  HOST,
  burnStatement,
  call,
  envelope,
  newAccount,
  now,
  prepareSend,
  register,
  send,
} from './helpers';

const OFF = 100;

interface Inside {
  env: ConfigEnv;
  sql: SqlStorage;
}

function store(name = 'instance'): DurableObjectStub<InstanceStore> {
  return env.SHYAKE_STORE.get(
    env.SHYAKE_STORE.idFromName(name),
  ) as DurableObjectStub<InstanceStore>;
}

function inside<T>(fn: (o: Inside) => T, stub = store()): Promise<T> {
  return runInDurableObject(stub, (o: InstanceStore) =>
    fn(o as unknown as Inside),
  );
}

function configure(
  quota: number,
  sender: number,
  host: number,
  stub = store(),
): Promise<void> {
  return inside(o => {
    o.env = {
      ...o.env,
      SHYAKE_MAX_MAILBOX_BYTES: String(quota),
      SHYAKE_SENDER_SHARE_PERCENT: String(sender),
      SHYAKE_HOST_SHARE_PERCENT: String(host),
    };
  }, stub);
}

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

async function remote(address: string): Promise<Account> {
  return {...(await newAccount()), address};
}

async function relay(from: Account, e: Uint8Array): Promise<string> {
  const {mail} = checkEnvelope(await hashEnvelope(e));
  const r = await store().storeInbox(mail, from.identityKey);
  return 'error' in r ? r.error : 'stored';
}

async function sent(from: Account, e: Uint8Array): Promise<unknown> {
  const r = await send(from, e);
  return r.status <= 201 ? 'stored' : r.body.error;
}

/** SPEC.md §12.4 (D52). */
function recount(o: Inside) {
  const inbox = new Map<string, number>();
  const shares = new Map<string, number>();
  const add = (m: Map<string, number>, k: string, n: number) =>
    m.set(k, (m.get(k) ?? 0) + n);
  for (const a of o.sql.exec('SELECT address FROM accounts')) {
    inbox.set(a.address as string, 0);
  }
  for (const r of o.sql.exec(
    `SELECT e.address, v.sender, v.envelope FROM entries e
     JOIN envelopes v ON v.mail_id = e.mail_id WHERE e.folder = 1`,
  )) {
    const [to, from] = [r.address as string, r.sender as string];
    const size = (r.envelope as ArrayBuffer).byteLength;
    add(inbox, to, size);
    if (from === to) continue;
    add(shares, `${to} ${from}`, size);
    if (hostOf(from) !== HOST) add(shares, `${to} ${hostOf(from)}`, size);
  }
  return {inbox, shares};
}

function counted(o: Inside) {
  const inbox = new Map<string, number>();
  const shares = new Map<string, number>();
  for (const r of o.sql.exec('SELECT address, inbox_bytes FROM accounts')) {
    inbox.set(r.address as string, r.inbox_bytes as number);
  }
  for (const r of o.sql.exec('SELECT * FROM inbox_shares')) {
    shares.set(`${r.address} ${r.party}`, r.bytes as number);
  }
  return {inbox, shares};
}

async function expectCountsMatch(stub = store()) {
  const [is, want] = await inside(o => [counted(o), recount(o)], stub);
  expect(is).toEqual(want);
  return is;
}

beforeEach(() => configure(4_000_000, OFF, OFF));

describe('the settings of the shares', () => {
  const load = (vars: ConfigEnv) => loadConfig({SHYAKE_HOST: HOST, ...vars});

  it('are 25 and 50 percent by default', () => {
    const c = load({SHYAKE_MAX_MAILBOX_BYTES: '1000'});
    expect([c.senderShareBytes, c.hostShareBytes]).toEqual([250, 500]);
  });

  for (const [name, member] of [
    ['SHYAKE_SENDER_SHARE_PERCENT', 'senderShareBytes'],
    ['SHYAKE_HOST_SHARE_PERCENT', 'hostShareBytes'],
  ] as const) {
    it(`${name} is an integer from 1 to 100`, () => {
      const at = (percent: string, quota = '199') =>
        load({SHYAKE_MAX_MAILBOX_BYTES: quota, [name]: percent})[member];
      expect([at('1'), at('50'), at('100')]).toEqual([1, 99, 199]);
      for (const bad of ['0', '101', '-1', '2.5', '25%', 'x']) {
        expect(() => at(bad)).toThrow(ConfigError);
      }
    });

    it(`${name} is exact for the largest quota`, () => {
      const quota = Number.MAX_SAFE_INTEGER;
      for (let p = 1; p <= 100; p++) {
        const vars = {SHYAKE_MAX_MAILBOX_BYTES: `${quota}`, [name]: `${p}`};
        const exact = (BigInt(quota) * BigInt(p)) / 100n;
        expect(BigInt(load(vars)[member])).toBe(exact);
      }
    });
  }
});

describe('the share of a sender address', () => {
  for (const kind of ['local', 'relayed'] as const) {
    const from = () =>
      kind === 'local' ? registered() : remote('salmon@other.coffee');
    const deliver = kind === 'local' ? sent : relay;

    it(`holds mail up to the exact byte, ${kind}`, async () => {
      const [a, b] = [await from(), await registered()];
      const mails = [
        await envelope(a, b.address),
        await envelope(a, b.address),
        await envelope(a, b.address),
      ];
      const two = 2 * mails[0].length;
      await configure(4 * two, 25, OFF);
      expect(await deliver(a, mails[0])).toBe('stored');
      expect(await deliver(a, mails[1])).toBe('stored');
      expect(await deliver(a, mails[2])).toBe('mailbox_full');
      await expectCountsMatch();
    });

    it(`rounds down, ${kind}`, async () => {
      const [a, b] = [await from(), await registered()];
      const mails = [
        await envelope(a, b.address),
        await envelope(a, b.address),
      ];
      await configure(8 * mails[0].length - 1, 25, OFF);
      expect(await deliver(a, mails[0])).toBe('stored');
      expect(await deliver(a, mails[1])).toBe('mailbox_full');
    });

    it(`does not check a mail already held, ${kind}`, async () => {
      const [a, b] = [await from(), await registered()];
      const e = await envelope(a, b.address);
      await configure(4 * e.length, 25, 25);
      expect(await deliver(a, e)).toBe('stored');
      expect(await deliver(a, e)).toBe('stored');
      await configure(4 * e.length, 1, 1);
      expect(await deliver(a, e)).toBe('stored');
      await expectCountsMatch();
    });
  }

  it('leaves room for other senders, and other inboxes', async () => {
    const [a, b, c] = [
      await registered(),
      await registered(),
      await registered(),
    ];
    const e = await envelope(a, b.address);
    await configure(5 * e.length, 25, OFF);
    expect(await sent(a, e)).toBe('stored');
    expect(await sent(a, await envelope(a, b.address))).toBe('mailbox_full');
    expect(await sent(c, await envelope(c, b.address))).toBe('stored');
    expect(await sent(a, await envelope(a, c.address))).toBe('stored');
  });

  it('is held by deliveries that arrive at the same time', async () => {
    const [a, b] = [await registered(), await registered()];
    const mails = await Promise.all(
      Array.from({length: 6}, () => envelope(a, b.address)),
    );
    await configure(8 * mails[0].length, 25, OFF);
    const go = await Promise.all(mails.map(e => prepareSend(a, e)));
    const answers = await Promise.all(go.map(f => f()));
    expect(answers.map(r => r.status).sort()).toEqual([
      201, 201, 507, 507, 507, 507,
    ]);
    await expectCountsMatch();
  });
});

describe('the share of a sender host', () => {
  it('holds all its senders together, up to the exact byte', async () => {
    const b = await registered();
    const [x, y] = [
      await remote('salmon@other.coffee'),
      await remote('latte1@other.coffee'),
    ];
    const e = await envelope(x, b.address);
    await configure(4 * e.length, OFF, 50);
    expect(await relay(x, e)).toBe('stored');
    expect(await relay(y, await envelope(y, b.address))).toBe('stored');
    expect(await relay(x, await envelope(x, b.address))).toBe('mailbox_full');
    expect(await relay(y, await envelope(y, b.address))).toBe('mailbox_full');
    await expectCountsMatch();
  });

  it('rounds down', async () => {
    const b = await registered();
    const x = await remote('salmon@other.coffee');
    const e = await envelope(x, b.address);
    await configure(4 * e.length - 1, OFF, 50);
    expect(await relay(x, e)).toBe('stored');
    expect(await relay(x, await envelope(x, b.address))).toBe('mailbox_full');
  });

  it('counts each port as a host of its own', async () => {
    const b = await registered();
    const [x, y] = [
      await remote('salmon@other.coffee:8443'),
      await remote('salmon@other.coffee:8444'),
    ];
    const e = await envelope(x, b.address);
    await configure(4 * e.length, OFF, 25);
    expect(await relay(x, e)).toBe('stored');
    expect(await relay(y, await envelope(y, b.address))).toBe('stored');
    expect(await relay(x, await envelope(x, b.address))).toBe('mailbox_full');
  });

  it('does not exist for the host of the instance', async () => {
    const b = await registered();
    const [x, y] = [await registered(), await registered()];
    const e = await envelope(x, b.address);
    await configure(4 * e.length, OFF, 1);
    expect(await sent(x, e)).toBe('stored');
    expect(await sent(y, await envelope(y, b.address))).toBe('stored');
  });
});

describe('mail to oneself', () => {
  it('has no share, only the quota', async () => {
    const [a, b] = [await registered(), await registered()];
    const e = await envelope(a, a.address);
    await configure(4 * e.length, 25, 1);
    for (let i = 0; i < 3; i++) {
      expect(await sent(a, await envelope(a, a.address))).toBe('stored');
    }
    expect(await sent(b, await envelope(b, a.address))).toBe('stored');
    expect(await sent(a, await envelope(a, a.address))).toBe('mailbox_full');
    await expectCountsMatch();
  });
});

describe('the counts of the shares', () => {
  const burn = async (actor: Account, id: Uint8Array) => {
    const statement = toBase64url(await burnStatement(actor, id));
    const r = await call('POST', 'burn', {as: actor, body: {statement}});
    expect(r.status).toBe(200);
  };

  it('free the size of a burned mail, by either party', async () => {
    const [a, b] = [await registered(), await registered()];
    const mails = [];
    for (let i = 0; i < 3; i++) mails.push(await envelope(a, b.address));
    await configure(4 * mails[0].length, 25, OFF);
    expect(await sent(a, mails[0])).toBe('stored');
    expect(await sent(a, mails[1])).toBe('mailbox_full');
    await burn(b, await sha256(mails[0]));
    expect(await sent(a, mails[1])).toBe('stored');
    await burn(a, await sha256(mails[1]));
    expect(await sent(a, mails[2])).toBe('stored');
    await expectCountsMatch();
  });

  it('free the size of a mail burned by its remote sender', async () => {
    const b = await registered();
    const x = await remote('salmon@other.coffee');
    const mails = [await envelope(x, b.address), await envelope(x, b.address)];
    await configure(4 * mails[0].length, 25, 25);
    expect(await relay(x, mails[0])).toBe('stored');
    expect(await relay(x, mails[1])).toBe('mailbox_full');
    await store().burnRelayedIn(await sha256(mails[0]), x.address);
    const {shares} = await expectCountsMatch();
    expect([...shares.keys()].filter(k => k.startsWith(b.address))).toEqual([]);
    expect(await relay(x, mails[1])).toBe('stored');
  });

  it('match the entries after deliveries, burns, a destruction, an import, and an upgrade', async () => {
    const locals = [await registered(), await registered(), await registered()];
    const remotes = [
      await remote('salmon@other.coffee'),
      await remote('latte1@other.coffee'),
      await remote('salmon@other.coffee:8443'),
    ];
    const held: {id: Uint8Array; from: Account; to: Account}[] = [];
    for (const to of locals) {
      for (const from of [...locals, ...remotes]) {
        for (const size of [0, 20_000]) {
          const e = await envelope(from, to.address, now(), size);
          const put = remotes.includes(from) ? relay : sent;
          expect(await put(from, e)).toBe('stored');
          held.push({id: await sha256(e), from, to});
        }
      }
    }
    await expectCountsMatch();

    for (const [i, m] of held.entries()) {
      if (i % 3 !== 0) continue;
      if (remotes.includes(m.from)) {
        await store().burnRelayedIn(m.id, m.from.address);
      } else {
        await burn(i % 2 ? m.from : m.to, m.id);
      }
    }
    await expectCountsMatch();

    const gone = locals[2];
    const destroyed = await call('DELETE', `accounts/${gone.address}`, {
      as: gone,
      key: 'recovery',
    });
    expect(destroyed.status).toBe(200);
    const before = await expectCountsMatch();
    expect([...before.shares.keys()].join()).not.toContain(`${gone.address} `);
    expect(before.shares.size).toBeGreaterThan(6);

    const copy = store(
      `copy-${toHex(crypto.getRandomValues(new Uint8Array(4)))}`,
    );
    await configure(1, 1, 1, copy);
    const exported = await store().exportData();
    expect(await copy.importData(exported)).toHaveProperty('ok');
    expect(await expectCountsMatch(copy)).toEqual(before);

    await inside(o => {
      o.sql.exec('DROP TABLE inbox_shares');
      o.sql.exec("DELETE FROM meta WHERE key = 'inbox_shares'");
    });
    await evictDurableObject(store());
    expect(await expectCountsMatch()).toEqual(before);
  });
});
