import {env, runInDurableObject} from 'cloudflare:test';
import {expect, it} from 'vitest';
import {Mail} from '../../src/mail';
import {InstanceStore} from '../../src/store';
import {HOST, newAccount, now, register} from '../helpers';

const SIZE = 9000;
const HELD = Math.floor((64 << 20) / SIZE) - 600;
const ROUND = 500;

interface Inside {
  sql: SqlStorage;
  ctx: DurableObjectState;
  store(m: Mail, folders: [string, number][]): void;
  checkSpace(recipient: Record<string, SqlStorageValue>, m: Mail): void;
  shares(recipient: string, sender: string): object[];
}

function mail(sender: string, recipient: string): Mail {
  return {
    mailId: crypto.getRandomValues(new Uint8Array(32)),
    envelope: new Uint8Array(SIZE),
    sender,
    recipient,
    createdAt: now(),
  } as Mail;
}

it('measures the shares of an inbox near its quota', async () => {
  const to = await newAccount();
  expect((await register(to)).status).toBe(201);
  const stub = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  await runInDurableObject(stub, (instance: InstanceStore) => {
    const o = instance as unknown as Inside;
    const exec = o.sql.exec.bind(o.sql);
    const shares = o.shares.bind(o);
    const deliver = (m: Mail) =>
      o.ctx.storage.transactionSync(() => {
        const row = exec(
          'SELECT * FROM accounts WHERE address = ?',
          to.address,
        );
        o.checkSpace(row.one(), m);
        o.store(m, [[to.address, 1]]);
      });
    o.ctx.storage.transactionSync(() => {
      for (let i = 0; i < HELD; i++) {
        const host = i % 10 === 0 ? 'other.coffee' : `h${i}.coffee`;
        o.store(mail(`user_${i}@${host}`, to.address), [[to.address, 1]]);
      }
    });
    const measure = (on: boolean, sender: string) => {
      o.shares = on ? shares : () => [];
      const mails = Array.from({length: ROUND}, () => mail(sender, to.address));
      let each = 0;
      const undo = new Error();
      try {
        o.ctx.storage.transactionSync(() => {
          const start = performance.now();
          for (const m of mails) deliver(m);
          each = (performance.now() - start) / ROUND;
          throw undo;
        });
      } catch (e) {
        if (e !== undo) throw e;
      }
      return each;
    };
    const rowsWritten = (on: boolean, sender: string) => {
      o.shares = on ? shares : () => [];
      const cursors: SqlStorageCursor<Record<string, SqlStorageValue>>[] = [];
      o.sql.exec = ((q: string, ...a: SqlStorageValue[]) => {
        const c = exec(q, ...a);
        cursors.push(c);
        return c;
      }) as SqlStorage['exec'];
      deliver(mail(sender, to.address));
      o.sql.exec = exec;
      return cursors.reduce((n, c) => n + c.rowsWritten, 0);
    };
    const kinds: [string, boolean, string][] = [
      ['no shares', false, 'salmon@other.coffee'],
      ['local sender', true, `salmon@${HOST}`],
      ['remote sender', true, 'salmon@other.coffee'],
    ];
    const times = kinds.map((): number[] => []);
    for (let i = 0; i < 15; i++) {
      kinds.forEach(([, on, from], k) => times[k].push(measure(on, from)));
    }
    kinds.forEach(([name, on, from], k) => {
      const t = times[k].sort((x, y) => x - y);
      const us = (n: number) => (1000 * t[n]).toFixed(0);
      console.log(
        `${name}: median ${us(7)} µs (${us(0)} to ${us(14)}), ` +
          `${rowsWritten(on, from)} rows`,
      );
    });
    const sum = (where: string, party: string) => {
      const start = performance.now();
      for (let i = 0; i < 20; i++) {
        exec(
          `SELECT sum(length(v.envelope)) AS n FROM entries e
           JOIN envelopes v ON v.mail_id = e.mail_id
           WHERE e.address = ? AND e.folder = 1 AND ${where}`,
          to.address,
          party,
        ).one();
      }
      return (performance.now() - start) / 20;
    };
    console.log(
      `sums over ${HELD} entries instead: address ` +
        `${sum('v.sender = ?', 'salmon@other.coffee').toFixed(1)} ms, host ` +
        `${sum("substr(v.sender, instr(v.sender, '@') + 1) = ?", 'other.coffee').toFixed(1)} ms`,
    );
  });
});
