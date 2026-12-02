import {describe, expect, it} from 'vitest';
import {fromBase64url, toBase64url, toHex} from '../src/bytes';
import {sha256} from '../src/crypto';
import {decodeEndorsement} from '../src/objects';
import {
  Account,
  burnStatement,
  call,
  endorsement,
  envelope,
  newAccount,
  now,
  prepareRegister,
  prepareSend,
  register,
  send,
} from './helpers';

function count(answers: {status: number}[], status: number): number {
  return answers.filter(a => a.status === status).length;
}

async function registered(): Promise<Account> {
  const a = await newAccount();
  expect((await register(a)).status).toBe(201);
  return a;
}

async function inbox(a: Account, extra = ''): Promise<string[]> {
  const r = await call('GET', `mail?folder=inbox${extra}`, {as: a});
  expect(r.status).toBe(200);
  return (r.body.entries as {mail_id: string}[]).map(e => e.mail_id);
}

describe('concurrent requests', () => {
  it('register one address once', async () => {
    const first = await newAccount();
    const local = first.address.split('@')[0];
    const others = await Promise.all(
      Array.from({length: 5}, () => newAccount(local)),
    );
    const prepared = await Promise.all(
      [first, ...others].map(a => prepareRegister(a)),
    );
    const answers = await Promise.all(prepared.map(go => go()));
    expect(count(answers, 201)).toBe(1);
    expect(count(answers, 409)).toBe(5);
  });

  it('use a one-time invite once', async () => {
    const accounts = await Promise.all(
      Array.from({length: 6}, () => newAccount()),
    );
    const prepared = await Promise.all(
      accounts.map(a => prepareRegister(a, 'once')),
    );
    const answers = await Promise.all(prepared.map(go => go()));
    expect(count(answers, 201)).toBe(1);
    expect(count(answers, 403)).toBe(5);
    for (const a of answers.filter(x => x.status === 403)) {
      expect(a.body.error).toBe('invite_invalid');
    }
  });

  it('keep the endorsement with the greatest not_before', async () => {
    const a = await registered();
    const t = now();
    const order = [3, 7, 1, 9, 5, 2, 8, 4, 6];
    const bodies = await Promise.all(order.map(i => endorsement(a, t + i)));
    const path = `accounts/${a.address}/endorsement`;
    const answers = await Promise.all(
      bodies.map(e =>
        call('PUT', path, {as: a, body: {endorsement: toBase64url(e)}}),
      ),
    );
    expect(count(answers, 200)).toBe(order.length);
    const id = await call('GET', `accounts/${a.address}`);
    const stored = decodeEndorsement(
      fromBase64url(id.body.endorsement as string)!,
    );
    expect(stored.notBefore).toBe(BigInt(t + 9));
  });

  it('deliver and burn one mail in either order', async () => {
    const [from, to] = [await registered(), await registered()];
    for (let i = 0; i < 4; i++) {
      const env = await envelope(from, to.address);
      const id = await sha256(env);
      const submit = await prepareSend(from, env);
      const statement = toBase64url(await burnStatement(from, id));
      const [sent, burned] = await Promise.all([
        submit(),
        call('POST', 'burn', {as: from, body: {statement}}),
      ]);
      expect(sent.status).toBe(201);
      const listed = (await inbox(to)).includes(toHex(id));
      if (burned.status === 200) {
        expect(listed).toBe(false);
        expect((await send(from, env)).body.error).toBe('burned');
      } else {
        expect(burned.body.error).toBe('mail_not_found');
        expect(listed).toBe(true);
      }
    }
  });

  it('never store past the mailbox quota', async () => {
    const [from, to] = [await registered(), await registered()];
    const envs = await Promise.all(
      Array.from({length: 6}, () => envelope(from, to.address, now(), 786432)),
    );
    const size = envs[0].length;
    const prepared = await Promise.all(envs.map(e => prepareSend(from, e)));
    const answers = await Promise.all(prepared.map(go => go()));
    const fit = Math.floor(4_000_000 / size);
    expect(count(answers, 201)).toBe(fit);
    expect(count(answers, 507)).toBe(6 - fit);
    expect((await inbox(to)).length).toBe(fit);
  });

  it('wake a waiting request when mail arrives', async () => {
    const [from, to] = [await registered(), await registered()];
    const env = await envelope(from, to.address);
    const submit = await prepareSend(from, env);
    const start = Date.now();
    const waiting = call('GET', 'mail?folder=inbox&wait=20', {as: to});
    await new Promise(r => setTimeout(r, 300));
    expect((await submit()).status).toBe(201);
    const r = await waiting;
    expect(Date.now() - start).toBeLessThan(10_000);
    expect(r.body.entries).toHaveLength(1);
  });

  it('miss no mail that arrives as the wait begins', async () => {
    const [from, to] = [await registered(), await registered()];
    let cursor = (await call('GET', 'mail?folder=inbox', {as: to})).body
      .cursor as string;
    for (let i = 0; i < 4; i++) {
      const submit = await prepareSend(from, await envelope(from, to.address));
      const start = Date.now();
      const [listed] = await Promise.all([
        call('GET', `mail?folder=inbox&after=${cursor}&wait=20`, {as: to}),
        submit(),
      ]);
      expect(Date.now() - start).toBeLessThan(10_000);
      expect(listed.body.entries).toHaveLength(1);
      cursor = listed.body.cursor as string;
    }
  });
});
