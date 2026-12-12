import {afterEach, beforeEach, expect, it, vi} from 'vitest';
import {toBase64url, toHex} from '../src/bytes';
import {sha256} from '../src/crypto';
import {
  HOST,
  burnStatement,
  call,
  envelope,
  newAccount,
  register,
  send,
} from './helpers';
import {loginMessage, open} from './channel';

const lines: string[] = [];

beforeEach(() => {
  lines.length = 0;
  for (const level of ['log', 'info', 'warn', 'error', 'debug'] as const) {
    vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
      lines.push(args.map(String).join(' '));
    });
  }
});

afterEach(() => vi.restoreAllMocks());

it('logs the endpoint and nothing of SPEC.md §13.4', async () => {
  const [a, b] = [await newAccount(), await newAccount()];
  await register(a);
  await register(b);
  const env = await envelope(a, b.address);
  const id = toHex(await sha256(env));
  await send(a, env);
  await call('GET', `mail/${id}`, {as: b});
  await call('GET', `accounts/${b.address}`);
  await call('PUT', `blocks/${a.address}`, {as: b});
  await call('GET', 'mail?folder=inbox&limit=7', {as: b});
  const statement = toBase64url(await burnStatement(a, await sha256(env)));
  await call('POST', 'burn', {as: a, body: {statement}});
  await call('GET', `accounts/${a.address}/nothing`);
  const {ch, challenge} = await open();
  const login = await loginMessage(b, challenge);
  ch.ws.send(login);
  expect(await ch.next()).toBe('{"ready":true}');
  await send(b, await envelope(b, a.address));
  expect(await ch.next()).toBe('{"folder":"sent"}');
  ch.ws.send('ping');
  expect(await ch.next()).toBe('pong');
  ch.ws.close();
  const forbidden = [
    a.address,
    b.address,
    id,
    HOST,
    statement.slice(0, 32),
    toBase64url(challenge),
    JSON.parse(login).signature.slice(0, 32),
  ];
  expect(lines.length).toBeGreaterThan(8);
  for (const line of lines) {
    expect(line).toMatch(/^(GET|POST|PUT|DELETE|other) [a-z/<>_]+ [0-9]{3}$/);
    for (const f of forbidden) expect(line).not.toContain(f);
  }
  expect(lines).toContain('GET mail/<mail_id> 200');
  expect(lines).toContain('PUT blocks/<target> 200');
  expect(lines).toContain('GET notify 101');
  expect(lines.filter(l => l.includes('notify'))).toEqual(['GET notify 101']);
});
