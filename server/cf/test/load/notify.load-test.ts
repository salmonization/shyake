import {env, runInDurableObject} from 'cloudflare:test';
import {expect, it} from 'vitest';
import {InstanceStore} from '../../src/store';
import {Channel, loginMessage, open} from '../channel';
import {envelope, newAccount, prepareSend, register} from '../helpers';

const CHANNELS = 1000;

type Handler = (...args: unknown[]) => Promise<unknown>;

/** Adds the time spent inside a method of the object to total.ms. */
function timed(o: InstanceStore, name: string, total: {ms: number}) {
  const inner = o as unknown as Record<string, Handler>;
  const f = inner[name].bind(o);
  inner[name] = async (...args: unknown[]) => {
    const t = performance.now();
    try {
      return await f(...args);
    } finally {
      total.ms += performance.now() - t;
    }
  };
}

it(`notifies ${CHANNELS} channels of one account`, async () => {
  const [from, to] = [await newAccount(), await newAccount()];
  expect((await register(from)).status).toBe(201);
  expect((await register(to)).status).toBe(201);
  const stub = env.SHYAKE_STORE.get(env.SHYAKE_STORE.idFromName('instance'));
  const opening = {ms: 0};
  const login = {ms: 0};
  const announce = {ms: 0};
  await runInDurableObject(stub, (o: InstanceStore) => {
    timed(o, 'openChannel', opening);
    timed(o, 'webSocketMessage', login);
    const inner = o as unknown as Record<string, (...a: unknown[]) => void>;
    const f = inner.announce.bind(o);
    inner.announce = (...args: unknown[]) => {
      const t = performance.now();
      f(...args);
      announce.ms += performance.now() - t;
    };
  });
  const chs: Channel[] = [];
  const start = performance.now();
  for (let i = 0; i < CHANNELS; i++) {
    const {ch, challenge} = await open();
    ch.ws.send(await loginMessage(to, challenge));
    expect(await ch.next()).toBe('{"ready":true}');
    chs.push(ch);
  }
  const loginWall = performance.now() - start;
  const submit = await prepareSend(from, await envelope(from, to.address));
  const t = performance.now();
  const sent = submit();
  await Promise.all(
    chs.map(async ch =>
      expect(await ch.next(30_000)).toBe('{"folder":"inbox"}'),
    ),
  );
  const all = performance.now() - t;
  expect((await sent).status).toBe(201);
  const lines = [
    `channels: ${CHANNELS}`,
    `open and log in, wall time of the test: ${loginWall.toFixed(0)} ms`,
    `object, opening (challenge, row, alarm): ${opening.ms.toFixed(0)} ms`,
    `object, logins (verify, rows): ${login.ms.toFixed(0)} ms, ` +
      `${(login.ms / CHANNELS).toFixed(2)} ms each`,
    `submit to the last notification: ${all.toFixed(0)} ms`,
    `object, sending ${CHANNELS} notifications: ${announce.ms.toFixed(1)} ms`,
  ];
  for (const l of lines) console.log(l);
  for (const ch of chs) ch.ws.close();
});
