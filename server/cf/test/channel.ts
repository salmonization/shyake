import {SELF} from 'cloudflare:test';
import {expect} from 'vitest';
import {fromBase64url, toBase64url} from '../src/bytes';
import {notifyLoginBytes} from '../src/protocol';
import {Account, HOST, sign} from './helpers';

/** A client end of the notification channel (SPEC.md §9.6). */
export class Channel {
  private readonly queue: string[] = [];
  private readonly takers: ((m: string) => void)[] = [];
  readonly closed: Promise<number>;

  constructor(readonly ws: WebSocket) {
    ws.addEventListener('message', e => {
      const m = typeof e.data === 'string' ? e.data : '<binary>';
      const take = this.takers.shift();
      if (take) take(m);
      else this.queue.push(m);
    });
    this.closed = new Promise(resolve =>
      ws.addEventListener('close', e => resolve(e.code)),
    );
    ws.accept();
  }

  next(ms = 5000): Promise<string> {
    const m = this.queue.shift();
    if (m !== undefined) return Promise.resolve(m);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('no message')), ms);
      this.takers.push(m => {
        clearTimeout(timer);
        resolve(m);
      });
    });
  }

  /** The messages before the answer to a `ping`, so none can still come. */
  async drain(): Promise<string[]> {
    this.ws.send('ping');
    const got: string[] = [];
    for (let m = await this.next(); m !== 'pong'; m = await this.next()) {
      got.push(m);
    }
    return got;
  }
}

/** A complete handshake of RFC 6455 §4.1, with the example key of §1.3. */
export const UPGRADE = {
  upgrade: 'websocket',
  connection: 'Upgrade',
  'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
  'sec-websocket-version': '13',
};

export async function open(): Promise<{ch: Channel; challenge: Uint8Array}> {
  const res = await SELF.fetch(`https://${HOST}/_shyake/v1/notify`, {
    headers: UPGRADE,
  });
  expect(res.status).toBe(101);
  const ch = new Channel(res.webSocket!);
  const first = JSON.parse(await ch.next()) as {challenge: string};
  const challenge = fromBase64url(first.challenge)!;
  expect(challenge).toHaveLength(32);
  return {ch, challenge};
}

export async function loginMessage(
  a: Account,
  challenge: Uint8Array,
  key = a.identity.privateKey,
): Promise<string> {
  const signed = notifyLoginBytes(HOST, a.address, challenge);
  const sig = await sign(key, 'shyake/v1/notify', signed);
  return JSON.stringify({address: a.address, signature: toBase64url(sig)});
}

export async function login(a: Account): Promise<Channel> {
  const {ch, challenge} = await open();
  ch.ws.send(await loginMessage(a, challenge));
  expect(await ch.next()).toBe('{"ready":true}');
  return ch;
}
