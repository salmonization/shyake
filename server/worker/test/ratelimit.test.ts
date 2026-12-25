import {describe, expect, it} from 'vitest';
import {RateLimiter} from '../src/ratelimit';
import {call, newAccount, register} from './helpers';

describe('RateLimiter', () => {
  it('answers the seconds until the next window', () => {
    const l = new RateLimiter();
    const t = 60_000 * 1000 + 45_500;
    expect(l.retryAfter('a', 2, t)).toBe(0);
    expect(l.retryAfter('a', 2, t)).toBe(0);
    expect(l.retryAfter('a', 2, t)).toBe(15);
    expect(l.retryAfter('a', 2, t + 14_400)).toBe(1);
    expect(l.retryAfter('a', 2, t + 14_500)).toBe(0);
  });

  it('holds at most its capacity of keys', () => {
    const l = new RateLimiter(3);
    for (const k of ['a', 'b', 'c', 'd', 'e']) l.retryAfter(k, 1, 0);
    expect(l.size).toBe(3);
    expect(l.retryAfter('e', 1, 0)).toBeGreaterThan(0);
    expect(l.retryAfter('a', 1, 0)).toBe(0);
  });
});

describe('limit per account (SPEC.md §13.4)', () => {
  it('counts only requests whose signature verifies', async () => {
    const a = await newAccount();
    expect((await register(a)).status).toBe(201);
    const imposter = await newAccount(a.address.split('@')[0]);
    for (let i = 0; i < 200; i++) {
      const r = await call('GET', 'blocks', {as: imposter});
      expect(r.status).toBe(401);
    }
    expect((await call('GET', 'blocks', {as: a})).status).toBe(200);
  });

  it('answers 429 with Retry-After once over the limit', async () => {
    const a = await newAccount();
    expect((await register(a)).status).toBe(201);
    let limited = null;
    for (let i = 0; i < 400 && !limited; i++) {
      const r = await call('GET', 'blocks', {as: a});
      if (r.status === 429) limited = r;
      else expect(r.status).toBe(200);
    }
    expect(limited?.body.error).toBe('rate_limited');
    const retry = Number(limited?.retryAfter);
    expect(retry).toBeGreaterThanOrEqual(1);
    expect(retry).toBeLessThanOrEqual(60);
  });
});
