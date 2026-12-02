import {describe, expect, it} from 'vitest';

import {InstanceConfig} from '../src/config';
import {ShyakeError} from '../src/errors';
import {resolveOutboundOrigin} from '../src/outbound';

function makeConfig(overrides?: Partial<InstanceConfig>): InstanceConfig {
  return {
    host: 'eee.coffee',
    registration: 'open',
    invites: new Map(),
    reservedLocals: new Set(),
    federation: 'open',
    federationAllowlist: new Set(),
    powBits: 16,
    maxEnvelopeSize: 65536,
    maxMailboxBytes: 1024 * 1024,
    devAllowHosts: new Set(),
    rateLimitDisabled: true,
    adminToken: null,
    implementation: 'shyake-server-cf test',
    ...overrides,
  };
}

describe('outbound host guard (SPEC.md §10.5, D36, D37)', () => {
  it('allows public domain hosts over HTTPS', () => {
    const cfg = makeConfig();
    expect(resolveOutboundOrigin('shyake-latte.workers.dev', cfg)).toBe(
      'https://shyake-latte.workers.dev',
    );
    expect(resolveOutboundOrigin('mail.example:8443', cfg)).toBe(
      'https://mail.example:8443',
    );
  });

  it('refuses reserved IPv4 and localhost hosts when not in dev_allow_hosts', () => {
    const cfg = makeConfig({
      devAllowHosts: new Set(['127.0.0.1:18422']),
    });
    expect(resolveOutboundOrigin('127.0.0.1:18422', cfg)).toBe(
      'http://127.0.0.1:18422',
    );

    // Other loopback, private, and localhost hosts MUST still be refused.
    for (const denied of [
      '127.0.0.1:18423',
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.1',
      'localhost',
      'sub.localhost:8787',
      '8.8.8.8',
      '169.254.169.254',
    ]) {
      expect(() => resolveOutboundOrigin(denied, cfg), denied).toThrow(
        ShyakeError,
      );
      try {
        resolveOutboundOrigin(denied, cfg);
      } catch (e) {
        expect((e as ShyakeError).code, denied).toBe('federation_refused');
      }
    }
  });

  it('enforces federation policy (open, allowlist, off)', () => {
    const offCfg = makeConfig({federation: 'off'});
    expect(() =>
      resolveOutboundOrigin('shyake-latte.workers.dev', offCfg),
    ).toThrow(ShyakeError);

    const allowCfg = makeConfig({
      federation: 'allowlist',
      federationAllowlist: new Set(['peer.example']),
    });
    expect(resolveOutboundOrigin('peer.example', allowCfg)).toBe(
      'https://peer.example',
    );
    expect(() => resolveOutboundOrigin('other.example', allowCfg)).toThrow(
      ShyakeError,
    );
  });
});
