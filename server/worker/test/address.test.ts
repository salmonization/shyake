import {describe, expect, it} from 'vitest';
import {canonicalHost, isAddress, isHost} from '../src/address';
import {utf8} from '../src/bytes';
import {ConfigError, loadConfig} from '../src/config';
import {parseDescriptor} from '../src/identity';
import {Members, parseJsonObject} from '../src/json';
import {call, newAccount, register} from './helpers';

function hostOfLength(n: number, end = ''): string {
  const label = 'a'.repeat(63);
  const head = `${label}.${label}.${label}.`;
  return head + 'b'.repeat(n - head.length - end.length) + end;
}

function descriptorOf(host: string) {
  const d = {
    protocol: 1,
    host,
    registration: 'open',
    federation: 'open',
    max_envelope_size: 262144,
    pow_bits: 22,
  };
  return parseDescriptor(new Members(parseJsonObject(utf8(JSON.stringify(d)))));
}

describe('a host of 250 and 251 bytes (SPEC.md §4.1.1)', () => {
  for (const end of ['', '.coffee', ':8443']) {
    const [longest, over] = [hostOfLength(250, end), hostOfLength(251, end)];

    it(`isHost, ending in ${JSON.stringify(end)}`, () => {
      expect([longest.length, over.length]).toEqual([250, 251]);
      expect(isHost(longest)).toBe(true);
      expect(isHost(over)).toBe(false);
    });

    it(`configuration, ending in ${JSON.stringify(end)}`, () => {
      expect(loadConfig({SHYAKE_HOST: longest}).host).toBe(longest);
      expect(() => loadConfig({SHYAKE_HOST: over})).toThrow(ConfigError);
      for (const name of [
        'SHYAKE_FEDERATION_ALLOWLIST',
        'SHYAKE_DEV_ALLOW_HOSTS',
      ]) {
        const env = (host: string) => ({
          SHYAKE_HOST: 'eee.coffee',
          [name]: `other.coffee,${host}`,
        });
        expect(() => loadConfig(env(longest))).not.toThrow();
        expect(() => loadConfig(env(over))).toThrow(ConfigError);
      }
    });

    it(`Instance Descriptor, ending in ${JSON.stringify(end)}`, () => {
      expect(descriptorOf(longest).host).toBe(longest);
      expect(() => descriptorOf(over)).toThrow('noncanonical_address');
    });
  }

  it('block target', async () => {
    const a = await newAccount();
    expect((await register(a)).status).toBe(201);
    const [longest, over] = [hostOfLength(250), hostOfLength(251)];
    const put = await call('PUT', `blocks/${longest}`, {as: a});
    expect(put.status).toBe(200);
    const refused = await call('PUT', `blocks/${over}`, {as: a});
    expect([refused.status, refused.body.error]).toEqual([
      400,
      'address_invalid',
    ]);
    expect((await call('GET', 'blocks', {as: a})).body.blocks).toEqual([
      longest,
    ]);
  });

  it('address', () => {
    expect(isAddress(`salm@${hostOfLength(250)}`)).toBe(true);
    expect(isAddress(`salmo@${hostOfLength(250)}`)).toBe(false);
    expect(isAddress(`salm@${hostOfLength(251)}`)).toBe(false);
  });

  it('canonical form, without the default port', () => {
    const longest = hostOfLength(250);
    expect(canonicalHost(`${longest.toUpperCase()}:443`)).toBe(longest);
    expect(canonicalHost(`${hostOfLength(251)}:443`)).toBeNull();
  });
});
