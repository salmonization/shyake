import {describe, expect, it} from 'vitest';
import config from '../workerd/shyake.capnp?raw';
import reserved from '../../../conformance/vectors/reserved_addresses.json';

/** An address as a number, with its family. */
function parse(text: string): {v4: boolean; n: bigint} {
  if (/^[0-9.]+$/.test(text)) {
    return {
      v4: true,
      n: text.split('.').reduce((a, o) => (a << 8n) | BigInt(o), 0n),
    };
  }
  const s = text.replace(
    /([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$/,
    (_, a, b, c, d) =>
      [((+a << 8) | +b).toString(16), ((+c << 8) | +d).toString(16)].join(':'),
  );
  const [head, tail] = s.includes('::') ? s.split('::') : [s, ''];
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = [
    ...left,
    ...Array(8 - left.length - right.length).fill('0'),
    ...right,
  ];
  expect(groups).toHaveLength(8);
  return {
    v4: false,
    n: groups.reduce((a, g) => (a << 16n) | BigInt('0x' + g), 0n),
  };
}

function covers(cidr: string, addr: {v4: boolean; n: bigint}): boolean {
  const [net, bits] = cidr.split('/');
  const p = parse(net);
  if (p.v4 !== addr.v4) return false;
  const shift = BigInt((p.v4 ? 32 : 128) - Number(bits));
  return p.n >> shift === addr.n >> shift;
}

const deny = [
  ...config.slice(config.indexOf('deny')).matchAll(/"([0-9a-f.:]+\/[0-9]+)"/g),
].map(m => m[1]);

describe('workerd/shyake.capnp denies the reserved addresses of SPEC.md §10.5', () => {
  it('has the blocks', () => expect(deny.length).toBe(22));
  for (const v of reserved.addresses) {
    const addr = parse(v.address);
    const mapped = !addr.v4 && addr.n >> 32n === 0xffffn;
    const want = v.reserved || mapped;
    it(`${v.address} ${want ? 'denied' : 'allowed'}`, () => {
      expect(deny.some(c => covers(c, addr))).toBe(want);
    });
  }
});
