// SPEC.md §10.5.

/** Result of checking an IP address against the §10.5 reserved table. */
export interface ReservedCheckResult {
  readonly reserved: boolean;
  readonly block: string;
}

interface Ipv4Block {
  readonly cidr: string;
  readonly network: number;
  readonly mask: number;
}

function makeIpv4Block(
  a: number,
  b: number,
  c: number,
  d: number,
  prefix: number,
): Ipv4Block {
  const network = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return {
    cidr: `${a}.${b}.${c}.${d}/${prefix}`,
    network: (network & mask) >>> 0,
    mask,
  };
}

// SPEC.md §10.5 IPv4 special-purpose blocks.
const IPV4_RESERVED_BLOCKS: readonly Ipv4Block[] = [
  makeIpv4Block(0, 0, 0, 0, 8),
  makeIpv4Block(10, 0, 0, 0, 8),
  makeIpv4Block(100, 64, 0, 0, 10),
  makeIpv4Block(127, 0, 0, 0, 8),
  makeIpv4Block(169, 254, 0, 0, 16),
  makeIpv4Block(172, 16, 0, 0, 12),
  makeIpv4Block(192, 0, 0, 0, 24),
  makeIpv4Block(192, 0, 2, 0, 24),
  makeIpv4Block(192, 88, 99, 0, 24),
  makeIpv4Block(192, 168, 0, 0, 16),
  makeIpv4Block(198, 18, 0, 0, 15),
  makeIpv4Block(198, 51, 100, 0, 24),
  makeIpv4Block(203, 0, 113, 0, 24),
  makeIpv4Block(224, 0, 0, 0, 4),
  makeIpv4Block(240, 0, 0, 0, 4),
];

/** Parses a dotted-decimal IPv4 address into 4 bytes, or returns null. */
export function parseIpv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i]!;
    if (p.length === 0 || p.length > 3) {
      return null;
    }
    if (p.length > 1 && p.charCodeAt(0) === 0x30) {
      return null;
    }
    let v = 0;
    for (let j = 0; j < p.length; j++) {
      const c = p.charCodeAt(j);
      if (c < 0x30 || c > 0x39) {
        return null;
      }
      v = v * 10 + (c - 0x30);
    }
    if (v > 255) {
      return null;
    }
    out[i] = v;
  }
  return out;
}

/** Parses an IPv6 text address (including :: and embedded IPv4) into 16 bytes. */
export function parseIpv6Bytes(ip: string): Uint8Array | null {
  if (!ip.includes(':')) {
    return null;
  }
  const dblIdx = ip.indexOf('::');
  if (dblIdx !== -1 && ip.indexOf('::', dblIdx + 2) !== -1) {
    return null;
  }

  let headStr: string;
  let tailStr: string;
  if (dblIdx === -1) {
    headStr = ip;
    tailStr = '';
  } else {
    headStr = ip.slice(0, dblIdx);
    tailStr = ip.slice(dblIdx + 2);
  }

  const headParts = headStr === '' ? [] : headStr.split(':');
  const tailParts = tailStr === '' ? [] : tailStr.split(':');

  const expandParts = (parts: string[]): number[] | null => {
    const groups: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]!;
      if (p.includes('.')) {
        if (i !== parts.length - 1) {
          return null;
        }
        const v4 = parseIpv4Bytes(p);
        if (v4 === null) {
          return null;
        }
        groups.push((v4[0]! << 8) | v4[1]!);
        groups.push((v4[2]! << 8) | v4[3]!);
      } else {
        if (p.length === 0 || p.length > 4) {
          return null;
        }
        let val = 0;
        for (let j = 0; j < p.length; j++) {
          const c = p.charCodeAt(j);
          let d: number;
          if (c >= 0x30 && c <= 0x39) {
            d = c - 0x30;
          } else if (c >= 0x61 && c <= 0x66) {
            d = c - 0x61 + 10;
          } else if (c >= 0x41 && c <= 0x46) {
            d = c - 0x41 + 10;
          } else {
            return null;
          }
          val = (val << 4) | d;
        }
        groups.push(val);
      }
    }
    return groups;
  };

  if (dblIdx !== -1 && headParts.some(p => p.includes('.'))) {
    return null;
  }
  const head = expandParts(headParts);
  const tail = expandParts(tailParts);
  if (head === null || tail === null) {
    return null;
  }

  let groups: number[];
  if (dblIdx === -1) {
    if (head.length !== 8) {
      return null;
    }
    groups = head;
  } else {
    const zeros = 8 - head.length - tail.length;
    if (zeros < 1) {
      return null;
    }
    groups = [...head, ...new Array<number>(zeros).fill(0), ...tail];
  }

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    out[i * 2] = (groups[i]! >> 8) & 0xff;
    out[i * 2 + 1] = groups[i]! & 0xff;
  }
  return out;
}

/** Checks a 4-byte IPv4 address against the SPEC.md §10.5 reserved table. */
export function checkReservedIpv4Bytes(bytes: Uint8Array): ReservedCheckResult {
  const num =
    ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>>
    0;
  for (const b of IPV4_RESERVED_BLOCKS) {
    if ((num & b.mask) >>> 0 === b.network) {
      return {reserved: true, block: b.cidr};
    }
  }
  return {reserved: false, block: ''};
}

/** Checks a 16-byte IPv6 address against the SPEC.md §10.5 reserved rules. */
export function checkReservedIpv6Bytes(bytes: Uint8Array): ReservedCheckResult {
  // IPv4-mapped ::ffff:0:0/96 counts as the IPv4 address it holds (§10.5).
  let isV4Mapped = bytes[10] === 0xff && bytes[11] === 0xff;
  for (let i = 0; i < 10 && isV4Mapped; i++) {
    if (bytes[i] !== 0) {
      isV4Mapped = false;
    }
  }
  if (isV4Mapped) {
    return checkReservedIpv4Bytes(bytes.subarray(12, 16));
  }

  if ((bytes[0]! & 0xe0) !== 0x20) {
    return {reserved: true, block: 'outside 2000::/3'};
  }

  const b0 = bytes[0]!;
  const b1 = bytes[1]!;
  const b2 = bytes[2]!;
  const b3 = bytes[3]!;
  if (b0 === 0x20 && b1 === 0x01 && (b2 & 0xfe) === 0x00) {
    return {reserved: true, block: '2001::/23'};
  }
  if (b0 === 0x20 && b1 === 0x01 && b2 === 0x0d && b3 === 0xb8) {
    return {reserved: true, block: '2001:db8::/32'};
  }
  if (b0 === 0x20 && b1 === 0x02) {
    return {reserved: true, block: '2002::/16'};
  }
  if (b0 === 0x3f && b1 === 0xff && (b2 & 0xf0) === 0x00) {
    return {reserved: true, block: '3fff::/20'};
  }
  return {reserved: false, block: ''};
}

/**
 * Checks whether an IPv4 or IPv6 text address is reserved under SPEC.md §10.5.
 * Returns null if the string is not a valid IP address.
 */
export function checkReservedIpAddress(ip: string): ReservedCheckResult | null {
  const v4 = parseIpv4Bytes(ip);
  if (v4 !== null) {
    return checkReservedIpv4Bytes(v4);
  }
  const v6 = parseIpv6Bytes(ip);
  if (v6 !== null) {
    return checkReservedIpv6Bytes(v6);
  }
  return null;
}
