import {isAddress} from './address';

export class DecodeError extends Error {}

const encoder = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

export function utf8(s: string): Uint8Array {
  return encoder.encode(s);
}

export function decodeUtf8(b: Uint8Array): string | null {
  try {
    return strictUtf8.decode(b);
  } catch {
    return null;
  }
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function compare(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export function toHex(b: Uint8Array): string {
  return b.toHex();
}

export function fromHex(s: string, length?: number): Uint8Array | null {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) return null;
  if (length !== undefined && s.length !== length * 2) return null;
  return Uint8Array.fromHex(s);
}

export function toBase64url(b: Uint8Array): string {
  return b.toBase64({alphabet: 'base64url', omitPadding: true});
}

const b64Last2 = /[AQgw]$/;
const b64Last3 = /[AEIMQUYcgkosw048]$/;

/** SPEC.md §6.2: base64url without padding, and zero unused bits. */
export function fromBase64url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const rem = s.length % 4;
  if (rem === 1) return null;
  if (rem === 2 && !b64Last2.test(s)) return null;
  if (rem === 3 && !b64Last3.test(s)) return null;
  return Uint8Array.fromBase64(s, {
    alphabet: 'base64url',
    lastChunkHandling: 'loose',
  });
}

const MAX_U64 = (1n << 64n) - 1n;

/** A strict decoder of the encoding rules of SPEC.md §6.1. */
export class Reader {
  private pos = 0;
  constructor(private readonly buf: Uint8Array) {}

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.length - this.pos;
  }

  bytes(n: number): Uint8Array {
    if (n > this.remaining) throw new DecodeError('truncated');
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8(): number {
    return this.bytes(1)[0];
  }

  u16(): number {
    const b = this.bytes(2);
    return (b[0] << 8) | b[1];
  }

  u32(): number {
    const b = this.bytes(4);
    return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  }

  u64(): bigint {
    const b = this.bytes(8);
    let v = 0n;
    for (const x of b) v = (v << 8n) | BigInt(x);
    return v;
  }

  var8(): Uint8Array {
    return this.bytes(this.u8());
  }

  var16(): Uint8Array {
    return this.bytes(this.u16());
  }

  var32(): Uint8Array {
    return this.bytes(this.u32());
  }

  text16(): string {
    return text(this.var16());
  }

  ascii8(): string {
    const b = this.var8();
    for (const x of b) {
      if (x < 0x21 || x > 0x7e) throw new DecodeError('not_printable_ascii');
    }
    return String.fromCharCode(...b);
  }

  address(): string {
    const s = this.ascii8();
    if (!isAddress(s)) throw new DecodeError('noncanonical_address');
    return s;
  }

  magic(magic: string): void {
    const b = this.bytes(4);
    if (String.fromCharCode(...b) !== magic) throw new DecodeError('bad_magic');
    if (this.u8() !== 1) throw new DecodeError('bad_version');
  }

  optionalTag(): boolean {
    const t = this.u8();
    if (t > 1) throw new DecodeError('bad_optional_tag');
    return t === 1;
  }

  end(): void {
    if (this.remaining !== 0) throw new DecodeError('trailing_bytes');
  }
}

function text(b: Uint8Array): string {
  const s = decodeUtf8(b);
  if (s === null) throw new DecodeError('invalid_utf8');
  if (b.includes(0)) throw new DecodeError('nul_byte');
  return s;
}

/** An encoder of the rules of SPEC.md §6.1. */
export class Writer {
  private parts: Uint8Array[] = [];

  bytes(b: Uint8Array): this {
    this.parts.push(b);
    return this;
  }

  u8(v: number): this {
    return this.bytes(Uint8Array.of(v));
  }

  u16(v: number): this {
    return this.bytes(Uint8Array.of(v >>> 8, v & 0xff));
  }

  u32(v: number): this {
    return this.bytes(
      Uint8Array.of(v >>> 24, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff),
    );
  }

  u64(v: bigint): this {
    if (v < 0n || v > MAX_U64) throw new RangeError('u64');
    const b = new Uint8Array(8);
    for (let i = 7; i >= 0; i--) {
      b[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return this.bytes(b);
  }

  var8(b: Uint8Array): this {
    if (b.length > 0xff) throw new RangeError('var8');
    return this.u8(b.length).bytes(b);
  }

  var16(b: Uint8Array): this {
    if (b.length > 0xffff) throw new RangeError('var16');
    return this.u16(b.length).bytes(b);
  }

  var32(b: Uint8Array): this {
    return this.u32(b.length).bytes(b);
  }

  ascii8(s: string): this {
    return this.var8(utf8(s));
  }

  magic(magic: string): this {
    return this.bytes(utf8(magic)).u8(1);
  }

  finish(): Uint8Array {
    return concat(...this.parts);
  }
}
