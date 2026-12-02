// SPEC.md §6.1, §6.2.

const utf8Decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const utf8Encoder = new TextEncoder();

/** Error thrown when a binary or text object fails strict decoding (§6.1). */
export class DecodeError extends Error {
  readonly reason: string;

  constructor(reason: string, message?: string) {
    super(message ?? reason);
    this.name = 'DecodeError';
    this.reason = reason;
  }
}

/** Strict big-endian binary reader (SPEC.md §6.1). */
export class ByteReader {
  private readonly view: DataView;
  private pos = 0;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  /** Returns the current byte offset. */
  get offset(): number {
    return this.pos;
  }

  /** Returns the remaining unread byte count. */
  get remaining(): number {
    return this.buf.byteLength - this.pos;
  }

  /** Returns a slice of the underlying buffer from start to end. */
  slice(start: number, end: number): Uint8Array {
    return this.buf.subarray(start, end);
  }

  /** Reads an unsigned 8-bit integer. */
  readU8(): number {
    this.need(1);
    const v = this.buf[this.pos]!;
    this.pos += 1;
    return v;
  }

  /** Reads a big-endian unsigned 16-bit integer. */
  readU16(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, false);
    this.pos += 2;
    return v;
  }

  /** Reads a big-endian unsigned 32-bit integer. */
  readU32(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, false);
    this.pos += 4;
    return v;
  }

  /** Reads a big-endian unsigned 64-bit integer. */
  readU64(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.pos, false);
    this.pos += 8;
    return v;
  }

  /** Reads exactly n raw bytes. */
  readBytes(n: number): Uint8Array {
    this.need(n);
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  /** Reads a u8-prefixed byte slice. */
  readVar8(): Uint8Array {
    return this.readBytes(this.readU8());
  }

  /** Reads a u16-prefixed byte slice. */
  readVar16(): Uint8Array {
    return this.readBytes(this.readU16());
  }

  /** Reads a u32-prefixed byte slice. */
  readVar32(): Uint8Array {
    return this.readBytes(this.readU32());
  }

  /** Reads a printable ASCII string (0x21..0x7E) prefixed by u8 (§6.1). */
  readAscii8(): string {
    const raw = this.readVar8();
    let out = '';
    for (let i = 0; i < raw.byteLength; i++) {
      const b = raw[i]!;
      if (b < 0x21 || b > 0x7e) {
        throw new DecodeError('not_printable_ascii');
      }
      out += String.fromCharCode(b);
    }
    return out;
  }

  /** Reads a valid UTF-8 string with no NUL byte prefixed by u16 (§6.1). */
  readText16(): string {
    return decodeText(this.readVar16());
  }

  /** Reads a valid UTF-8 string with no NUL byte prefixed by u32 (§6.1). */
  readText32(): string {
    return decodeText(this.readVar32());
  }

  /** Reads an optional value tagged with 0 (none) or 1 (present) (§6.1). */
  readOptional<T>(readValue: () => T): T | null {
    const tag = this.readU8();
    if (tag === 0) {
      return null;
    }
    if (tag === 1) {
      return readValue();
    }
    throw new DecodeError('bad_optional_tag');
  }

  /** Throws if unread bytes remain after the last field (§6.1). */
  ensureEOF(): void {
    if (this.pos !== this.buf.byteLength) {
      throw new DecodeError('trailing_bytes');
    }
  }

  private need(n: number): void {
    if (n < 0 || this.pos + n > this.buf.byteLength) {
      throw new DecodeError('truncated');
    }
  }
}

function decodeText(raw: Uint8Array): string {
  for (let i = 0; i < raw.byteLength; i++) {
    if (raw[i] === 0) {
      throw new DecodeError('nul_byte');
    }
  }
  try {
    return utf8Decoder.decode(raw);
  } catch {
    throw new DecodeError('invalid_utf8');
  }
}

/** Big-endian binary encoder (SPEC.md §6.1). */
export class ByteWriter {
  private readonly chunks: Uint8Array[] = [];
  private total = 0;

  /** Writes an unsigned 8-bit integer. */
  writeU8(v: number): void {
    if (!Number.isInteger(v) || v < 0 || v > 0xff) {
      throw new RangeError('u8 out of range');
    }
    this.push(new Uint8Array([v]));
  }

  /** Writes a big-endian unsigned 16-bit integer. */
  writeU16(v: number): void {
    if (!Number.isInteger(v) || v < 0 || v > 0xffff) {
      throw new RangeError('u16 out of range');
    }
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, false);
    this.push(b);
  }

  /** Writes a big-endian unsigned 32-bit integer. */
  writeU32(v: number): void {
    if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) {
      throw new RangeError('u32 out of range');
    }
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, false);
    this.push(b);
  }

  /** Writes a big-endian unsigned 64-bit integer. */
  writeU64(v: bigint): void {
    if (v < 0n || v > 0xffffffffffffffffn) {
      throw new RangeError('u64 out of range');
    }
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, v, false);
    this.push(b);
  }

  /** Writes raw bytes without a length prefix. */
  writeBytes(bytes: Uint8Array): void {
    if (bytes.byteLength > 0) {
      this.push(bytes);
    }
  }

  /** Writes a u8-prefixed byte slice. */
  writeVar8(bytes: Uint8Array): void {
    this.writeU8(bytes.byteLength);
    this.writeBytes(bytes);
  }

  /** Writes a u16-prefixed byte slice. */
  writeVar16(bytes: Uint8Array): void {
    this.writeU16(bytes.byteLength);
    this.writeBytes(bytes);
  }

  /** Writes a u32-prefixed byte slice. */
  writeVar32(bytes: Uint8Array): void {
    this.writeU32(bytes.byteLength);
    this.writeBytes(bytes);
  }

  /** Writes a printable ASCII string (0x21..0x7E) prefixed by u8 (§6.1). */
  writeAscii8(text: string): void {
    const out = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c < 0x21 || c > 0x7e) {
        throw new DecodeError('not_printable_ascii');
      }
      out[i] = c;
    }
    this.writeVar8(out);
  }

  /** Writes a UTF-8 string with no NUL byte prefixed by u16 (§6.1). */
  writeText16(text: string): void {
    const raw = utf8Encoder.encode(text);
    for (let i = 0; i < raw.byteLength; i++) {
      if (raw[i] === 0) {
        throw new DecodeError('nul_byte');
      }
    }
    this.writeVar16(raw);
  }

  /** Returns the concatenated encoded bytes. */
  toUint8Array(): Uint8Array {
    const out = new Uint8Array(this.total);
    let offset = 0;
    for (const c of this.chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return out;
  }

  private push(bytes: Uint8Array): void {
    this.chunks.push(bytes);
    this.total += bytes.byteLength;
  }
}

const B64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const B64URL_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64URL_ALPHABET.length; i++) {
  B64URL_LOOKUP[B64URL_ALPHABET.charCodeAt(i)] = i;
}

/** Encodes bytes as unpadded base64url (SPEC.md §6.2). */
export function encodeBase64Url(bytes: Uint8Array): string {
  const len = bytes.byteLength;
  let out = '';
  let i = 0;
  for (; i + 2 < len; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64URL_ALPHABET[(n >> 18) & 0x3f]! +
      B64URL_ALPHABET[(n >> 12) & 0x3f]! +
      B64URL_ALPHABET[(n >> 6) & 0x3f]! +
      B64URL_ALPHABET[n & 0x3f]!;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i]!;
    out += B64URL_ALPHABET[n >> 2]! + B64URL_ALPHABET[(n & 0x03) << 4]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 8) | bytes[i + 1]!;
    out +=
      B64URL_ALPHABET[n >> 10]! +
      B64URL_ALPHABET[(n >> 4) & 0x3f]! +
      B64URL_ALPHABET[(n & 0x0f) << 2]!;
  }
  return out;
}

/**
 * Decodes unpadded base64url strictly, rejecting padding, non-alphabet chars,
 * and non-zero trailing bits (SPEC.md §6.2, RFC 4648 §3.5).
 */
export function decodeBase64Url(text: string): Uint8Array {
  const len = text.length;
  const rem = len & 3;
  if (rem === 1) {
    throw new DecodeError('invalid_base64url');
  }
  const fullGroups = len >> 2;
  const outLen = fullGroups * 3 + (rem === 0 ? 0 : rem - 1);
  const out = new Uint8Array(outLen);

  let inPos = 0;
  let outPos = 0;
  for (let g = 0; g < fullGroups; g++) {
    const a = b64Val(text, inPos++);
    const b = b64Val(text, inPos++);
    const c = b64Val(text, inPos++);
    const d = b64Val(text, inPos++);
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    out[outPos++] = (n >> 16) & 0xff;
    out[outPos++] = (n >> 8) & 0xff;
    out[outPos++] = n & 0xff;
  }

  if (rem === 2) {
    const a = b64Val(text, inPos++);
    const b = b64Val(text, inPos++);
    if ((b & 0x0f) !== 0) {
      throw new DecodeError('invalid_base64url');
    }
    out[outPos++] = (a << 2) | (b >> 4);
  } else if (rem === 3) {
    const a = b64Val(text, inPos++);
    const b = b64Val(text, inPos++);
    const c = b64Val(text, inPos++);
    if ((c & 0x03) !== 0) {
      throw new DecodeError('invalid_base64url');
    }
    out[outPos++] = (a << 2) | (b >> 4);
    out[outPos++] = ((b & 0x0f) << 4) | (c >> 2);
  }

  return out;
}

function b64Val(text: string, idx: number): number {
  const code = text.charCodeAt(idx);
  if (code >= 128) {
    throw new DecodeError('invalid_base64url');
  }
  const v = B64URL_LOOKUP[code]!;
  if (v < 0) {
    throw new DecodeError('invalid_base64url');
  }
  return v;
}

const HEX_CHARS = '0123456789abcdef';

/** Encodes bytes as lowercase hexadecimal (SPEC.md §6.2). */
export function encodeHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    const b = bytes[i]!;
    out += HEX_CHARS[b >> 4]! + HEX_CHARS[b & 0x0f]!;
  }
  return out;
}

/**
 * Decodes lowercase hexadecimal strictly, rejecting uppercase digits and
 * unexpected lengths (SPEC.md §6.2).
 */
export function decodeHex(text: string, expectedLen?: number): Uint8Array {
  if ((text.length & 1) !== 0) {
    throw new DecodeError('invalid_hex');
  }
  const byteLen = text.length >> 1;
  if (expectedLen !== undefined && byteLen !== expectedLen) {
    throw new DecodeError('length');
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    const hi = hexNibble(text.charCodeAt(i * 2));
    const lo = hexNibble(text.charCodeAt(i * 2 + 1));
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  if (code >= 0x61 && code <= 0x66) {
    return code - 0x61 + 10;
  }
  throw new DecodeError('invalid_hex');
}

/** Returns true if two byte arrays have identical length and contents. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/** Concatenates multiple byte arrays into a single Uint8Array. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

/** Encodes a string to UTF-8 bytes. */
export function encodeUtf8(text: string): Uint8Array {
  return utf8Encoder.encode(text);
}

/** Decodes UTF-8 bytes strictly, throwing DecodeError on invalid sequences. */
export function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new DecodeError('invalid_utf8');
  }
}
