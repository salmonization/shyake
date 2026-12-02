// SPEC.md §4.1.10, §9.1, §9.5.2.

import {ML_DSA_87_PUBLIC_KEY_LEN} from '../crypto';
import {parseCanonicalAddress, parseCanonicalHost} from './address';
import {decodeBase64Url, DecodeError, decodeUtf8Strict} from './bytes';
import {decodeEndorsement} from './endorsement';
import {decodeReplacementStatement} from './replacement';

const MAX_NESTING_DEPTH = 64;
const MAX_SAFE_INT_BIGINT = 9007199254740991n;

/** Strict JSON AST node preserving raw number tokens (SPEC.md §9.1). */
export type JsonValue =
  | {readonly type: 'object'; readonly entries: ReadonlyMap<string, JsonValue>}
  | {readonly type: 'array'; readonly items: readonly JsonValue[]}
  | {readonly type: 'string'; readonly value: string}
  | {readonly type: 'number'; readonly raw: string}
  | {readonly type: 'boolean'; readonly value: boolean}
  | {readonly type: 'null'};

/** Strict JSON object node. */
export type JsonObject = Extract<JsonValue, {readonly type: 'object'}>;

/** Parsed Instance Descriptor (SPEC.md §4.1.10). */
export interface InstanceDescriptor {
  readonly protocol: number;
  readonly host: string;
  readonly registration: 'open' | 'invite' | 'closed';
  readonly federation: 'open' | 'allowlist' | 'off';
  readonly maxEnvelopeSize: number;
  readonly powBits: number;
  readonly implementation: string | null;
}

/** Parsed GET accounts/<address> response (SPEC.md §9.5.2). */
export interface IdentityResponse {
  readonly address: string;
  readonly identityKey: Uint8Array;
  readonly recoveryKey: Uint8Array;
  readonly endorsement: Uint8Array;
  readonly replacements: readonly Uint8Array[];
  readonly instance: InstanceDescriptor;
}

class StrictJsonParser {
  private pos = 0;

  constructor(private readonly src: string) {}

  parseRootObject(): JsonObject {
    this.skipWs();
    const v = this.parseValue(0);
    this.skipWs();
    if (this.pos !== this.src.length) {
      throw new DecodeError('json_syntax');
    }
    if (v.type !== 'object') {
      throw new DecodeError('json_type');
    }
    return v;
  }

  private skipWs(): void {
    while (this.pos < this.src.length) {
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        this.pos++;
      } else {
        break;
      }
    }
  }

  private parseValue(depth: number): JsonValue {
    if (depth > MAX_NESTING_DEPTH) {
      throw new DecodeError('json_syntax');
    }
    if (this.pos >= this.src.length) {
      throw new DecodeError('json_syntax');
    }
    const c = this.src.charCodeAt(this.pos);
    if (c === 0x7b) {
      return this.parseObject(depth + 1);
    }
    if (c === 0x5b) {
      return this.parseArray(depth + 1);
    }
    if (c === 0x22) {
      return {type: 'string', value: this.parseString()};
    }
    if (c === 0x74) {
      this.consumeLiteral('true');
      return {type: 'boolean', value: true};
    }
    if (c === 0x66) {
      this.consumeLiteral('false');
      return {type: 'boolean', value: false};
    }
    if (c === 0x6e) {
      this.consumeLiteral('null');
      return {type: 'null'};
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
      return {type: 'number', raw: this.parseNumber()};
    }
    throw new DecodeError('json_syntax');
  }

  private parseObject(depth: number): JsonObject {
    this.pos++;
    this.skipWs();
    const entries = new Map<string, JsonValue>();
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x7d) {
      this.pos++;
      return {type: 'object', entries};
    }
    for (;;) {
      this.skipWs();
      if (
        this.pos >= this.src.length ||
        this.src.charCodeAt(this.pos) !== 0x22
      ) {
        throw new DecodeError('json_syntax');
      }
      const key = this.parseString();
      if (entries.has(key)) {
        throw new DecodeError('json_duplicate_name');
      }
      this.skipWs();
      if (
        this.pos >= this.src.length ||
        this.src.charCodeAt(this.pos) !== 0x3a
      ) {
        throw new DecodeError('json_syntax');
      }
      this.pos++;
      this.skipWs();
      const val = this.parseValue(depth);
      entries.set(key, val);
      this.skipWs();
      if (this.pos >= this.src.length) {
        throw new DecodeError('json_syntax');
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos++;
        return {type: 'object', entries};
      }
      if (sep === 0x2c) {
        this.pos++;
        continue;
      }
      throw new DecodeError('json_syntax');
    }
  }

  private parseArray(depth: number): JsonValue {
    this.pos++;
    this.skipWs();
    const items: JsonValue[] = [];
    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x5d) {
      this.pos++;
      return {type: 'array', items};
    }
    for (;;) {
      this.skipWs();
      items.push(this.parseValue(depth));
      this.skipWs();
      if (this.pos >= this.src.length) {
        throw new DecodeError('json_syntax');
      }
      const sep = this.src.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos++;
        return {type: 'array', items};
      }
      if (sep === 0x2c) {
        this.pos++;
        continue;
      }
      throw new DecodeError('json_syntax');
    }
  }

  private parseString(): string {
    this.pos++;
    let out = '';
    while (this.pos < this.src.length) {
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x22) {
        this.pos++;
        return out;
      }
      if (c < 0x20) {
        throw new DecodeError('json_syntax');
      }
      if (c === 0x5c) {
        this.pos++;
        if (this.pos >= this.src.length) {
          throw new DecodeError('json_syntax');
        }
        const esc = this.src.charCodeAt(this.pos++);
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += '\\';
            break;
          case 0x2f:
            out += '/';
            break;
          case 0x62:
            out += '\b';
            break;
          case 0x66:
            out += '\f';
            break;
          case 0x6e:
            out += '\n';
            break;
          case 0x72:
            out += '\r';
            break;
          case 0x74:
            out += '\t';
            break;
          case 0x75: {
            const unit = this.readHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              // RFC 8259 / SPEC.md §9.1: high surrogate must pair with low.
              if (
                this.pos + 2 > this.src.length ||
                this.src.charCodeAt(this.pos) !== 0x5c ||
                this.src.charCodeAt(this.pos + 1) !== 0x75
              ) {
                throw new DecodeError('json_syntax');
              }
              this.pos += 2;
              const low = this.readHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new DecodeError('json_syntax');
              }
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new DecodeError('json_syntax');
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new DecodeError('json_syntax');
        }
      } else {
        out += this.src[this.pos++]!;
      }
    }
    throw new DecodeError('json_syntax');
  }

  private readHex4(): number {
    if (this.pos + 4 > this.src.length) {
      throw new DecodeError('json_syntax');
    }
    let val = 0;
    for (let i = 0; i < 4; i++) {
      const c = this.src.charCodeAt(this.pos++);
      let d: number;
      if (c >= 0x30 && c <= 0x39) {
        d = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        d = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        d = c - 0x61 + 10;
      } else {
        throw new DecodeError('json_syntax');
      }
      val = (val << 4) | d;
    }
    return val;
  }

  private parseNumber(): string {
    const start = this.pos;
    if (this.src.charCodeAt(this.pos) === 0x2d) {
      this.pos++;
      if (this.pos >= this.src.length) {
        throw new DecodeError('json_syntax');
      }
    }
    const first = this.src.charCodeAt(this.pos);
    if (first === 0x30) {
      this.pos++;
    } else if (first >= 0x31 && first <= 0x39) {
      this.pos++;
      while (
        this.pos < this.src.length &&
        isDigit(this.src.charCodeAt(this.pos))
      ) {
        this.pos++;
      }
    } else {
      throw new DecodeError('json_syntax');
    }

    if (this.pos < this.src.length && this.src.charCodeAt(this.pos) === 0x2e) {
      this.pos++;
      if (
        this.pos >= this.src.length ||
        !isDigit(this.src.charCodeAt(this.pos))
      ) {
        throw new DecodeError('json_syntax');
      }
      while (
        this.pos < this.src.length &&
        isDigit(this.src.charCodeAt(this.pos))
      ) {
        this.pos++;
      }
    }

    if (this.pos < this.src.length) {
      const e = this.src.charCodeAt(this.pos);
      if (e === 0x65 || e === 0x45) {
        this.pos++;
        if (this.pos < this.src.length) {
          const sign = this.src.charCodeAt(this.pos);
          if (sign === 0x2b || sign === 0x2d) {
            this.pos++;
          }
        }
        if (
          this.pos >= this.src.length ||
          !isDigit(this.src.charCodeAt(this.pos))
        ) {
          throw new DecodeError('json_syntax');
        }
        while (
          this.pos < this.src.length &&
          isDigit(this.src.charCodeAt(this.pos))
        ) {
          this.pos++;
        }
      }
    }

    return this.src.slice(start, this.pos);
  }

  private consumeLiteral(lit: string): void {
    if (!this.src.startsWith(lit, this.pos)) {
      throw new DecodeError('json_syntax');
    }
    this.pos += lit.length;
  }
}

function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

/**
 * Parses a UTF-8 JSON object body strictly per SPEC.md §9.1: rejects invalid
 * UTF-8, duplicate member names, and escaped unpaired surrogates everywhere.
 */
export function parseStrictJsonObject(bytes: Uint8Array): JsonObject {
  let text: string;
  try {
    text = decodeUtf8Strict(bytes);
  } catch {
    throw new DecodeError('json_syntax');
  }
  const parser = new StrictJsonParser(text);
  return parser.parseRootObject();
}

/** Extracts a required string member from a JsonObject (SPEC.md §9.1). */
export function requireString(obj: JsonObject, name: string): string {
  const v = obj.entries.get(name);
  if (v === undefined) {
    throw new DecodeError('json_missing_member');
  }
  if (v.type !== 'string') {
    throw new DecodeError('json_type');
  }
  return v.value;
}

/** Extracts an optional string member from a JsonObject (SPEC.md §9.1). */
export function optionalString(obj: JsonObject, name: string): string | null {
  const v = obj.entries.get(name);
  if (v === undefined) {
    return null;
  }
  if (v.type !== 'string') {
    throw new DecodeError('json_type');
  }
  return v.value;
}

/**
 * Extracts a required strict integer member: digits only, no sign, fraction,
 * or exponent, and at most 2^53 - 1 (SPEC.md §9.1).
 */
export function requireStrictInteger(obj: JsonObject, name: string): number {
  const v = obj.entries.get(name);
  if (v === undefined) {
    throw new DecodeError('json_missing_member');
  }
  if (v.type !== 'number') {
    throw new DecodeError('json_type');
  }
  return parseStrictIntegerToken(v.raw);
}

/** Parses a JSON number token as a strict §9.1 integer (digits only, <= 2^53 - 1). */
export function parseStrictIntegerToken(raw: string): number {
  if (raw.length === 0) {
    throw new DecodeError('json_type');
  }
  if (raw.length > 1 && raw.charCodeAt(0) === 0x30) {
    throw new DecodeError('json_type');
  }
  for (let i = 0; i < raw.length; i++) {
    if (!isDigit(raw.charCodeAt(i))) {
      throw new DecodeError('json_type');
    }
  }
  const bi = BigInt(raw);
  if (bi > MAX_SAFE_INT_BIGINT) {
    throw new DecodeError('json_type');
  }
  return Number(bi);
}

/** Extracts a required base64url binary member, optionally checking byte length. */
export function requireBase64Url(
  obj: JsonObject,
  name: string,
  expectedLen?: number,
): Uint8Array {
  const s = requireString(obj, name);
  let bytes: Uint8Array;
  try {
    bytes = decodeBase64Url(s);
  } catch {
    throw new DecodeError('json_type');
  }
  if (expectedLen !== undefined && bytes.byteLength !== expectedLen) {
    throw new DecodeError('json_type');
  }
  return bytes;
}

/** Parses an Instance Descriptor from a JsonObject (SPEC.md §4.1.10). */
export function parseInstanceDescriptorObject(
  obj: JsonObject,
): InstanceDescriptor {
  const protocol = requireStrictInteger(obj, 'protocol');
  const hostStr = requireString(obj, 'host');
  const registration = requireString(obj, 'registration');
  const federation = requireString(obj, 'federation');
  const maxEnvelopeSize = requireStrictInteger(obj, 'max_envelope_size');
  const powBits = requireStrictInteger(obj, 'pow_bits');
  const implementation = optionalString(obj, 'implementation');

  if (protocol !== 1) {
    throw new DecodeError('descriptor_value');
  }
  let host: string;
  try {
    host = parseCanonicalHost(hostStr).canonical;
  } catch {
    throw new DecodeError('descriptor_value');
  }
  if (
    registration !== 'open' &&
    registration !== 'invite' &&
    registration !== 'closed'
  ) {
    throw new DecodeError('descriptor_value');
  }
  if (
    federation !== 'open' &&
    federation !== 'allowlist' &&
    federation !== 'off'
  ) {
    throw new DecodeError('descriptor_value');
  }
  if (maxEnvelopeSize < 65536 || maxEnvelopeSize > 786432) {
    throw new DecodeError('descriptor_value');
  }
  if (powBits < 16 || powBits > 28) {
    throw new DecodeError('descriptor_value');
  }

  return {
    protocol,
    host,
    registration,
    federation,
    maxEnvelopeSize,
    powBits,
    implementation,
  };
}

/** Parses a GET instance response body strictly (SPEC.md §4.1.10, §9.1). */
export function parseInstanceDescriptorBody(
  bytes: Uint8Array,
): InstanceDescriptor {
  const obj = parseStrictJsonObject(bytes);
  return parseInstanceDescriptorObject(obj);
}

/**
 * Parses a GET accounts/<address> response body strictly and verifies that
 * address and instance.host match askedAddress (SPEC.md §9.1, §9.5.2).
 */
export function parseIdentityResponseBody(
  bytes: Uint8Array,
  askedAddress: string,
): IdentityResponse {
  const asked = parseCanonicalAddress(askedAddress);
  const obj = parseStrictJsonObject(bytes);

  const addrStr = requireString(obj, 'address');
  const identityKey = requireBase64Url(
    obj,
    'identity_key',
    ML_DSA_87_PUBLIC_KEY_LEN,
  );
  const recoveryKey = requireBase64Url(
    obj,
    'recovery_key',
    ML_DSA_87_PUBLIC_KEY_LEN,
  );
  const endorsement = requireBase64Url(obj, 'endorsement');
  decodeEndorsement(endorsement);

  const repVal = obj.entries.get('replacements');
  if (repVal === undefined) {
    throw new DecodeError('json_missing_member');
  }
  if (repVal.type !== 'array') {
    throw new DecodeError('json_type');
  }
  if (repVal.items.length > 64) {
    throw new DecodeError('list_too_long');
  }
  const replacements: Uint8Array[] = [];
  for (const item of repVal.items) {
    if (item.type !== 'string') {
      throw new DecodeError('json_type');
    }
    let decoded: Uint8Array;
    try {
      decoded = decodeBase64Url(item.value);
    } catch {
      throw new DecodeError('json_type');
    }
    decodeReplacementStatement(decoded);
    replacements.push(decoded);
  }

  const instVal = obj.entries.get('instance');
  if (instVal === undefined) {
    throw new DecodeError('json_missing_member');
  }
  if (instVal.type !== 'object') {
    throw new DecodeError('json_type');
  }
  const instance = parseInstanceDescriptorObject(instVal);

  const parsedAddr = parseCanonicalAddress(addrStr).canonical;
  if (parsedAddr !== asked.canonical || instance.host !== asked.host) {
    throw new DecodeError('address_mismatch');
  }

  return {
    address: parsedAddr,
    identityKey,
    recoveryKey,
    endorsement,
    replacements,
    instance,
  };
}
