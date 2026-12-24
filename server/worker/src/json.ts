import {decodeUtf8, fromBase64url} from './bytes';

/** A JSON number, kept as text so that any size parses (SPEC.md §9.1). */
export class JsonNumber {
  constructor(readonly text: string) {}

  /** The value when it is an integer of SPEC.md §9.1, or null. */
  integer(): number | null {
    if (!/^(?:0|[1-9][0-9]{0,15})$/.test(this.text)) return null;
    const n = Number(this.text);
    return Number.isSafeInteger(n) ? n : null;
  }
}

export type JsonValue =
  null | boolean | string | JsonNumber | JsonValue[] | JsonObject;

export type JsonObject = Map<string, JsonValue>;

/** A body that SPEC.md §9.1 rejects, with the reason of the vectors. */
export class JsonError extends Error {
  constructor(
    readonly reason:
      | 'json_syntax'
      | 'json_type'
      | 'json_duplicate_name'
      | 'json_missing_member',
  ) {
    super(reason);
  }
}

/** SPEC.md §9.1: the body's object is at depth 1. */
const MAX_DEPTH = 64;
const numberRe = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

/**
 * Parses an RFC 8259 text strictly (SPEC.md §9.1): valid UTF-8, no escaped
 * unpaired surrogate, and no member name twice in one object.
 */
export function parseJson(body: Uint8Array): JsonValue {
  const text = decodeUtf8(body);
  if (text === null) throw new JsonError('json_syntax');
  try {
    JSON.parse(text);
  } catch {
    throw new JsonError('json_syntax');
  }
  const p = new Parser(text);
  p.ws();
  const v = p.value(0);
  p.ws();
  if (p.pos !== text.length) throw new JsonError('json_syntax');
  return v;
}

/** Parses a request body, which is a JSON object (SPEC.md §9.1). */
export function parseJsonObject(body: Uint8Array): JsonObject {
  const v = parseJson(body);
  if (!(v instanceof Map)) throw new JsonError('json_type');
  return v;
}

class Parser {
  pos = 0;
  constructor(readonly s: string) {}

  fail(): never {
    throw new JsonError('json_syntax');
  }

  ws(): void {
    const s = this.s;
    for (;;) {
      const c = s.charCodeAt(this.pos);
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) return;
      this.pos++;
    }
  }

  expect(c: string): void {
    if (this.s[this.pos] !== c) this.fail();
    this.pos++;
  }

  literal(word: string): void {
    if (!this.s.startsWith(word, this.pos)) this.fail();
    this.pos += word.length;
  }

  value(depth: number): JsonValue {
    switch (this.s[this.pos]) {
      case '{':
        return this.object(depth + 1);
      case '[':
        return this.array(depth + 1);
      case '"':
        return this.string();
      case 't':
        this.literal('true');
        return true;
      case 'f':
        this.literal('false');
        return false;
      case 'n':
        this.literal('null');
        return null;
      default:
        return this.number();
    }
  }

  object(depth: number): JsonObject {
    if (depth > MAX_DEPTH) throw new JsonError('json_syntax');
    const m: JsonObject = new Map();
    this.pos++;
    this.ws();
    if (this.s[this.pos] === '}') {
      this.pos++;
      return m;
    }
    for (;;) {
      if (this.s[this.pos] !== '"') this.fail();
      const name = this.string();
      if (m.has(name)) throw new JsonError('json_duplicate_name');
      this.ws();
      this.expect(':');
      this.ws();
      m.set(name, this.value(depth));
      this.ws();
      if (this.s[this.pos] === '}') {
        this.pos++;
        return m;
      }
      this.expect(',');
      this.ws();
    }
  }

  array(depth: number): JsonValue[] {
    if (depth > MAX_DEPTH) throw new JsonError('json_syntax');
    const a: JsonValue[] = [];
    this.pos++;
    this.ws();
    if (this.s[this.pos] === ']') {
      this.pos++;
      return a;
    }
    for (;;) {
      a.push(this.value(depth));
      this.ws();
      if (this.s[this.pos] === ']') {
        this.pos++;
        return a;
      }
      this.expect(',');
      this.ws();
    }
  }

  number(): JsonNumber {
    numberRe.lastIndex = this.pos;
    const m = numberRe.exec(this.s);
    if (m === null) this.fail();
    this.pos += m[0].length;
    return new JsonNumber(m[0]);
  }

  string(): string {
    const s = this.s;
    let i = this.pos + 1;
    const quote = s.indexOf('"', i);
    if (quote < 0) this.fail();
    const plain = s.slice(i, quote);
    if (!plain.includes('\\')) {
      this.pos = quote + 1;
      return plain;
    }
    let out = '';
    let start = i;
    for (;;) {
      const c = s.charCodeAt(i);
      if (Number.isNaN(c) || c < 0x20) this.fail();
      if (c === 0x22) break;
      if (c !== 0x5c) {
        i++;
        continue;
      }
      out += s.slice(start, i);
      const e = s[i + 1];
      i += 2;
      switch (e) {
        case '"':
        case '\\':
        case '/':
          out += e;
          break;
        case 'b':
          out += '\b';
          break;
        case 'f':
          out += '\f';
          break;
        case 'n':
          out += '\n';
          break;
        case 'r':
          out += '\r';
          break;
        case 't':
          out += '\t';
          break;
        case 'u': {
          const u = this.hex4(i);
          i += 4;
          if (u >= 0xdc00 && u <= 0xdfff) throw new JsonError('json_syntax');
          if (u >= 0xd800 && u <= 0xdbff) {
            if (s[i] !== '\\' || s[i + 1] !== 'u') {
              throw new JsonError('json_syntax');
            }
            const low = this.hex4(i + 2);
            if (low < 0xdc00 || low > 0xdfff)
              throw new JsonError('json_syntax');
            i += 6;
            out += String.fromCharCode(u, low);
          } else {
            out += String.fromCharCode(u);
          }
          break;
        }
        default:
          this.fail();
      }
      start = i;
    }
    out += s.slice(start, i);
    this.pos = i + 1;
    return out;
  }

  hex4(i: number): number {
    const h = this.s.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) this.fail();
    return parseInt(h, 16);
  }
}

/** Reads REQUIRED and OPTIONAL members of a JSON object (SPEC.md §9.1). */
export class Members {
  constructor(readonly obj: JsonObject) {}

  private get(name: string, required: boolean): JsonValue | undefined {
    const v = this.obj.get(name);
    if (v === undefined && required) throw new JsonError('json_missing_member');
    return v;
  }

  string(name: string): string;
  string(name: string, required: false): string | undefined;
  string(name: string, required = true): string | undefined {
    const v = this.get(name, required);
    if (v === undefined) return v;
    if (typeof v !== 'string') throw new JsonError('json_type');
    return v;
  }

  boolean(name: string, required: false): boolean | undefined {
    const v = this.get(name, required);
    if (v === undefined) return v;
    if (typeof v !== 'boolean') throw new JsonError('json_type');
    return v;
  }

  integer(name: string): number {
    const v = this.get(name, true);
    const n = v instanceof JsonNumber ? v.integer() : null;
    if (n === null) throw new JsonError('json_type');
    return n;
  }

  array(name: string): JsonValue[] {
    const v = this.get(name, true);
    if (!Array.isArray(v)) throw new JsonError('json_type');
    return v;
  }

  object(name: string): Members {
    const v = this.get(name, true);
    if (!(v instanceof Map)) throw new JsonError('json_type');
    return new Members(v);
  }
}

/**
 * Decodes the text form of a binary member (SPEC.md §6.2). A text that does
 * not decode, or bytes of the wrong length, are a member of the wrong type
 * (SPEC.md §9.1).
 */
export function binary(v: string, length?: number): Uint8Array {
  const b = fromBase64url(v);
  if (b === null || (length !== undefined && b.length !== length)) {
    throw new JsonError('json_type');
  }
  return b;
}
