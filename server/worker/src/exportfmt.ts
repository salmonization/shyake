import {DecodeError, Reader, Writer, concat, decodeUtf8, utf8} from './bytes';
import {PUBLIC_KEY_SIZE, SIGNATURE_SIZE} from './crypto';
import {Link} from './link';
import {
  BurnStatement,
  ENDORSEMENT_SIZE,
  Endorsement,
  Envelope,
  ReplacementStatement,
  decodeBurn,
  decodeEndorsement,
  decodeEnvelope,
  decodeReplacement,
} from './objects';

/** The records of an Instance Data Export (SPEC.md §16.3). */
export type ExportRecord =
  | {
      kind: 1;
      address: string;
      identityKey: Uint8Array;
      recoveryKey: Uint8Array;
      endorsement: Uint8Array;
      statements: Uint8Array[];
      replacedKeys: Uint8Array[];
      links: Link[];
    }
  | {kind: 2; address: string}
  | {kind: 3; envelope: Uint8Array}
  | {
      kind: 4;
      address: string;
      folder: 1 | 2;
      mailId: Uint8Array;
      receivedAt: bigint;
    }
  | {kind: 5; address: string; target: string}
  | {
      kind: 6;
      mailId: Uint8Array;
      sender: string;
      recipient: string;
      createdAt: bigint;
      burnedAt: bigint;
      relay: 0 | 1 | 2;
      statement: Uint8Array | null;
    }
  | {kind: 7; records: bigint; hash: Uint8Array};

/** A record with its objects decoded strictly (SPEC.md §16.3 check 1). */
export type DecodedRecord =
  | (Extract<ExportRecord, {kind: 1}> & {
      endorsementObj: Endorsement;
      statementObjs: ReplacementStatement[];
    })
  | (Extract<ExportRecord, {kind: 3}> & {envelopeObj: Envelope})
  | (Extract<ExportRecord, {kind: 6}> & {statementObj: BurnStatement | null})
  | Extract<ExportRecord, {kind: 2 | 4 | 5 | 7}>;

export function encodeHeader(host: string, exportedAt: bigint): Uint8Array {
  return new Writer().magic('SHYI').ascii8(host).u64(exportedAt).finish();
}

function list16<T>(w: Writer, items: T[], put: (w: Writer, x: T) => void) {
  w.u16(items.length);
  for (const x of items) put(w, x);
}

export function encodeRecord(rec: ExportRecord): Uint8Array {
  const w = new Writer();
  switch (rec.kind) {
    case 1:
      w.ascii8(rec.address)
        .bytes(rec.identityKey)
        .bytes(rec.recoveryKey)
        .bytes(rec.endorsement);
      list16(w, rec.statements, (w, s) => w.var32(s));
      list16(w, rec.replacedKeys, (w, k) => w.bytes(k));
      list16(w, rec.links, (w, l) =>
        w
          .var16(utf8(l.text))
          .bytes(l.identityKey)
          .bytes(l.recoveryKey)
          .bytes(l.signature)
          .var16(l.openpgpSignature),
      );
      break;
    case 2:
      w.ascii8(rec.address);
      break;
    case 3:
      w.var32(rec.envelope);
      break;
    case 4:
      w.ascii8(rec.address)
        .u8(rec.folder)
        .bytes(rec.mailId)
        .u64(rec.receivedAt);
      break;
    case 5:
      w.ascii8(rec.address).ascii8(rec.target);
      break;
    case 6:
      w.bytes(rec.mailId)
        .ascii8(rec.sender)
        .ascii8(rec.recipient)
        .u64(rec.createdAt)
        .u64(rec.burnedAt)
        .u8(rec.relay);
      if (rec.statement === null) w.u8(0);
      else w.u8(1).var32(rec.statement);
      break;
    case 7:
      w.u64(rec.records).bytes(rec.hash);
      break;
  }
  const body = w.finish();
  return new Writer().u8(rec.kind).var32(body).finish();
}

function decodeLink(r: Reader): Link {
  const text = decodeUtf8(r.var16());
  if (text === null) throw new DecodeError('link text');
  return {
    text,
    identityKey: r.bytes(PUBLIC_KEY_SIZE),
    recoveryKey: r.bytes(PUBLIC_KEY_SIZE),
    signature: r.bytes(SIGNATURE_SIZE),
    openpgpSignature: r.var16(),
  };
}

function decodeBody(kind: number, r: Reader): DecodedRecord {
  switch (kind) {
    case 1: {
      const address = r.address();
      const identityKey = r.bytes(PUBLIC_KEY_SIZE);
      const recoveryKey = r.bytes(PUBLIC_KEY_SIZE);
      const endorsement = r.bytes(ENDORSEMENT_SIZE);
      const statements = Array.from({length: r.u16()}, () => r.var32());
      const replacedKeys = Array.from({length: r.u16()}, () =>
        r.bytes(PUBLIC_KEY_SIZE),
      );
      const links = Array.from({length: r.u16()}, () => decodeLink(r));
      return {
        kind,
        address,
        identityKey,
        recoveryKey,
        endorsement,
        statements,
        replacedKeys,
        links,
        endorsementObj: decodeEndorsement(endorsement),
        statementObjs: statements.map(decodeReplacement),
      };
    }
    case 2:
      return {kind, address: r.address()};
    case 3: {
      const envelope = r.var32();
      return {kind, envelope, envelopeObj: decodeEnvelope(envelope)};
    }
    case 4: {
      const address = r.address();
      const folder = r.u8();
      if (folder !== 1 && folder !== 2) throw new DecodeError('folder');
      return {kind, address, folder, mailId: r.bytes(32), receivedAt: r.u64()};
    }
    case 5:
      return {kind, address: r.address(), target: r.ascii8()};
    case 6: {
      const mailId = r.bytes(32);
      const sender = r.address();
      const recipient = r.address();
      const createdAt = r.u64();
      const burnedAt = r.u64();
      const relay = r.u8();
      if (relay !== 0 && relay !== 1 && relay !== 2) {
        throw new DecodeError('relay');
      }
      const statement = r.optionalTag() ? r.var32() : null;
      return {
        kind,
        mailId,
        sender,
        recipient,
        createdAt,
        burnedAt,
        relay,
        statement,
        statementObj: statement === null ? null : decodeBurn(statement),
      };
    }
    case 7:
      return {kind, records: r.u64(), hash: r.bytes(32)};
    default:
      throw new DecodeError('kind');
  }
}

/** The largest record body an importer reads. */
const MAX_RECORD = 16 << 20;

/** Reads an export as a stream of chunks, one record at a time. */
export class ExportParser {
  private chunks: Uint8Array[] = [];
  private buffered = 0;
  private headerDone = false;

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    this.chunks.push(chunk);
    this.buffered += chunk.length;
  }

  private peek(n: number): Uint8Array | null {
    if (this.buffered < n) return null;
    if (this.chunks[0].length < n) this.chunks = [concat(...this.chunks)];
    return this.chunks[0].subarray(0, n);
  }

  private take(n: number): Uint8Array {
    const b = this.peek(n)!.slice();
    this.chunks[0] = this.chunks[0].subarray(n);
    if (this.chunks[0].length === 0) this.chunks.shift();
    this.buffered -= n;
    return b;
  }

  /** The header, once enough bytes arrived (SPEC.md §16.3). */
  header(): {host: string; exportedAt: bigint; raw: Uint8Array} | null {
    if (this.headerDone) throw new Error('header read');
    const pre = this.peek(6);
    if (pre === null) return null;
    const raw = this.peek(6 + pre[5] + 8);
    if (raw === null) return null;
    const r = new Reader(raw);
    r.magic('SHYI');
    const host = r.ascii8();
    const exportedAt = r.u64();
    this.headerDone = true;
    return {host, exportedAt, raw: this.take(raw.length)};
  }

  /** The next record and its bytes, or null until more bytes arrive. */
  next(): {record: DecodedRecord; raw: Uint8Array} | null {
    const pre = this.peek(5);
    if (pre === null) return null;
    const n = new Reader(pre.subarray(1)).u32();
    if (n > MAX_RECORD) throw new DecodeError('record too large');
    if (this.buffered < 5 + n) return null;
    const raw = this.take(5 + n);
    const r = new Reader(raw.subarray(5));
    const record = decodeBody(raw[0], r);
    r.end();
    return {record, raw};
  }

  get pending(): number {
    return this.buffered;
  }
}
