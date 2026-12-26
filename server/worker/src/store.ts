import {DurableObject} from 'cloudflare:workers';
import {hostOf, isAddress, isHost} from './address';
import {
  Reader,
  Writer,
  equal,
  fromBase64url,
  toBase64url,
  toHex,
  utf8,
} from './bytes';
import {Config, ConfigEnv, loadConfig} from './config';
import {FingerprintHex, SIGNATURE_SIZE, fingerprint, verify} from './crypto';
import {ApiError, Result, fail} from './errors';
import {
  DecodedRecord,
  ExportParser,
  encodeHeader,
  encodeRecord,
} from './exportfmt';
import {StoredIdentity} from './identity';
import {Link, MAX_LINKS, accountFingerprints, checkLinkToStore} from './link';
import {Mail, checkEnvelope, hashEnvelope} from './mail';
import {
  MAX_VALIDITY,
  decodeEnvelope,
  decodeReplacement,
  verifyEndorsement,
  verifyEnvelope,
  verifyReplacement,
} from './objects';
import {Members, parseJsonObject} from './json';
import {KeyKind, notifyLoginBytes} from './protocol';

export interface Auth {
  address: string;
  kind: KeyKind;
  key: Uint8Array;
}

export type Lookup =
  | {state: 'active'; identityKey: Uint8Array; recoveryKey: Uint8Array}
  | {state: 'destroyed' | 'none'};

export interface Entry {
  mail_id: string;
  sender: string;
  recipient: string;
  created_at: number;
  received_at: number;
  size: number;
}

interface Listing {
  epoch: string;
  seq: number;
  rows: Row[];
}

interface Share {
  party: string;
  limit: number;
}

export type Folder = 'inbox' | 'sent';

const INBOX = 1;
const SENT = 2;
const BURN_RELAY_DAYS = 7;
const WINDOW = 300;

type Row = Record<string, SqlStorageValue>;

function waitKey(address: string, folder: number): string {
  return `${folder} ${address}`;
}

function blob(b: Uint8Array): ArrayBuffer {
  return b.slice().buffer;
}

function bytes(v: SqlStorageValue): Uint8Array {
  return new Uint8Array(v as ArrayBuffer);
}

function now(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * SQLite stores an integer as a signed 64-bit value, and a u64 of SPEC.md
 * §6.1 can be larger.
 */
function u64(v: bigint): ArrayBuffer {
  return blob(new Writer().u64(v).finish());
}

function fromU64(v: SqlStorageValue): bigint {
  if (typeof v === 'number') return BigInt(v);
  return new Reader(bytes(v)).u64();
}

function safe(v: bigint): number {
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ImportError('a time above 2^53 - 1');
  }
  return Number(v);
}

function sameSet<T>(a: ReadonlySet<T>, b: ReadonlySet<T>): boolean {
  return a.size === b.size && [...a].every(x => b.has(x));
}

class ImportError extends Error {}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
  address TEXT PRIMARY KEY,
  identity_key BLOB NOT NULL,
  recovery_key BLOB NOT NULL,
  endorsement BLOB NOT NULL,
  not_before BLOB NOT NULL,
  last_seq INTEGER NOT NULL DEFAULT 0,
  inbox_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS statements (
  address TEXT NOT NULL,
  idx INTEGER NOT NULL,
  statement BLOB NOT NULL,
  replaced_key BLOB NOT NULL,
  PRIMARY KEY (address, idx)
);
CREATE TABLE IF NOT EXISTS links (
  address TEXT NOT NULL,
  idx INTEGER NOT NULL,
  text TEXT NOT NULL,
  identity_key BLOB NOT NULL,
  recovery_key BLOB NOT NULL,
  signature BLOB NOT NULL,
  openpgp_signature BLOB NOT NULL,
  PRIMARY KEY (address, idx)
);
CREATE TABLE IF NOT EXISTS destroyed (address TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS envelopes (
  mail_id BLOB PRIMARY KEY,
  envelope BLOB NOT NULL,
  sender TEXT NOT NULL,
  recipient TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
  address TEXT NOT NULL,
  folder INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  mail_id BLOB NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (address, folder, seq),
  UNIQUE (address, folder, mail_id)
);
CREATE INDEX IF NOT EXISTS entries_mail ON entries (mail_id);
CREATE TABLE IF NOT EXISTS inbox_shares (
  address TEXT NOT NULL,
  party TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  PRIMARY KEY (address, party)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blocks (
  address TEXT NOT NULL,
  target TEXT NOT NULL,
  PRIMARY KEY (address, target)
);
CREATE TABLE IF NOT EXISTS burns (
  mail_id BLOB PRIMARY KEY,
  sender TEXT NOT NULL,
  recipient TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  burned_at INTEGER NOT NULL,
  relay INTEGER NOT NULL,
  statement BLOB
);
CREATE TABLE IF NOT EXISTS invite_uses (code TEXT PRIMARY KEY, uses INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS channels (
  tag TEXT PRIMARY KEY,
  address TEXT,
  opened INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS channels_address ON channels (address);
`;

/** SPEC.md §9.6. */
const CLOSE_MESSAGE = 4000;
const CLOSE_LOGIN = 4001;
const CLOSE_IDENTITY = 4002;
const CLOSE_TOO_MANY = 4003;
const LOGIN_MS = 10_000;
const MESSAGE_SIZE = 8192;

interface ChannelAttachment {
  tag: string;
  challenge: string;
  state: 'login' | 'ready';
}

const DATA_TABLES = [
  'accounts',
  'statements',
  'links',
  'destroyed',
  'envelopes',
  'entries',
  'inbox_shares',
  'blocks',
  'burns',
];

/** D34. */
export class InstanceStore extends DurableObject<ConfigEnv> {
  private readonly sql: SqlStorage;
  private readonly waiters = new Map<string, Set<() => void>>();
  private stored: [string, number][] = [];
  private closing: string[] = [];
  private exporting = 0;
  private importing = false;

  constructor(ctx: DurableObjectState, env: ConfigEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(SCHEMA);
    ctx.storage.transactionSync(() => {
      if (this.meta('importing') !== null) this.wipe();
      if (this.meta('epoch') === null) this.newEpoch();
      if (this.meta('inbox_shares') === null) this.fillShares();
      if (ctx.getWebSockets().length === 0)
        this.sql.exec('DELETE FROM channels');
    });
    ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair('ping', 'pong'),
    );
  }

  private get cfg(): Config {
    return loadConfig(this.env);
  }

  private rows(query: string, ...args: SqlStorageValue[]): Row[] {
    return this.sql.exec(query, ...args).toArray();
  }

  private row(query: string, ...args: SqlStorageValue[]): Row | undefined {
    return this.rows(query, ...args)[0];
  }

  private meta(key: string): string | null {
    const r = this.row('SELECT value FROM meta WHERE key = ?', key);
    return r ? (r.value as string) : null;
  }

  private setMeta(key: string, value: string): void {
    this.sql.exec(
      'INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)',
      key,
      value,
    );
  }

  private newEpoch(): void {
    this.setMeta('epoch', toHex(crypto.getRandomValues(new Uint8Array(8))));
  }

  private wipe(): void {
    for (const t of DATA_TABLES) this.sql.exec(`DELETE FROM ${t}`);
    this.sql.exec("DELETE FROM meta WHERE key = 'importing'");
  }

  private run<T>(write: boolean, fn: () => T): Result<T> {
    this.stored = [];
    this.closing = [];
    try {
      if (this.importing || (write && this.exporting > 0)) {
        fail('internal_error');
      }
      const ok = this.ctx.storage.transactionSync(fn);
      for (const [address, folder] of this.stored) {
        this.wake(waitKey(address, folder));
        this.announce(address, folder);
      }
      for (const tag of this.closing) this.closeTag(tag, CLOSE_IDENTITY);
      return {ok};
    } catch (e) {
      if (e instanceof ApiError) return {error: e.code};
      throw e;
    } finally {
      this.stored = [];
      this.closing = [];
    }
  }

  private authed(a: Auth): Row {
    const row = this.row('SELECT * FROM accounts WHERE address = ?', a.address);
    if (!row) {
      if (this.isDestroyed(a.address)) fail('account_destroyed');
      fail('auth_failed');
    }
    const key = a.kind === 'identity' ? row.identity_key : row.recovery_key;
    if (!equal(bytes(key), a.key)) fail('auth_failed');
    return row;
  }

  private isDestroyed(address: string): boolean {
    return !!this.row('SELECT 1 FROM destroyed WHERE address = ?', address);
  }

  private wake(key: string): void {
    const set = this.waiters.get(key);
    if (!set) return;
    this.waiters.delete(key);
    for (const resolve of set) resolve();
  }

  /** SPEC.md §9.6. */
  async openChannel(): Promise<Response> {
    const pair = new WebSocketPair();
    const ws = pair[1];
    const tag = toHex(crypto.getRandomValues(new Uint8Array(16)));
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    this.ctx.acceptWebSocket(ws, [tag]);
    const ch: ChannelAttachment = {
      tag,
      challenge: toBase64url(challenge),
      state: 'login',
    };
    ws.serializeAttachment(ch);
    this.sql.exec(
      'INSERT INTO channels (tag, address, opened) VALUES (?, NULL, ?)',
      tag,
      Date.now(),
    );
    ws.send(JSON.stringify({challenge: ch.challenge}));
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + LOGIN_MS);
    }
    return new Response(null, {status: 101, webSocket: pair[0]});
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
    const ch = ws.deserializeAttachment() as ChannelAttachment | null;
    if (ch === null || typeof message !== 'string' || ch.state !== 'login') {
      return this.closeChannel(ws, CLOSE_MESSAGE);
    }
    const bytes = utf8(message);
    if (bytes.length > MESSAGE_SIZE) {
      return this.closeChannel(ws, CLOSE_MESSAGE);
    }
    let address: string;
    let text: string;
    try {
      const m = new Members(parseJsonObject(bytes));
      address = m.string('address');
      text = m.string('signature');
    } catch {
      return this.closeChannel(ws, CLOSE_MESSAGE);
    }
    const opened = this.row(
      'SELECT opened FROM channels WHERE tag = ? AND address IS NULL',
      ch.tag,
    )?.opened as number | undefined;
    const sig = fromBase64url(text);
    const key = this.loginKey(address);
    if (
      opened === undefined ||
      Date.now() - opened > LOGIN_MS ||
      key === null ||
      sig === null ||
      sig.length !== SIGNATURE_SIZE
    ) {
      return this.closeChannel(ws, CLOSE_LOGIN);
    }
    const signed = notifyLoginBytes(
      this.cfg.host,
      address,
      fromBase64url(ch.challenge)!,
    );
    const ok = await verify(key, signed, sig, 'shyake/v1/notify');
    const pending = this.row(
      'SELECT 1 FROM channels WHERE tag = ? AND address IS NULL',
      ch.tag,
    );
    if (!pending) return;
    const now = this.loginKey(address);
    if (!ok || now === null || !equal(now, key)) {
      return this.closeChannel(ws, CLOSE_LOGIN);
    }
    if (this.atChannelLimit(address)) {
      return this.closeChannel(ws, CLOSE_TOO_MANY);
    }
    this.sql.exec(
      'UPDATE channels SET address = ? WHERE tag = ?',
      address,
      ch.tag,
    );
    ch.state = 'ready';
    ws.serializeAttachment(ch);
    ws.send('{"ready":true}');
    if (!this.row('SELECT 1 FROM channels WHERE address IS NULL')) {
      await this.ctx.storage.deleteAlarm();
    }
  }

  webSocketClose(ws: WebSocket) {
    this.closeChannel(ws, 1000);
  }

  webSocketError(ws: WebSocket) {
    this.closeChannel(ws, 1011);
  }

  /** SPEC.md §9.6. */
  async alarm() {
    const now = Date.now();
    let next = Infinity;
    for (const r of this.rows(
      'SELECT tag, opened FROM channels WHERE address IS NULL',
    )) {
      const deadline = (r.opened as number) + LOGIN_MS;
      if (deadline <= now) {
        this.closeTag(r.tag as string, CLOSE_LOGIN);
      } else {
        next = Math.min(next, deadline);
      }
    }
    if (next !== Infinity) await this.ctx.storage.setAlarm(next);
  }

  private loginKey(address: string): Uint8Array | null {
    if (!isAddress(address) || hostOf(address) !== this.cfg.host) return null;
    const row = this.row(
      'SELECT identity_key FROM accounts WHERE address = ?',
      address,
    );
    return row ? bytes(row.identity_key) : null;
  }

  private atChannelLimit(address: string): boolean {
    const limit = this.cfg.notifyChannels;
    const n = this.row(
      'SELECT count(*) AS n FROM channels WHERE address = ?',
      address,
    )!.n as number;
    return n >= limit && this.pruneChannels(address).length >= limit;
  }

  private pruneChannels(address: string): string[] {
    const open: string[] = [];
    for (const r of this.rows(
      'SELECT tag FROM channels WHERE address = ?',
      address,
    )) {
      const tag = r.tag as string;
      if (this.ctx.getWebSockets(tag).length > 0) open.push(tag);
      else this.sql.exec('DELETE FROM channels WHERE tag = ?', tag);
    }
    return open;
  }

  /** SPEC.md §9.6. */
  private announce(address: string, folder: number): void {
    const message =
      folder === INBOX ? '{"folder":"inbox"}' : '{"folder":"sent"}';
    for (const tag of this.pruneChannels(address)) {
      for (const ws of this.ctx.getWebSockets(tag)) {
        try {
          ws.send(message);
        } catch {
          this.closeTag(tag, 1011);
        }
      }
    }
  }

  private dropChannels(address: string): void {
    for (const r of this.rows(
      'SELECT tag FROM channels WHERE address = ?',
      address,
    )) {
      this.closing.push(r.tag as string);
    }
    this.sql.exec('DELETE FROM channels WHERE address = ?', address);
  }

  private closeChannel(ws: WebSocket, code: number): void {
    const ch = ws.deserializeAttachment() as ChannelAttachment | null;
    if (ch !== null) {
      this.sql.exec('DELETE FROM channels WHERE tag = ?', ch.tag);
    }
    try {
      ws.close(code);
    } catch {
      return;
    }
  }

  private closeTag(tag: string, code: number): void {
    this.sql.exec('DELETE FROM channels WHERE tag = ?', tag);
    for (const ws of this.ctx.getWebSockets(tag)) {
      try {
        ws.close(code);
      } catch {
        continue;
      }
    }
  }

  lookup(address: string): Result<Lookup> {
    return this.run(false, (): Lookup => {
      const row = this.row(
        'SELECT identity_key, recovery_key FROM accounts WHERE address = ?',
        address,
      );
      if (row) {
        return {
          state: 'active',
          identityKey: bytes(row.identity_key),
          recoveryKey: bytes(row.recovery_key),
        };
      }
      return {state: this.isDestroyed(address) ? 'destroyed' : 'none'};
    });
  }

  identity(address: string): Result<StoredIdentity> {
    return this.run(false, () => {
      const row = this.row('SELECT * FROM accounts WHERE address = ?', address);
      if (!row) {
        fail(
          this.isDestroyed(address) ? 'account_destroyed' : 'account_not_found',
        );
      }
      return {
        address,
        identityKey: bytes(row.identity_key),
        recoveryKey: bytes(row.recovery_key),
        endorsement: bytes(row.endorsement),
        replacements: this.statements(address),
        links: this.links(address),
      };
    });
  }

  private statements(address: string): Uint8Array[] {
    return this.rows(
      'SELECT statement FROM statements WHERE address = ? ORDER BY idx',
      address,
    ).map(r => bytes(r.statement));
  }

  private links(address: string): Link[] {
    return this.rows(
      'SELECT * FROM links WHERE address = ? ORDER BY idx',
      address,
    ).map(r => ({
      text: r.text as string,
      identityKey: bytes(r.identity_key),
      recoveryKey: bytes(r.recovery_key),
      signature: bytes(r.signature),
      openpgpSignature: bytes(r.openpgp_signature),
    }));
  }

  private insertLinks(address: string, links: Link[]): void {
    links.forEach((l, i) =>
      this.sql.exec(
        `INSERT INTO links (address, idx, text, identity_key, recovery_key,
           signature, openpgp_signature) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        address,
        i,
        l.text,
        blob(l.identityKey),
        blob(l.recoveryKey),
        blob(l.signature),
        blob(l.openpgpSignature),
      ),
    );
  }

  /** SPEC.md §9.5.12. */
  async putLinks(
    auth: Auth,
    links: Link[],
    known: Set<FingerprintHex>,
  ): Promise<Result<null>> {
    const keys = this.row(
      'SELECT identity_key, recovery_key FROM accounts WHERE address = ?',
      auth.address,
    );
    const current =
      keys &&
      (await fingerprint(bytes(keys.identity_key), bytes(keys.recovery_key)));
    return this.run(true, () => {
      const row = this.authed(auth);
      if (
        !keys ||
        !current ||
        !equal(bytes(row.identity_key), bytes(keys.identity_key)) ||
        !equal(bytes(row.recovery_key), bytes(keys.recovery_key)) ||
        !sameSet(
          known,
          accountFingerprints(
            current,
            this.statements(auth.address).map(decodeReplacement),
          ),
        )
      ) {
        fail('internal_error');
      }
      this.sql.exec('DELETE FROM links WHERE address = ?', auth.address);
      this.insertLinks(auth.address, links);
      return null;
    });
  }

  /** SPEC.md §9.5.3 checks 6 to 9. */
  register(r: {
    address: string;
    identityKey: Uint8Array;
    recoveryKey: Uint8Array;
    endorsement: Uint8Array;
    notBefore: bigint;
    invite: string | undefined;
  }): Result<null> {
    return this.run(true, () => {
      const cfg = this.cfg;
      const row = this.row(
        'SELECT identity_key, recovery_key FROM accounts WHERE address = ?',
        r.address,
      );
      if (
        row &&
        equal(bytes(row.identity_key), r.identityKey) &&
        equal(bytes(row.recovery_key), r.recoveryKey)
      ) {
        return null;
      }
      if (cfg.registration === 'closed') fail('registration_closed');
      const local = r.address.slice(0, r.address.indexOf('@'));
      if (row || this.isDestroyed(r.address) || cfg.reservedLocals.has(local)) {
        fail('address_taken');
      }
      if (cfg.registration === 'invite') {
        if (r.invite === undefined) fail('invite_required');
        const invite = cfg.invites.get(r.invite);
        const used = this.row(
          'SELECT uses FROM invite_uses WHERE code = ?',
          r.invite,
        );
        const uses = used ? (used.uses as number) : 0;
        if (
          !invite ||
          (invite.expiresAt > 0 && now() >= invite.expiresAt) ||
          uses >= invite.maxUses
        ) {
          fail('invite_invalid');
        }
        this.sql.exec(
          'INSERT OR REPLACE INTO invite_uses (code, uses) VALUES (?, ?)',
          r.invite,
          uses + 1,
        );
      }
      this.sql.exec(
        `INSERT INTO accounts (address, identity_key, recovery_key, endorsement,
           not_before) VALUES (?, ?, ?, ?, ?)`,
        r.address,
        blob(r.identityKey),
        blob(r.recoveryKey),
        blob(r.endorsement),
        u64(r.notBefore),
      );
      return null;
    });
  }

  /** SPEC.md §7.2. */
  putEndorsement(
    auth: Auth,
    endorsement: Uint8Array,
    notBefore: bigint,
  ): Result<null> {
    return this.run(true, () => {
      const row = this.authed(auth);
      if (notBefore > fromU64(row.not_before)) {
        this.sql.exec(
          'UPDATE accounts SET endorsement = ?, not_before = ? WHERE address = ?',
          blob(endorsement),
          u64(notBefore),
          auth.address,
        );
      }
      return null;
    });
  }

  /** SPEC.md §9.5.5. */
  replace(
    auth: Auth,
    r: {
      oldIdentityKey: Uint8Array;
      statement: Uint8Array;
      newIdentityKey: Uint8Array;
      newRecoveryKey: Uint8Array;
      endorsement: Uint8Array;
      notBefore: bigint;
    },
  ): Result<null> {
    return this.run(true, () => {
      const row = this.authed(auth);
      if (!equal(bytes(row.identity_key), r.oldIdentityKey)) {
        fail('malformed_object');
      }
      const previous = this.rows(
        'SELECT replaced_key FROM statements WHERE address = ? ORDER BY idx',
        auth.address,
      ).map(x => bytes(x.replaced_key));
      if (previous.length >= 64) fail('bad_request');
      previous.push(r.oldIdentityKey);
      if (previous.some(k => equal(k, r.newIdentityKey))) {
        fail('malformed_object');
      }
      this.sql.exec(
        `INSERT INTO statements (address, idx, statement, replaced_key)
         VALUES (?, ?, ?, ?)`,
        auth.address,
        previous.length - 1,
        blob(r.statement),
        blob(r.oldIdentityKey),
      );
      this.sql.exec(
        `UPDATE accounts SET identity_key = ?, recovery_key = ?, endorsement = ?,
           not_before = ? WHERE address = ?`,
        blob(r.newIdentityKey),
        blob(r.newRecoveryKey),
        blob(r.endorsement),
        u64(r.notBefore),
        auth.address,
      );
      this.dropChannels(auth.address);
      return null;
    });
  }

  /** SPEC.md §7.6. */
  destroy(auth: Auth): Result<null> {
    const result = this.run(true, () => {
      this.authed(auth);
      const a = auth.address;
      const ids = this.rows(
        'SELECT DISTINCT mail_id FROM entries WHERE address = ?',
        a,
      );
      this.sql.exec('DELETE FROM entries WHERE address = ?', a);
      for (const r of ids) this.dropIfUnreferenced(r.mail_id);
      this.sql.exec('DELETE FROM statements WHERE address = ?', a);
      this.sql.exec('DELETE FROM links WHERE address = ?', a);
      this.sql.exec('DELETE FROM blocks WHERE address = ?', a);
      this.sql.exec('DELETE FROM inbox_shares WHERE address = ?', a);
      this.sql.exec('DELETE FROM accounts WHERE address = ?', a);
      this.sql.exec('INSERT INTO destroyed (address) VALUES (?)', a);
      this.dropChannels(a);
      return null;
    });
    this.wake(waitKey(auth.address, INBOX));
    this.wake(waitKey(auth.address, SENT));
    return result;
  }

  private dropIfUnreferenced(mailId: SqlStorageValue): void {
    this.sql.exec(
      `DELETE FROM envelopes WHERE mail_id = ?
         AND NOT EXISTS (SELECT 1 FROM entries WHERE mail_id = ?)`,
      mailId,
      mailId,
    );
  }

  blocks(auth: Auth): Result<string[]> {
    return this.run(false, () => {
      this.authed(auth);
      return this.rows(
        'SELECT target FROM blocks WHERE address = ? ORDER BY target',
        auth.address,
      ).map(r => r.target as string);
    });
  }

  setBlock(auth: Auth, target: string, blocked: boolean): Result<null> {
    return this.run(true, () => {
      this.authed(auth);
      this.sql.exec(
        blocked
          ? 'INSERT OR IGNORE INTO blocks (address, target) VALUES (?, ?)'
          : 'DELETE FROM blocks WHERE address = ? AND target = ?',
        auth.address,
        target,
      );
      return null;
    });
  }

  private isBlocked(recipient: string, sender: string): boolean {
    return !!this.row(
      'SELECT 1 FROM blocks WHERE address = ? AND target IN (?, ?)',
      recipient,
      sender,
      hostOf(sender),
    );
  }

  private isBurned(mailId: Uint8Array): boolean {
    return !!this.row('SELECT 1 FROM burns WHERE mail_id = ?', blob(mailId));
  }

  private holds(mailId: Uint8Array): boolean {
    return !!this.row(
      'SELECT 1 FROM envelopes WHERE mail_id = ?',
      blob(mailId),
    );
  }

  private recipientRow(address: string): Row {
    const row = this.row('SELECT * FROM accounts WHERE address = ?', address);
    if (!row) {
      fail(
        this.isDestroyed(address) ? 'account_destroyed' : 'account_not_found',
      );
    }
    return row;
  }

  private nextSeq(address: string): number {
    const r = this.row(
      'UPDATE accounts SET last_seq = last_seq + 1 WHERE address = ? RETURNING last_seq',
      address,
    );
    return r!.last_seq as number;
  }

  private shares(recipient: string, sender: string): Share[] {
    if (sender === recipient) return [];
    const shares = [{party: sender, limit: this.cfg.senderShareBytes}];
    const host = hostOf(sender);
    if (host !== this.cfg.host) {
      shares.push({party: host, limit: this.cfg.hostShareBytes});
    }
    return shares;
  }

  private countShares(recipient: string, sender: string, delta: number): void {
    for (const {party} of this.shares(recipient, sender)) {
      this.sql.exec(
        `INSERT INTO inbox_shares (address, party, bytes) VALUES (?, ?, ?)
         ON CONFLICT (address, party) DO UPDATE SET bytes = bytes + excluded.bytes`,
        recipient,
        party,
        delta,
      );
      if (delta < 0) {
        this.sql.exec(
          'DELETE FROM inbox_shares WHERE address = ? AND party = ? AND bytes = 0',
          recipient,
          party,
        );
      }
    }
  }

  private countInbox(recipient: string, sender: string, delta: number): void {
    this.sql.exec(
      'UPDATE accounts SET inbox_bytes = inbox_bytes + ? WHERE address = ?',
      delta,
      recipient,
    );
    this.countShares(recipient, sender, delta);
  }

  private fillShares(): void {
    const sums = this.rows(
      `SELECT e.address, v.sender, sum(length(v.envelope)) AS size
       FROM entries e JOIN envelopes v ON v.mail_id = e.mail_id
       WHERE e.folder = ? GROUP BY e.address, v.sender`,
      INBOX,
    );
    for (const r of sums) {
      this.countShares(
        r.address as string,
        r.sender as string,
        r.size as number,
      );
    }
    this.setMeta('inbox_shares', '1');
  }

  private store(m: Mail, folders: [string, number][]): void {
    const t = now();
    if (!this.holds(m.mailId)) {
      this.sql.exec(
        `INSERT INTO envelopes (mail_id, envelope, sender, recipient, created_at)
         VALUES (?, ?, ?, ?, ?)`,
        blob(m.mailId),
        blob(m.envelope),
        m.sender,
        m.recipient,
        m.createdAt,
      );
    }
    const seqs = new Map<string, number>();
    for (const [address, folder] of folders) {
      let seq = seqs.get(address);
      if (seq === undefined) {
        seq = this.nextSeq(address);
        seqs.set(address, seq);
      }
      this.sql.exec(
        `INSERT INTO entries (address, folder, seq, mail_id, received_at)
         VALUES (?, ?, ?, ?, ?)`,
        address,
        folder,
        seq,
        blob(m.mailId),
        t,
      );
      this.stored.push([address, folder]);
      if (folder === INBOX) {
        this.countInbox(address, m.sender, m.envelope.length);
      }
    }
  }

  /** SPEC.md §12.4 (D52). */
  private checkSpace(recipient: Row, m: Mail): void {
    const size = m.envelope.length;
    if ((recipient.inbox_bytes as number) + size > this.cfg.maxMailboxBytes) {
      fail('mailbox_full');
    }
    for (const {party, limit} of this.shares(m.recipient, m.sender)) {
      const r = this.row(
        'SELECT bytes FROM inbox_shares WHERE address = ? AND party = ?',
        m.recipient,
        party,
      );
      if (((r?.bytes as number) ?? 0) + size > limit) fail('mailbox_full');
    }
  }

  /**
   * The envelope signature, checked here rather than in the Worker: for a
   * large envelope it is most of the CPU time of a request, and the Worker
   * has 10 ms of it on the Free plan.
   */
  private async signed(m: Mail, key: Uint8Array): Promise<boolean> {
    return verifyEnvelope(decodeEnvelope(m.envelope), key);
  }

  /** SPEC.md §10.1 steps 7 and 8. */
  async submission(auth: Auth, m: Mail): Promise<Result<{held: boolean}>> {
    if (!(await this.signed(m, auth.key))) return {error: 'malformed_object'};
    return this.run(false, () => {
      this.authed(auth);
      if (this.isBurned(m.mailId)) fail('burned');
      return {held: this.holds(m.mailId)};
    });
  }

  /** SPEC.md §10.1 steps 7 and 8, and §10.2. */
  async deliverLocal(auth: Auth, m: Mail): Promise<Result<{held: boolean}>> {
    if (!(await this.signed(m, auth.key))) return {error: 'malformed_object'};
    const result = this.run(true, () => {
      this.authed(auth);
      if (this.isBurned(m.mailId)) fail('burned');
      if (this.holds(m.mailId)) return {held: true};
      const recipient = this.recipientRow(m.recipient);
      if (this.isBlocked(m.recipient, m.sender)) fail('blocked');
      this.checkSpace(recipient, m);
      this.store(m, [
        [m.sender, SENT],
        [m.recipient, INBOX],
      ]);
      return {held: false};
    });
    return result;
  }

  /** SPEC.md §10.3 step 3. */
  storeSent(auth: Auth, m: Mail): Result<null> {
    const result = this.run(true, () => {
      this.authed(auth);
      if (this.isBurned(m.mailId)) fail('burned');
      if (!this.holds(m.mailId)) this.store(m, [[m.sender, SENT]]);
      return null;
    });
    return result;
  }

  /** SPEC.md §10.4 steps 4, 6, and 7. */
  relayChecks(
    recipient: string,
    sender: string,
    mailId: Uint8Array,
  ): Result<{burned: boolean; blocked: boolean}> {
    return this.run(false, () => {
      this.recipientRow(recipient);
      return {
        burned: this.isBurned(mailId),
        blocked: this.isBlocked(recipient, sender),
      };
    });
  }

  /** SPEC.md §10.4 step 8. */
  async storeInbox(m: Mail, senderKey: Uint8Array): Promise<Result<null>> {
    if (!(await this.signed(m, senderKey))) return {error: 'malformed_object'};
    const result = this.run(true, () => {
      const recipient = this.recipientRow(m.recipient);
      if (this.isBurned(m.mailId)) fail('burned');
      if (this.isBlocked(m.recipient, m.sender)) fail('blocked');
      if (this.holds(m.mailId)) return null;
      this.checkSpace(recipient, m);
      this.store(m, [[m.recipient, INBOX]]);
      return null;
    });
    return result;
  }

  private listAfter(
    auth: Auth,
    folder: number,
    after: string | undefined,
    limit: number,
  ): Listing {
    const row = this.authed(auth);
    const epoch = this.meta('epoch')!;
    let seq = 0;
    if (after !== undefined) {
      const m = /^([0-9a-f]{16})\.(0|[1-9][0-9]{0,15})$/.exec(after);
      seq = m ? Number(m[2]) : -1;
      if (!m || m[1] !== epoch || seq > (row.last_seq as number)) {
        fail('bad_request');
      }
    }
    const rows = this.rows(
      `SELECT e.seq, e.mail_id, e.received_at, v.sender, v.recipient,
         v.created_at, length(v.envelope) AS size
       FROM entries e JOIN envelopes v ON v.mail_id = e.mail_id
       WHERE e.address = ? AND e.folder = ? AND e.seq > ?
       ORDER BY e.seq LIMIT ?`,
      auth.address,
      folder,
      seq,
      limit,
    );
    return {epoch, seq, rows};
  }

  private async listOrWait(
    auth: Auth,
    folder: number,
    after: string | undefined,
    limit: number,
    waitMs: number,
    signal?: AbortSignal,
  ): Promise<Result<Listing>> {
    const key = waitKey(auth.address, folder);
    const deadline = Date.now() + waitMs;
    for (;;) {
      const r = this.run(false, () =>
        this.listAfter(auth, folder, after, limit),
      );
      const left = deadline - Date.now();
      if (
        'error' in r ||
        r.ok.rows.length > 0 ||
        left <= 0 ||
        signal?.aborted
      ) {
        return r;
      }
      await new Promise<void>(resolve => {
        const set = this.waiters.get(key) ?? new Set();
        this.waiters.set(key, set);
        const done = () => {
          clearTimeout(timer);
          signal?.removeEventListener('abort', done);
          set.delete(done);
          if (set.size === 0 && this.waiters.get(key) === set) {
            this.waiters.delete(key);
          }
          resolve();
        };
        const timer = setTimeout(done, left);
        signal?.addEventListener('abort', done);
        set.add(done);
      });
    }
  }

  /**
   * A list that waits (SPEC.md §9.5.8) comes as a fetch rather than an RPC
   * call, so that the request's signal ends the wait when the client goes.
   */
  async fetch(request: Request): Promise<Response> {
    if (new URL(request.url).pathname === '/notify') return this.openChannel();
    const q = (await request.json()) as {
      address: string;
      kind: KeyKind;
      key: string;
      folder: Folder;
      after: string | null;
      limit: number;
      wait: number;
    };
    const auth = {address: q.address, kind: q.kind, key: fromBase64url(q.key)!};
    const r = await this.listMail(
      auth,
      q.folder,
      q.after ?? undefined,
      q.limit,
      q.wait,
      request.signal,
    );
    return Response.json(r);
  }

  /** SPEC.md §9.5.8. */
  async listMail(
    auth: Auth,
    folder: Folder,
    after: string | undefined,
    limit: number,
    wait: number,
    signal?: AbortSignal,
  ): Promise<Result<{entries: Entry[]; cursor: string}>> {
    const f = folder === 'inbox' ? INBOX : SENT;
    const r = await this.listOrWait(auth, f, after, limit, wait * 1000, signal);
    if ('error' in r) return r;
    const {epoch, seq, rows} = r.ok;
    const last = rows.length ? (rows[rows.length - 1].seq as number) : seq;
    const cursor =
      rows.length === 0 && after !== undefined ? after : `${epoch}.${last}`;
    return {
      ok: {
        cursor,
        entries: rows.map(r => ({
          mail_id: toHex(bytes(r.mail_id)),
          sender: r.sender as string,
          recipient: r.recipient as string,
          created_at: r.created_at as number,
          received_at: r.received_at as number,
          size: r.size as number,
        })),
      },
    };
  }

  /** SPEC.md §9.5.9. */
  getMail(
    auth: Auth,
    mailId: Uint8Array,
  ): Result<{envelope: Uint8Array; folders: Folder[]; receivedAt: number}> {
    return this.run(false, () => {
      this.authed(auth);
      const rows = this.rows(
        `SELECT folder, received_at FROM entries
         WHERE address = ? AND mail_id = ? ORDER BY folder`,
        auth.address,
        blob(mailId),
      );
      if (rows.length === 0) fail('mail_not_found');
      const env = this.row(
        'SELECT envelope FROM envelopes WHERE mail_id = ?',
        blob(mailId),
      );
      return {
        envelope: bytes(env!.envelope),
        folders: rows.map(r => (r.folder === INBOX ? 'inbox' : 'sent')),
        receivedAt: rows[0].received_at as number,
      };
    });
  }

  private dropExpiredBurns(t: number): void {
    this.sql.exec(
      `DELETE FROM burns WHERE created_at + ? < ?
         AND (relay != 1 OR burned_at + ? < ?)`,
      WINDOW,
      t,
      BURN_RELAY_DAYS * 86400,
      t,
    );
  }

  private deleteMail(mailId: Uint8Array): void {
    const id = blob(mailId);
    const env = this.row(
      'SELECT sender, length(envelope) AS size FROM envelopes WHERE mail_id = ?',
      id,
    );
    for (const r of this.rows(
      'SELECT address FROM entries WHERE mail_id = ? AND folder = ?',
      id,
      INBOX,
    )) {
      this.countInbox(
        r.address as string,
        env!.sender as string,
        -(env!.size as number),
      );
    }
    this.sql.exec('DELETE FROM entries WHERE mail_id = ?', id);
    this.sql.exec('DELETE FROM envelopes WHERE mail_id = ?', id);
  }

  /** SPEC.md §11.1 steps 4 and 5. */
  burn(
    auth: Auth,
    statement: Uint8Array,
    mailId: Uint8Array,
  ): Result<{relayTo: string | null}> {
    return this.run(true, () => {
      this.authed(auth);
      const t = now();
      this.dropExpiredBurns(t);
      const actor = auth.address;
      const id = blob(mailId);
      const held = this.row(
        'SELECT sender, recipient, created_at FROM envelopes WHERE mail_id = ?',
        id,
      );
      const record = this.row('SELECT * FROM burns WHERE mail_id = ?', id);
      const parties = held ?? record;
      if (!parties) fail('mail_not_found');
      const sender = parties.sender as string;
      const recipient = parties.recipient as string;
      if (actor !== sender && actor !== recipient) fail('not_a_party');
      const other = actor === sender ? recipient : sender;
      const relayTo = hostOf(other) === this.cfg.host ? null : hostOf(other);
      if (held) {
        this.deleteMail(mailId);
        this.sql.exec(
          `INSERT INTO burns (mail_id, sender, recipient, created_at, burned_at,
             relay, statement) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          id,
          sender,
          recipient,
          held.created_at,
          t,
          relayTo === null ? 0 : 1,
          relayTo === null ? null : blob(statement),
        );
      } else if (relayTo !== null && record!.relay === 0) {
        this.sql.exec(
          'UPDATE burns SET relay = 1, statement = ? WHERE mail_id = ?',
          blob(statement),
          id,
        );
      }
      return {relayTo};
    });
  }

  burnRelayed(mailId: Uint8Array): Result<null> {
    return this.run(true, () => {
      this.sql.exec(
        'UPDATE burns SET relay = 2 WHERE mail_id = ? AND relay = 1',
        blob(mailId),
      );
      return null;
    });
  }

  /** SPEC.md §11.2 step 2. */
  heldParties(
    mailId: Uint8Array,
  ): Result<{sender: string; recipient: string} | null> {
    return this.run(false, () => {
      const r = this.row(
        'SELECT sender, recipient FROM envelopes WHERE mail_id = ?',
        blob(mailId),
      );
      return r
        ? {sender: r.sender as string, recipient: r.recipient as string}
        : null;
    });
  }

  /** SPEC.md §11.2 step 5. */
  burnRelayedIn(mailId: Uint8Array, actor: string): Result<null> {
    return this.run(true, () => {
      const t = now();
      this.dropExpiredBurns(t);
      const id = blob(mailId);
      const held = this.row(
        'SELECT sender, recipient, created_at FROM envelopes WHERE mail_id = ?',
        id,
      );
      if (!held) return null;
      if (actor !== held.sender && actor !== held.recipient) {
        fail('not_a_party');
      }
      this.deleteMail(mailId);
      this.sql.exec(
        `INSERT OR REPLACE INTO burns (mail_id, sender, recipient, created_at,
           burned_at, relay, statement) VALUES (?, ?, ?, ?, ?, 0, NULL)`,
        id,
        held.sender,
        held.recipient,
        held.created_at,
        t,
      );
      return null;
    });
  }

  /** SPEC.md §16.3 (D39). */
  exportData(): ReadableStream<Uint8Array> {
    if (this.importing) throw new ApiError('internal_error');
    this.exporting++;
    let released = false;
    const release = () => {
      if (!released) this.exporting--;
      released = true;
    };
    const chunks = this.exportChunks();
    return new ReadableStream({
      pull: async ctrl => {
        try {
          const {value, done} = await chunks.next();
          if (done) {
            release();
            ctrl.close();
          } else {
            ctrl.enqueue(value);
          }
        } catch (e) {
          release();
          ctrl.error(e);
        }
      },
      cancel: release,
    });
  }

  private *exportRecords(): Generator<Uint8Array> {
    let key: SqlStorageValue = '';
    for (;;) {
      const page = this.rows(
        'SELECT * FROM accounts WHERE address > ? ORDER BY address LIMIT 16',
        key,
      );
      if (page.length === 0) break;
      for (const a of page) {
        const st = this.rows(
          `SELECT statement, replaced_key FROM statements WHERE address = ?
           ORDER BY idx`,
          a.address,
        );
        yield encodeRecord({
          kind: 1,
          address: a.address as string,
          identityKey: bytes(a.identity_key),
          recoveryKey: bytes(a.recovery_key),
          endorsement: bytes(a.endorsement),
          statements: st.map(s => bytes(s.statement)),
          replacedKeys: st.map(s => bytes(s.replaced_key)),
          links: this.links(a.address as string),
        });
        key = a.address;
      }
    }
    key = '';
    for (;;) {
      const page = this.rows(
        'SELECT address FROM destroyed WHERE address > ? ORDER BY address LIMIT 256',
        key,
      );
      if (page.length === 0) break;
      for (const d of page) {
        yield encodeRecord({kind: 2, address: d.address as string});
        key = d.address;
      }
    }
    key = new ArrayBuffer(0);
    for (;;) {
      const page = this.rows(
        'SELECT mail_id, envelope FROM envelopes WHERE mail_id > ? ORDER BY mail_id LIMIT 8',
        key,
      );
      if (page.length === 0) break;
      for (const e of page) {
        yield encodeRecord({kind: 3, envelope: bytes(e.envelope)});
        key = e.mail_id;
      }
    }
    let pos: SqlStorageValue[] = ['', 0, 0];
    for (;;) {
      const page = this.rows(
        `SELECT * FROM entries WHERE (address, folder, seq) > (?, ?, ?)
         ORDER BY address, folder, seq LIMIT 256`,
        ...pos,
      );
      if (page.length === 0) break;
      for (const e of page) {
        yield encodeRecord({
          kind: 4,
          address: e.address as string,
          folder: e.folder as 1 | 2,
          mailId: bytes(e.mail_id),
          receivedAt: BigInt(e.received_at as number),
        });
        pos = [e.address, e.folder, e.seq];
      }
    }
    pos = ['', ''];
    for (;;) {
      const page = this.rows(
        `SELECT * FROM blocks WHERE (address, target) > (?, ?)
         ORDER BY address, target LIMIT 256`,
        ...pos,
      );
      if (page.length === 0) break;
      for (const b of page) {
        yield encodeRecord({
          kind: 5,
          address: b.address as string,
          target: b.target as string,
        });
        pos = [b.address, b.target];
      }
    }
    key = new ArrayBuffer(0);
    for (;;) {
      const page = this.rows(
        'SELECT * FROM burns WHERE mail_id > ? ORDER BY mail_id LIMIT 256',
        key,
      );
      if (page.length === 0) break;
      for (const b of page) {
        yield encodeRecord({
          kind: 6,
          mailId: bytes(b.mail_id),
          sender: b.sender as string,
          recipient: b.recipient as string,
          createdAt: BigInt(b.created_at as number),
          burnedAt: BigInt(b.burned_at as number),
          relay: b.relay as 0 | 1 | 2,
          statement: b.statement === null ? null : bytes(b.statement),
        });
        key = b.mail_id;
      }
    }
  }

  private async *exportChunks(): AsyncGenerator<Uint8Array> {
    const digest = new crypto.DigestStream('SHA-256');
    const hash = digest.getWriter();
    const header = encodeHeader(this.cfg.host, BigInt(now()));
    await hash.write(header);
    yield header;
    let count = 0n;
    let parts: Uint8Array[] = [];
    let size = 0;
    for (const rec of this.exportRecords()) {
      count++;
      await hash.write(rec);
      parts.push(rec);
      size += rec.length;
      if (size >= 1 << 18) {
        yield concatParts(parts);
        parts = [];
        size = 0;
      }
    }
    await hash.close();
    parts.push(
      encodeRecord({
        kind: 7,
        records: count,
        hash: new Uint8Array(await digest.digest),
      }),
    );
    yield concatParts(parts);
  }

  /** SPEC.md §16.3. */
  async importData(
    stream: ReadableStream<Uint8Array>,
  ): Promise<{ok: number} | {rejected: string}> {
    if (this.importing || this.exporting > 0) {
      return {rejected: 'another export or import is running'};
    }
    const empty = DATA_TABLES.every(
      t => !this.row(`SELECT 1 FROM ${t} LIMIT 1`),
    );
    if (!empty) return {rejected: 'the instance is not empty'};
    this.importing = true;
    this.setMeta('importing', '1');
    try {
      const n = await this.importRecords(stream);
      this.ctx.storage.transactionSync(() => {
        this.newEpoch();
        this.sql.exec("DELETE FROM meta WHERE key = 'importing'");
      });
      return {ok: n};
    } catch (e) {
      this.ctx.storage.transactionSync(() => this.wipe());
      if (e instanceof ImportError) return {rejected: e.message};
      return {rejected: `the export does not decode (${String(e)})`};
    } finally {
      this.importing = false;
    }
  }

  private async importRecords(stream: ReadableStream<Uint8Array>) {
    const reader = stream.getReader();
    const parser = new ExportParser();
    const digest = new crypto.DigestStream('SHA-256');
    const hash = digest.getWriter();
    let header = false;
    let lastKind = 0;
    let count = 0n;
    let end = false;
    for (;;) {
      const {value, done} = await reader.read();
      if (value) parser.push(value);
      if (!header) {
        const h = parser.header();
        if (h !== null) {
          if (h.host !== this.cfg.host) {
            throw new ImportError('the export is for another host');
          }
          await hash.write(h.raw);
          header = true;
        }
      }
      for (
        let next = header ? parser.next() : null;
        next;
        next = parser.next()
      ) {
        const {record, raw} = next;
        if (end) throw new ImportError('bytes after the end record');
        if (record.kind < lastKind)
          throw new ImportError('records out of order');
        lastKind = record.kind;
        if (record.kind === 7) {
          await hash.close();
          const h = new Uint8Array(await digest.digest);
          if (record.records !== count || !equal(record.hash, h)) {
            throw new ImportError('the end record does not match');
          }
          end = true;
          continue;
        }
        await hash.write(raw);
        count++;
        await this.importRecord(record);
      }
      if (done) break;
    }
    if (!end || parser.pending > 0)
      throw new ImportError('the export is cut short');
    const orphan = this.row(
      `SELECT 1 FROM envelopes v
       WHERE NOT EXISTS (SELECT 1 FROM entries e WHERE e.mail_id = v.mail_id)`,
    );
    if (orphan) throw new ImportError('an envelope without an entry');
    return Number(count);
  }

  private local(address: string): void {
    if (hostOf(address) !== this.cfg.host) {
      throw new ImportError('an address of another host');
    }
  }

  private known(address: string): boolean {
    return !!this.row('SELECT 1 FROM accounts WHERE address = ?', address);
  }

  private async importRecord(rec: DecodedRecord): Promise<void> {
    switch (rec.kind) {
      case 1:
        this.local(rec.address);
        if (this.known(rec.address) || this.isDestroyed(rec.address)) {
          throw new ImportError('an address appears twice');
        }
        if (
          !(await verifyEndorsement(rec.endorsementObj, rec.identityKey)) ||
          rec.endorsementObj.notAfter - rec.endorsementObj.notBefore >
            MAX_VALIDITY
        ) {
          throw new ImportError('an endorsement does not verify');
        }
        await checkChain(rec);
        await checkLinks(rec);
        this.ctx.storage.transactionSync(() => {
          this.sql.exec(
            `INSERT INTO accounts (address, identity_key, recovery_key,
               endorsement, not_before) VALUES (?, ?, ?, ?, ?)`,
            rec.address,
            blob(rec.identityKey),
            blob(rec.recoveryKey),
            blob(rec.endorsement),
            u64(rec.endorsementObj.notBefore),
          );
          rec.statements.forEach((s, i) =>
            this.sql.exec(
              `INSERT INTO statements (address, idx, statement, replaced_key)
               VALUES (?, ?, ?, ?)`,
              rec.address,
              i,
              blob(s),
              blob(rec.replacedKeys[i]),
            ),
          );
          this.insertLinks(rec.address, rec.links);
        });
        return;
      case 2:
        this.local(rec.address);
        if (this.known(rec.address) || this.isDestroyed(rec.address)) {
          throw new ImportError('an address appears twice');
        }
        this.sql.exec(
          'INSERT INTO destroyed (address) VALUES (?)',
          rec.address,
        );
        return;
      case 3: {
        const hashed = await hashEnvelope(rec.envelope);
        if (this.holds(hashed.mailId))
          throw new ImportError('an envelope appears twice');
        safe(rec.envelopeObj.createdAt);
        this.store(checkEnvelope(hashed).mail, []);
        return;
      }
      case 4:
        this.importEntry(rec);
        return;
      case 5:
        this.local(rec.address);
        if (!this.known(rec.address)) {
          throw new ImportError('a block of an unknown account');
        }
        if (!isAddress(rec.target) && !isHost(rec.target)) {
          throw new ImportError('a block target is not canonical');
        }
        if (
          this.row(
            'SELECT 1 FROM blocks WHERE address = ? AND target = ?',
            rec.address,
            rec.target,
          )
        ) {
          throw new ImportError('a block appears twice');
        }
        this.sql.exec(
          'INSERT INTO blocks (address, target) VALUES (?, ?)',
          rec.address,
          rec.target,
        );
        return;
      case 6: {
        const host = this.cfg.host;
        if (hostOf(rec.sender) !== host && hostOf(rec.recipient) !== host) {
          throw new ImportError('a burn record of two other hosts');
        }
        if (this.isBurned(rec.mailId) || this.holds(rec.mailId)) {
          throw new ImportError('a burn record repeats a Mail ID');
        }
        const s = rec.statementObj;
        if ((s === null) !== (rec.relay === 0)) {
          throw new ImportError('a burn record statement does not match relay');
        }
        if (
          s &&
          (!equal(s.mailId, rec.mailId) ||
            (s.actor !== rec.sender && s.actor !== rec.recipient))
        ) {
          throw new ImportError('a burn statement does not match its record');
        }
        this.sql.exec(
          `INSERT INTO burns (mail_id, sender, recipient, created_at, burned_at,
             relay, statement) VALUES (?, ?, ?, ?, ?, ?, ?)`,
          blob(rec.mailId),
          rec.sender,
          rec.recipient,
          safe(rec.createdAt),
          safe(rec.burnedAt),
          rec.relay,
          rec.statement === null ? null : blob(rec.statement),
        );
        return;
      }
    }
  }

  private importEntry(rec: Extract<DecodedRecord, {kind: 4}>): void {
    this.local(rec.address);
    if (!this.known(rec.address)) {
      throw new ImportError('an entry of an unknown account');
    }
    const env = this.row(
      'SELECT sender, recipient, length(envelope) AS size FROM envelopes WHERE mail_id = ?',
      blob(rec.mailId),
    );
    if (!env) throw new ImportError('an entry before its envelope');
    const party = rec.folder === INBOX ? env.recipient : env.sender;
    if (party !== rec.address) {
      throw new ImportError('an entry in a folder of another party');
    }
    const receivedAt = safe(rec.receivedAt);
    const same = this.rows(
      'SELECT folder, received_at FROM entries WHERE address = ? AND mail_id = ?',
      rec.address,
      blob(rec.mailId),
    );
    for (const s of same) {
      if (s.folder === rec.folder)
        throw new ImportError('an entry appears twice');
      if (s.received_at !== receivedAt) {
        throw new ImportError('a mail to oneself with two received_at');
      }
    }
    this.sql.exec(
      `INSERT INTO entries (address, folder, seq, mail_id, received_at)
       VALUES (?, ?, ?, ?, ?)`,
      rec.address,
      rec.folder,
      this.nextSeq(rec.address),
      blob(rec.mailId),
      receivedAt,
    );
    if (rec.folder === INBOX) {
      this.countInbox(rec.address, env.sender as string, env.size as number);
    }
  }
}

function concatParts(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0];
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

/** SPEC.md §16.3 check 3. */
export async function checkChain(rec: Extract<DecodedRecord, {kind: 1}>) {
  const st = rec.statementObjs;
  const bad = (what: string) => new ImportError(`an account ${what}`);
  if (st.length > 64) throw bad('has more than 64 statements');
  if (rec.replacedKeys.length !== st.length) {
    throw bad('has one replaced key per statement');
  }
  const fps = new Set<string>();
  const keys = new Set<string>([toHex(rec.identityKey)]);
  for (const k of rec.replacedKeys) keys.add(toHex(k));
  if (keys.size !== rec.replacedKeys.length + 1) {
    throw bad('repeats an identity key');
  }
  const newKeys = new Set<string>();
  for (let i = 0; i < st.length; i++) {
    const s = st[i];
    if (s.address !== rec.address)
      throw bad('has a statement of another address');
    if (i === 0) fps.add(toHex(s.oldFingerprint));
    else {
      const prev = st[i - 1];
      const fp = await fingerprint(prev.newIdentityKey, prev.newRecoveryKey);
      if (!equal(s.oldFingerprint, fp)) throw bad('has a broken chain');
      if (!(await verifyReplacement(s, prev.newRecoveryKey))) {
        throw bad('has a statement that does not verify');
      }
      if (!equal(rec.replacedKeys[i], prev.newIdentityKey)) {
        throw bad('has a replaced key that is not in its chain');
      }
    }
    fps.add(toHex(await fingerprint(s.newIdentityKey, s.newRecoveryKey)));
    newKeys.add(toHex(s.newIdentityKey));
  }
  if (fps.size !== st.length + (st.length > 0 ? 1 : 0)) {
    throw bad('repeats a fingerprint');
  }
  if (newKeys.size !== st.length) throw bad('repeats a new identity key');
  const last = st[st.length - 1];
  if (
    last &&
    (!equal(last.newIdentityKey, rec.identityKey) ||
      !equal(last.newRecoveryKey, rec.recoveryKey))
  ) {
    throw bad('chain does not end at its identity');
  }
}

/** SPEC.md §16.3 check 3 and §9.5.12. */
export async function checkLinks(rec: Extract<DecodedRecord, {kind: 1}>) {
  if (rec.links.length > MAX_LINKS) {
    throw new ImportError('an account has more than 4 links');
  }
  const known = accountFingerprints(
    await fingerprint(rec.identityKey, rec.recoveryKey),
    rec.statementObjs,
  );
  for (const l of rec.links) {
    const reason = await checkLinkToStore(rec.address, l, known);
    if (reason !== null) {
      throw new ImportError(`an account has a link that fails (${reason})`);
    }
  }
}
