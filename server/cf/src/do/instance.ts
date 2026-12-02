// SPEC.md §7, §9.5, §10, §11, §16.3, DECISIONS.md D34.

import {DurableObject} from 'cloudflare:workers';

import {InviteConfig, WorkerEnv} from '../config';
import {randomBytes} from '../crypto';
import {ShyakeErrorCode} from '../errors';
import {parseCanonicalAddress} from '../object/address';
import {bytesEqual, DecodeError, decodeHex, encodeHex} from '../object/bytes';
import {
  decodeAndVerifyInstanceExport,
  encodeInstanceExport,
  ExportAccount,
  ExportBlock,
  ExportBurn,
  ExportEnvelope,
  ExportMailboxEntry,
} from '../object/export';

const BURN_RETRY_RETENTION_SEC = 7 * 86400;
const MAX_REPLACEMENTS = 64;

/** Discriminated RPC result preserving SPEC.md §9.2 error codes across DO RPC. */
export type DoResult<T> =
  | {readonly ok: true; readonly value: T}
  | {
      readonly ok: false;
      readonly code: ShyakeErrorCode;
      readonly message: string;
    };

/** Account authentication lookup result. */
export type AccountAuthResult =
  | {
      readonly status: 'active';
      readonly identityKey: Uint8Array;
      readonly recoveryKey: Uint8Array;
      readonly fingerprint: Uint8Array;
    }
  | {readonly status: 'destroyed'}
  | {readonly status: 'not_found'};

/** Public account identity lookup result (§9.5.2). */
export type AccountPublicResult =
  | {
      readonly status: 'active';
      readonly identityKey: Uint8Array;
      readonly recoveryKey: Uint8Array;
      readonly endorsement: Uint8Array;
      readonly replacements: Uint8Array[];
    }
  | {readonly status: 'destroyed'}
  | {readonly status: 'not_found'};

/** Single mailbox listing entry (§9.5.8). */
export interface MailListEntry {
  readonly mail_id: string;
  readonly sender: string;
  readonly recipient: string;
  readonly created_at: number;
  readonly received_at: number;
  readonly size: number;
}

/** Mailbox listing result (§9.5.8). */
export interface MailListResult {
  readonly entries: MailListEntry[];
  readonly cursor: string;
}

/** Local burn result (§11.1). */
export type BurnLocalResult =
  | {readonly relay: 'none'}
  | {readonly relay: 'done'}
  | {readonly relay: 'pending'; readonly targetHost: string};

/** Export/import admin operation result. */
export type AdminExportResult =
  | {readonly ok: true; readonly data: Uint8Array}
  | {readonly ok: false; readonly status: number; readonly message: string};

/** Admin import result. */
export type AdminImportResult =
  | {readonly ok: true}
  | {readonly ok: false; readonly status: number; readonly message: string};

function toU8(v: unknown): Uint8Array {
  if (v instanceof Uint8Array) {
    return v;
  }
  if (v instanceof ArrayBuffer) {
    return new Uint8Array(v);
  }
  throw new Error('expected BLOB value');
}

function toBlob(b: Uint8Array): Uint8Array {
  if (b.byteOffset === 0 && b.byteLength === b.buffer.byteLength) {
    return b;
  }
  return b.slice();
}

function parseCursor(cursor: string): {epoch: string; seq: number} | null {
  const dot = cursor.indexOf('.');
  if (dot <= 0 || cursor.indexOf('.', dot + 1) !== -1) {
    return null;
  }
  const epoch = cursor.slice(0, dot);
  const seqStr = cursor.slice(dot + 1);
  if (epoch.length !== 32 || seqStr.length === 0 || seqStr.length > 16) {
    return null;
  }
  if (seqStr.length > 1 && seqStr.charCodeAt(0) === 0x30) {
    return null;
  }
  for (let i = 0; i < seqStr.length; i++) {
    const c = seqStr.charCodeAt(i);
    if (c < 0x30 || c > 0x39) {
      return null;
    }
  }
  const seq = Number(seqStr);
  if (!Number.isSafeInteger(seq) || seq < 0) {
    return null;
  }
  return {epoch, seq};
}

function err<T>(code: ShyakeErrorCode, message: string): DoResult<T> {
  return {ok: false, code, message};
}

/**
 * Single SQLite-backed Durable Object holding all state and long-poll waiters
 * for one Shyake instance (DECISIONS.md D34).
 */
export class ShyakeInstance extends DurableObject<WorkerEnv> {
  private readonly sql: SqlStorage;
  private readonly waiters = new Map<string, Set<() => void>>();

  constructor(ctx: DurableObjectState, env: WorkerEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.initSchema();
  }

  private initSchema(): void {
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS accounts (
          address TEXT PRIMARY KEY,
          identity_key BLOB NOT NULL,
          recovery_key BLOB NOT NULL,
          fingerprint BLOB NOT NULL,
          endorsement BLOB NOT NULL,
          endorsement_not_before TEXT NOT NULL,
          inbox_epoch TEXT NOT NULL,
          sent_epoch TEXT NOT NULL,
          inbox_seq INTEGER NOT NULL DEFAULT 0,
          sent_seq INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS destroyed_addresses (
          address TEXT PRIMARY KEY
        );
        CREATE TABLE IF NOT EXISTS replacements (
          address TEXT NOT NULL,
          seq INTEGER NOT NULL,
          statement BLOB NOT NULL,
          replaced_key BLOB NOT NULL,
          PRIMARY KEY (address, seq)
        );
        CREATE TABLE IF NOT EXISTS envelopes (
          mail_id TEXT PRIMARY KEY,
          sender TEXT NOT NULL,
          recipient TEXT NOT NULL,
          created_at TEXT NOT NULL,
          size INTEGER NOT NULL,
          data BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mailbox_entries (
          address TEXT NOT NULL,
          folder INTEGER NOT NULL,
          seq INTEGER NOT NULL,
          mail_id TEXT NOT NULL,
          received_at TEXT NOT NULL,
          PRIMARY KEY (address, folder, seq),
          UNIQUE (address, folder, mail_id)
        );
        CREATE INDEX IF NOT EXISTS idx_mailbox_mail_id
          ON mailbox_entries(mail_id);
        CREATE INDEX IF NOT EXISTS idx_mailbox_addr_mail
          ON mailbox_entries(address, mail_id);
        CREATE TABLE IF NOT EXISTS blocks (
          address TEXT NOT NULL,
          target TEXT NOT NULL,
          PRIMARY KEY (address, target)
        );
        CREATE TABLE IF NOT EXISTS burns (
          mail_id TEXT PRIMARY KEY,
          sender TEXT NOT NULL,
          recipient TEXT NOT NULL,
          created_at TEXT NOT NULL,
          burned_at TEXT NOT NULL,
          relay INTEGER NOT NULL,
          statement BLOB
        );
        CREATE TABLE IF NOT EXISTS invite_uses (
          code TEXT NOT NULL,
          address TEXT NOT NULL,
          PRIMARY KEY (code, address)
        );
      `);
    });
  }

  private waiterKey(address: string, folder: 1 | 2): string {
    return `${address}\0${folder}`;
  }

  private addWaiter(address: string, folder: 1 | 2, cb: () => void): void {
    const key = this.waiterKey(address, folder);
    let set = this.waiters.get(key);
    if (!set) {
      set = new Set();
      this.waiters.set(key, set);
    }
    set.add(cb);
  }

  private removeWaiter(address: string, folder: 1 | 2, cb: () => void): void {
    const key = this.waiterKey(address, folder);
    const set = this.waiters.get(key);
    if (!set) {
      return;
    }
    set.delete(cb);
    if (set.size === 0) {
      this.waiters.delete(key);
    }
  }

  private notifyWaiters(address: string, folder: 1 | 2): void {
    const key = this.waiterKey(address, folder);
    const set = this.waiters.get(key);
    if (!set) {
      return;
    }
    this.waiters.delete(key);
    for (const cb of set) {
      cb();
    }
  }

  private getMailboxBytes(address: string): number {
    const row = this.sql
      .exec(
        `SELECT COALESCE(SUM(e.size), 0) AS total
         FROM (SELECT DISTINCT mail_id FROM mailbox_entries WHERE address = ?) m
         JOIN envelopes e ON e.mail_id = m.mail_id`,
        address,
      )
      .one();
    return Number(row['total'] ?? 0);
  }

  private isDestroyed(address: string): boolean {
    const rows = this.sql
      .exec('SELECT 1 FROM destroyed_addresses WHERE address = ?', address)
      .toArray();
    return rows.length > 0;
  }

  private isBlocked(
    recipient: string,
    sender: string,
    senderHost: string,
  ): boolean {
    const rows = this.sql
      .exec(
        'SELECT 1 FROM blocks WHERE address = ? AND (target = ? OR target = ?)',
        recipient,
        sender,
        senderHost,
      )
      .toArray();
    return rows.length > 0;
  }

  private isBurned(mailIdHex: string): boolean {
    const rows = this.sql
      .exec('SELECT 1 FROM burns WHERE mail_id = ?', mailIdHex)
      .toArray();
    return rows.length > 0;
  }

  private pruneExpiredBurns(nowSec: number): void {
    const rows = this.sql
      .exec('SELECT mail_id, created_at, burned_at FROM burns')
      .toArray();
    const nowBig = BigInt(nowSec);
    for (const row of rows) {
      const createdAt = BigInt(String(row['created_at']));
      const burnedAt = BigInt(String(row['burned_at']));
      if (
        nowBig > createdAt + 300n &&
        nowBig > burnedAt + BigInt(BURN_RETRY_RETENTION_SEC)
      ) {
        this.sql.exec('DELETE FROM burns WHERE mail_id = ?', row['mail_id']);
      }
    }
  }

  private isDatabaseEmpty(): boolean {
    const tables = [
      'accounts',
      'destroyed_addresses',
      'replacements',
      'envelopes',
      'mailbox_entries',
      'blocks',
      'burns',
    ];
    for (const t of tables) {
      const row = this.sql.exec(`SELECT COUNT(*) AS c FROM ${t}`).one();
      if (Number(row['c']) > 0) {
        return false;
      }
    }
    return true;
  }

  /** Looks up keys needed to verify a signed request (§9.3). */
  getAccountAuth(address: string): AccountAuthResult {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return {status: 'destroyed'};
      }
      const rows = this.sql
        .exec(
          'SELECT identity_key, recovery_key, fingerprint FROM accounts WHERE address = ?',
          address,
        )
        .toArray();
      if (rows.length === 0) {
        return {status: 'not_found'};
      }
      const r = rows[0]!;
      return {
        status: 'active',
        identityKey: toU8(r['identity_key']),
        recoveryKey: toU8(r['recovery_key']),
        fingerprint: toU8(r['fingerprint']),
      };
    });
  }

  /** Looks up public identity data for GET accounts/<address> (§9.5.2). */
  getAccountPublic(address: string): AccountPublicResult {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return {status: 'destroyed'};
      }
      const rows = this.sql
        .exec(
          'SELECT identity_key, recovery_key, endorsement FROM accounts WHERE address = ?',
          address,
        )
        .toArray();
      if (rows.length === 0) {
        return {status: 'not_found'};
      }
      const r = rows[0]!;
      const repRows = this.sql
        .exec(
          'SELECT statement FROM replacements WHERE address = ? ORDER BY seq ASC',
          address,
        )
        .toArray();
      return {
        status: 'active',
        identityKey: toU8(r['identity_key']),
        recoveryKey: toU8(r['recovery_key']),
        endorsement: toU8(r['endorsement']),
        replacements: repRows.map(x => toU8(x['statement'])),
      };
    });
  }

  /** Atomically registers an account checking policy, reservation, and invites (§9.5.3). */
  registerAccount(params: {
    address: string;
    identityKey: Uint8Array;
    recoveryKey: Uint8Array;
    fingerprint: Uint8Array;
    endorsement: Uint8Array;
    endorsementNotBefore: string;
    registration: 'open' | 'invite' | 'closed';
    isReservedLocal: boolean;
    inviteCode: string | null;
    inviteConfig: InviteConfig | null;
    nowSec: number;
  }): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      // §9.5.3 step 6: idempotent retry for the same identity fingerprint.
      const existing = this.sql
        .exec(
          'SELECT fingerprint FROM accounts WHERE address = ?',
          params.address,
        )
        .toArray();
      if (existing.length > 0) {
        if (bytesEqual(toU8(existing[0]!['fingerprint']), params.fingerprint)) {
          return {ok: true, value: {}};
        }
      }

      // §9.5.3 step 7.
      if (params.registration === 'closed') {
        return err('registration_closed', 'Registration is closed.');
      }

      // §9.5.3 step 8.
      if (
        existing.length > 0 ||
        this.isDestroyed(params.address) ||
        params.isReservedLocal
      ) {
        return err(
          'address_taken',
          'Address is already registered or reserved.',
        );
      }

      // §9.5.3 step 9.
      if (params.registration === 'invite') {
        if (params.inviteCode === null) {
          return err('invite_required', 'An invite code is required.');
        }
        if (params.inviteConfig === null) {
          return err('invite_invalid', 'Invite code is invalid.');
        }
        if (
          params.inviteConfig.expiresAt > 0 &&
          params.nowSec >= params.inviteConfig.expiresAt
        ) {
          return err('invite_invalid', 'Invite code has expired.');
        }
        const usedRow = this.sql
          .exec(
            'SELECT COUNT(*) AS c FROM invite_uses WHERE code = ?',
            params.inviteCode,
          )
          .one();
        if (Number(usedRow['c']) >= params.inviteConfig.maxUses) {
          return err('invite_invalid', 'Invite code has been exhausted.');
        }
        this.sql.exec(
          'INSERT INTO invite_uses (code, address) VALUES (?, ?)',
          params.inviteCode,
          params.address,
        );
      }

      const inboxEpoch = encodeHex(randomBytes(16));
      const sentEpoch = encodeHex(randomBytes(16));
      this.sql.exec(
        `INSERT INTO accounts (
          address, identity_key, recovery_key, fingerprint,
          endorsement, endorsement_not_before,
          inbox_epoch, sent_epoch, inbox_seq, sent_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
        params.address,
        toBlob(params.identityKey),
        toBlob(params.recoveryKey),
        toBlob(params.fingerprint),
        toBlob(params.endorsement),
        params.endorsementNotBefore,
        inboxEpoch,
        sentEpoch,
      );
      return {ok: true, value: {}};
    });
  }

  /**
   * Atomically updates an account's Key Endorsement only when not_before is
   * strictly greater than the stored endorsement's not_before (§7.2, §9.5.4).
   */
  updateEndorsement(params: {
    address: string;
    expectedIdentityKey: Uint8Array;
    endorsement: Uint8Array;
    notBefore: string;
  }): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const rows = this.sql
        .exec(
          'SELECT identity_key, endorsement_not_before FROM accounts WHERE address = ?',
          params.address,
        )
        .toArray();
      if (rows.length === 0) {
        return err('auth_failed', 'Authentication failed.');
      }
      const row = rows[0]!;
      if (!bytesEqual(toU8(row['identity_key']), params.expectedIdentityKey)) {
        return err('auth_failed', 'Authentication failed.');
      }
      const storedNotBefore = BigInt(String(row['endorsement_not_before']));
      const nextNotBefore = BigInt(params.notBefore);
      if (nextNotBefore > storedNotBefore) {
        this.sql.exec(
          `UPDATE accounts
           SET endorsement = ?, endorsement_not_before = ?
           WHERE address = ?`,
          toBlob(params.endorsement),
          params.notBefore,
          params.address,
        );
      }
      return {ok: true, value: {}};
    });
  }

  /** Atomically applies an Identity Replacement Statement (§7.5, §9.5.5). */
  replaceIdentity(params: {
    address: string;
    expectedRecoveryKey: Uint8Array;
    oldFingerprint: Uint8Array;
    newIdentityKey: Uint8Array;
    newRecoveryKey: Uint8Array;
    newFingerprint: Uint8Array;
    statement: Uint8Array;
    endorsement: Uint8Array;
    endorsementNotBefore: string;
  }): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const rows = this.sql
        .exec(
          'SELECT identity_key, recovery_key, fingerprint FROM accounts WHERE address = ?',
          params.address,
        )
        .toArray();
      if (rows.length === 0) {
        return err('auth_failed', 'Authentication failed.');
      }
      const acc = rows[0]!;
      const curId = toU8(acc['identity_key']);
      const curRec = toU8(acc['recovery_key']);
      const curFp = toU8(acc['fingerprint']);

      if (!bytesEqual(curRec, params.expectedRecoveryKey)) {
        return err('auth_failed', 'Authentication failed.');
      }
      if (!bytesEqual(curFp, params.oldFingerprint)) {
        return err(
          'malformed_object',
          'Statement old_fingerprint does not match.',
        );
      }

      const prevRows = this.sql
        .exec(
          'SELECT replaced_key FROM replacements WHERE address = ? ORDER BY seq ASC',
          params.address,
        )
        .toArray();
      if (prevRows.length >= MAX_REPLACEMENTS) {
        return err(
          'bad_request',
          'Maximum of 64 identity replacements reached.',
        );
      }

      // SPEC.md §9.5.5, D30: an identity key is never used again once replaced.
      if (bytesEqual(params.newIdentityKey, curId)) {
        return err('malformed_object', 'New identity key repeats current key.');
      }
      for (const pr of prevRows) {
        if (bytesEqual(params.newIdentityKey, toU8(pr['replaced_key']))) {
          return err(
            'malformed_object',
            'New identity key was previously replaced.',
          );
        }
      }

      this.sql.exec(
        `INSERT INTO replacements (address, seq, statement, replaced_key)
         VALUES (?, ?, ?, ?)`,
        params.address,
        prevRows.length,
        toBlob(params.statement),
        toBlob(curId),
      );
      this.sql.exec(
        `UPDATE accounts
         SET identity_key = ?, recovery_key = ?, fingerprint = ?,
             endorsement = ?, endorsement_not_before = ?
         WHERE address = ?`,
        toBlob(params.newIdentityKey),
        toBlob(params.newRecoveryKey),
        toBlob(params.newFingerprint),
        toBlob(params.endorsement),
        params.endorsementNotBefore,
        params.address,
      );
      return {ok: true, value: {}};
    });
  }

  /** Atomically destroys an account and reserves its address forever (§7.6, §9.5.6). */
  destroyAccount(params: {
    address: string;
    expectedRecoveryKey: Uint8Array;
  }): DoResult<Record<string, never>> {
    const res = this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.address)) {
        return err<Record<string, never>>(
          'account_destroyed',
          'Account was destroyed.',
        );
      }
      const rows = this.sql
        .exec(
          'SELECT recovery_key FROM accounts WHERE address = ?',
          params.address,
        )
        .toArray();
      if (rows.length === 0) {
        return err<Record<string, never>>(
          'auth_failed',
          'Authentication failed.',
        );
      }
      if (
        !bytesEqual(toU8(rows[0]!['recovery_key']), params.expectedRecoveryKey)
      ) {
        return err<Record<string, never>>(
          'auth_failed',
          'Authentication failed.',
        );
      }

      const mailRows = this.sql
        .exec(
          'SELECT DISTINCT mail_id FROM mailbox_entries WHERE address = ?',
          params.address,
        )
        .toArray();

      this.sql.exec('DELETE FROM blocks WHERE address = ?', params.address);
      this.sql.exec(
        'DELETE FROM replacements WHERE address = ?',
        params.address,
      );
      this.sql.exec(
        'DELETE FROM mailbox_entries WHERE address = ?',
        params.address,
      );
      this.sql.exec('DELETE FROM accounts WHERE address = ?', params.address);
      this.sql.exec(
        'INSERT INTO destroyed_addresses (address) VALUES (?)',
        params.address,
      );

      for (const mr of mailRows) {
        const mid = String(mr['mail_id']);
        const ref = this.sql
          .exec('SELECT 1 FROM mailbox_entries WHERE mail_id = ? LIMIT 1', mid)
          .toArray();
        if (ref.length === 0) {
          this.sql.exec('DELETE FROM envelopes WHERE mail_id = ?', mid);
        }
      }
      return {ok: true as const, value: {}};
    });

    if (res.ok) {
      this.notifyWaiters(params.address, 1);
      this.notifyWaiters(params.address, 2);
    }
    return res;
  }

  /** Atomically delivers a local mail, re-checking burns, blocks, and quota (§10.2). */
  deliverLocal(params: {
    mailIdHex: string;
    sender: string;
    senderHost: string;
    recipient: string;
    createdAt: string;
    envelopeBytes: Uint8Array;
    expectedSenderIdentityKey: Uint8Array;
    maxMailboxBytes: number;
    nowSec: number;
  }): DoResult<{alreadyHeld: boolean}> {
    const res = this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.sender)) {
        return err<{alreadyHeld: boolean}>(
          'account_destroyed',
          'Account was destroyed.',
        );
      }
      const senderRows = this.sql
        .exec(
          'SELECT identity_key, sent_seq FROM accounts WHERE address = ?',
          params.sender,
        )
        .toArray();
      if (
        senderRows.length === 0 ||
        !bytesEqual(
          toU8(senderRows[0]!['identity_key']),
          params.expectedSenderIdentityKey,
        )
      ) {
        return err<{alreadyHeld: boolean}>(
          'auth_failed',
          'Authentication failed.',
        );
      }

      this.pruneExpiredBurns(params.nowSec);
      if (this.isBurned(params.mailIdHex)) {
        return err<{alreadyHeld: boolean}>('burned', 'Mail was burned.');
      }

      const envExists = this.sql
        .exec('SELECT 1 FROM envelopes WHERE mail_id = ?', params.mailIdHex)
        .toArray();
      if (envExists.length > 0) {
        return {ok: true as const, value: {alreadyHeld: true}};
      }

      if (this.isDestroyed(params.recipient)) {
        return err<{alreadyHeld: boolean}>(
          'account_destroyed',
          'Recipient account was destroyed.',
        );
      }
      const recipRows = this.sql
        .exec(
          'SELECT inbox_seq FROM accounts WHERE address = ?',
          params.recipient,
        )
        .toArray();
      if (recipRows.length === 0) {
        return err<{alreadyHeld: boolean}>(
          'account_not_found',
          'Recipient account does not exist.',
        );
      }

      if (this.isBlocked(params.recipient, params.sender, params.senderHost)) {
        return err<{alreadyHeld: boolean}>(
          'blocked',
          'The recipient has blocked this sender.',
        );
      }

      const usedBytes = this.getMailboxBytes(params.recipient);
      if (
        usedBytes + params.envelopeBytes.byteLength >
        params.maxMailboxBytes
      ) {
        return err<{alreadyHeld: boolean}>(
          'mailbox_full',
          'Recipient mailbox is full.',
        );
      }

      const receivedAt = String(params.nowSec);
      this.sql.exec(
        `INSERT INTO envelopes (mail_id, sender, recipient, created_at, size, data)
         VALUES (?, ?, ?, ?, ?, ?)`,
        params.mailIdHex,
        params.sender,
        params.recipient,
        params.createdAt,
        params.envelopeBytes.byteLength,
        toBlob(params.envelopeBytes),
      );

      const nextSentSeq = Number(senderRows[0]!['sent_seq']) + 1;
      this.sql.exec(
        'UPDATE accounts SET sent_seq = ? WHERE address = ?',
        nextSentSeq,
        params.sender,
      );
      this.sql.exec(
        `INSERT INTO mailbox_entries (address, folder, seq, mail_id, received_at)
         VALUES (?, 2, ?, ?, ?)`,
        params.sender,
        nextSentSeq,
        params.mailIdHex,
        receivedAt,
      );

      const nextInboxSeq = Number(recipRows[0]!['inbox_seq']) + 1;
      this.sql.exec(
        'UPDATE accounts SET inbox_seq = ? WHERE address = ?',
        nextInboxSeq,
        params.recipient,
      );
      this.sql.exec(
        `INSERT INTO mailbox_entries (address, folder, seq, mail_id, received_at)
         VALUES (?, 1, ?, ?, ?)`,
        params.recipient,
        nextInboxSeq,
        params.mailIdHex,
        receivedAt,
      );

      return {ok: true as const, value: {alreadyHeld: false}};
    });

    if (res.ok && !res.value.alreadyHeld) {
      this.notifyWaiters(params.sender, 2);
      this.notifyWaiters(params.recipient, 1);
    }
    return res;
  }

  /** Pre-checks burns and existing storage before relaying outbound (§10.1, §10.3). */
  preCheckRemoteSubmit(params: {
    mailIdHex: string;
    nowSec: number;
  }): DoResult<{alreadyHeld: boolean}> {
    return this.ctx.storage.transactionSync(() => {
      this.pruneExpiredBurns(params.nowSec);
      if (this.isBurned(params.mailIdHex)) {
        return err('burned', 'Mail was burned.');
      }
      const envExists = this.sql
        .exec('SELECT 1 FROM envelopes WHERE mail_id = ?', params.mailIdHex)
        .toArray();
      return {ok: true, value: {alreadyHeld: envExists.length > 0}};
    });
  }

  /** Stores the sent entry after a successful outbound relay (§10.3 step 3). */
  commitRemoteSent(params: {
    mailIdHex: string;
    sender: string;
    recipient: string;
    createdAt: string;
    envelopeBytes: Uint8Array;
    nowSec: number;
  }): DoResult<{alreadyHeld: boolean}> {
    const res = this.ctx.storage.transactionSync(() => {
      if (this.isBurned(params.mailIdHex)) {
        return err<{alreadyHeld: boolean}>('burned', 'Mail was burned.');
      }
      const envExists = this.sql
        .exec('SELECT 1 FROM envelopes WHERE mail_id = ?', params.mailIdHex)
        .toArray();
      if (envExists.length > 0) {
        return {ok: true as const, value: {alreadyHeld: true}};
      }
      if (this.isDestroyed(params.sender)) {
        return err<{alreadyHeld: boolean}>(
          'account_destroyed',
          'Account was destroyed.',
        );
      }
      const senderRows = this.sql
        .exec('SELECT sent_seq FROM accounts WHERE address = ?', params.sender)
        .toArray();
      if (senderRows.length === 0) {
        return err<{alreadyHeld: boolean}>(
          'auth_failed',
          'Authentication failed.',
        );
      }

      const receivedAt = String(params.nowSec);
      this.sql.exec(
        `INSERT INTO envelopes (mail_id, sender, recipient, created_at, size, data)
         VALUES (?, ?, ?, ?, ?, ?)`,
        params.mailIdHex,
        params.sender,
        params.recipient,
        params.createdAt,
        params.envelopeBytes.byteLength,
        toBlob(params.envelopeBytes),
      );
      const nextSentSeq = Number(senderRows[0]!['sent_seq']) + 1;
      this.sql.exec(
        'UPDATE accounts SET sent_seq = ? WHERE address = ?',
        nextSentSeq,
        params.sender,
      );
      this.sql.exec(
        `INSERT INTO mailbox_entries (address, folder, seq, mail_id, received_at)
         VALUES (?, 2, ?, ?, ?)`,
        params.sender,
        nextSentSeq,
        params.mailIdHex,
        receivedAt,
      );
      return {ok: true as const, value: {alreadyHeld: false}};
    });

    if (res.ok && !res.value.alreadyHeld) {
      this.notifyWaiters(params.sender, 2);
    }
    return res;
  }

  /** Pre-checks recipient, burn, and block state for POST relay (§10.4 steps 4-7). */
  preCheckRelay(params: {
    mailIdHex: string;
    sender: string;
    senderHost: string;
    recipient: string;
    checkTimeFirst?: boolean;
    nowSec: number;
  }): DoResult<{recipientStatus: 'ok'}> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.recipient)) {
        return err('account_destroyed', 'Recipient account was destroyed.');
      }
      const recip = this.sql
        .exec('SELECT 1 FROM accounts WHERE address = ?', params.recipient)
        .toArray();
      if (recip.length === 0) {
        return err('account_not_found', 'Recipient account does not exist.');
      }
      return {ok: true, value: {recipientStatus: 'ok'}};
    });
  }

  /** Checks burn and block state for POST relay after federation/time checks (§10.4 steps 6-7). */
  preCheckRelayBurnAndBlock(params: {
    mailIdHex: string;
    sender: string;
    senderHost: string;
    recipient: string;
    nowSec: number;
  }): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      this.pruneExpiredBurns(params.nowSec);
      if (this.isBurned(params.mailIdHex)) {
        return err('burned', 'Mail was burned.');
      }
      if (this.isBlocked(params.recipient, params.sender, params.senderHost)) {
        return err('blocked', 'The recipient has blocked this sender.');
      }
      return {ok: true, value: {}};
    });
  }

  /** Atomically stores a verified relayed envelope, re-checking all invariants (§10.4). */
  commitRelay(params: {
    mailIdHex: string;
    sender: string;
    senderHost: string;
    recipient: string;
    createdAt: string;
    envelopeBytes: Uint8Array;
    maxMailboxBytes: number;
    nowSec: number;
  }): DoResult<{inserted: boolean}> {
    const res = this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(params.recipient)) {
        return err<{inserted: boolean}>(
          'account_destroyed',
          'Recipient account was destroyed.',
        );
      }
      const recipRows = this.sql
        .exec(
          'SELECT inbox_seq FROM accounts WHERE address = ?',
          params.recipient,
        )
        .toArray();
      if (recipRows.length === 0) {
        return err<{inserted: boolean}>(
          'account_not_found',
          'Recipient account does not exist.',
        );
      }
      if (this.isBurned(params.mailIdHex)) {
        return err<{inserted: boolean}>('burned', 'Mail was burned.');
      }
      if (this.isBlocked(params.recipient, params.sender, params.senderHost)) {
        return err<{inserted: boolean}>(
          'blocked',
          'The recipient has blocked this sender.',
        );
      }

      const existing = this.sql
        .exec(
          'SELECT 1 FROM mailbox_entries WHERE address = ? AND folder = 1 AND mail_id = ?',
          params.recipient,
          params.mailIdHex,
        )
        .toArray();
      if (existing.length > 0) {
        return {ok: true as const, value: {inserted: false}};
      }

      const usedBytes = this.getMailboxBytes(params.recipient);
      if (
        usedBytes + params.envelopeBytes.byteLength >
        params.maxMailboxBytes
      ) {
        return err<{inserted: boolean}>(
          'mailbox_full',
          'Recipient mailbox is full.',
        );
      }

      const receivedAt = String(params.nowSec);
      this.sql.exec(
        `INSERT OR IGNORE INTO envelopes (mail_id, sender, recipient, created_at, size, data)
         VALUES (?, ?, ?, ?, ?, ?)`,
        params.mailIdHex,
        params.sender,
        params.recipient,
        params.createdAt,
        params.envelopeBytes.byteLength,
        toBlob(params.envelopeBytes),
      );
      const nextInboxSeq = Number(recipRows[0]!['inbox_seq']) + 1;
      this.sql.exec(
        'UPDATE accounts SET inbox_seq = ? WHERE address = ?',
        nextInboxSeq,
        params.recipient,
      );
      this.sql.exec(
        `INSERT INTO mailbox_entries (address, folder, seq, mail_id, received_at)
         VALUES (?, 1, ?, ?, ?)`,
        params.recipient,
        nextInboxSeq,
        params.mailIdHex,
        receivedAt,
      );
      return {ok: true as const, value: {inserted: true}};
    });

    if (res.ok && res.value.inserted) {
      this.notifyWaiters(params.recipient, 1);
    }
    return res;
  }

  private queryMailboxSync(
    address: string,
    folder: 1 | 2,
    after: string | null,
    limit: number,
  ): DoResult<MailListResult> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const accRows = this.sql
        .exec(
          'SELECT inbox_epoch, sent_epoch, inbox_seq, sent_seq FROM accounts WHERE address = ?',
          address,
        )
        .toArray();
      if (accRows.length === 0) {
        return err('auth_failed', 'Authentication failed.');
      }
      const acc = accRows[0]!;
      const epoch =
        folder === 1 ? String(acc['inbox_epoch']) : String(acc['sent_epoch']);
      const currentSeq =
        folder === 1 ? Number(acc['inbox_seq']) : Number(acc['sent_seq']);

      let afterSeq = 0;
      if (after !== null) {
        const parsed = parseCursor(after);
        if (
          parsed === null ||
          parsed.epoch !== epoch ||
          parsed.seq > currentSeq
        ) {
          return err('bad_request', 'Invalid cursor.');
        }
        afterSeq = parsed.seq;
      }

      const rows = this.sql
        .exec(
          `SELECT m.seq, m.mail_id, m.received_at, e.sender, e.recipient, e.created_at, e.size
           FROM mailbox_entries m
           JOIN envelopes e ON e.mail_id = m.mail_id
           WHERE m.address = ? AND m.folder = ? AND m.seq > ?
           ORDER BY m.seq ASC
           LIMIT ?`,
          address,
          folder,
          afterSeq,
          limit,
        )
        .toArray();

      const entries: MailListEntry[] = rows.map(r => ({
        mail_id: String(r['mail_id']),
        sender: String(r['sender']),
        recipient: String(r['recipient']),
        created_at: Number(BigInt(String(r['created_at']))),
        received_at: Number(BigInt(String(r['received_at']))),
        size: Number(r['size']),
      }));

      let cursor: string;
      if (entries.length > 0) {
        const lastSeq = Number(rows[rows.length - 1]!['seq']);
        cursor = `${epoch}.${lastSeq}`;
      } else if (after !== null) {
        cursor = after;
      } else {
        cursor = `${epoch}.${currentSeq}`;
      }

      return {ok: true, value: {entries, cursor}};
    });
  }

  /** Lists mailbox entries, optionally waiting up to waitSec for new mail (§9.5.8). */
  async listMail(params: {
    address: string;
    folder: 1 | 2;
    after: string | null;
    limit: number;
    waitSec: number;
    signal?: AbortSignal;
  }): Promise<DoResult<MailListResult>> {
    const deadlineMs = Date.now() + params.waitSec * 1000;
    for (;;) {
      const result = this.queryMailboxSync(
        params.address,
        params.folder,
        params.after,
        params.limit,
      );
      if (
        !result.ok ||
        result.value.entries.length > 0 ||
        params.waitSec === 0
      ) {
        return result;
      }
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0 || params.signal?.aborted) {
        return result;
      }

      // Register waiter synchronously before awaiting so no wakeup can be lost (D34).
      await new Promise<void>(resolve => {
        let done = false;
        const finish = () => {
          if (done) {
            return;
          }
          done = true;
          clearTimeout(timer);
          this.removeWaiter(params.address, params.folder, finish);
          params.signal?.removeEventListener('abort', finish);
          resolve();
        };
        const timer = setTimeout(finish, remainingMs);
        this.addWaiter(params.address, params.folder, finish);
        params.signal?.addEventListener('abort', finish, {once: true});
      });

      if (params.signal?.aborted) {
        return result;
      }
    }
  }

  /** Internal DO HTTP endpoint for wait-enabled GET mail so Request.signal aborts propagate. */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/internal/list-mail') {
      const address = url.searchParams.get('address') ?? '';
      const folder = url.searchParams.get('folder') === 'sent' ? 2 : 1;
      const after = url.searchParams.get('after');
      const limit = Number(url.searchParams.get('limit') ?? '100');
      const waitSec = Number(url.searchParams.get('wait') ?? '0');
      const res = await this.listMail({
        address,
        folder,
        after,
        limit,
        waitSec,
        signal: request.signal,
      });
      return new Response(JSON.stringify(res), {
        status: 200,
        headers: {'content-type': 'application/json'},
      });
    }
    return new Response('not found', {status: 404});
  }

  /** Fetches one envelope and its folders for an account (§9.5.9). */
  getMail(params: {
    address: string;
    mailIdHex: string;
  }): DoResult<{envelope: Uint8Array; folders: string[]; receivedAt: number}> {
    return this.ctx.storage.transactionSync(() => {
      const entryRows = this.sql
        .exec(
          `SELECT folder, received_at FROM mailbox_entries
           WHERE address = ? AND mail_id = ?
           ORDER BY folder ASC`,
          params.address,
          params.mailIdHex,
        )
        .toArray();
      if (entryRows.length === 0) {
        return err('mail_not_found', 'Mail not found.');
      }
      const envRows = this.sql
        .exec('SELECT data FROM envelopes WHERE mail_id = ?', params.mailIdHex)
        .toArray();
      if (envRows.length === 0) {
        return err('mail_not_found', 'Mail not found.');
      }
      const folders = entryRows.map(r =>
        Number(r['folder']) === 1 ? 'inbox' : 'sent',
      );
      const receivedAt = Number(BigInt(String(entryRows[0]!['received_at'])));
      return {
        ok: true,
        value: {
          envelope: toU8(envRows[0]!['data']),
          folders,
          receivedAt,
        },
      };
    });
  }

  /** Atomically burns a mail locally and records burn state (§11.1). */
  burnLocal(params: {
    mailIdHex: string;
    actor: string;
    statementBytes: Uint8Array;
    ownHost: string;
    nowSec: number;
  }): DoResult<BurnLocalResult> {
    return this.ctx.storage.transactionSync(() => {
      this.pruneExpiredBurns(params.nowSec);

      const envRows = this.sql
        .exec(
          'SELECT sender, recipient, created_at FROM envelopes WHERE mail_id = ?',
          params.mailIdHex,
        )
        .toArray();
      if (envRows.length > 0) {
        const sender = String(envRows[0]!['sender']);
        const recipient = String(envRows[0]!['recipient']);
        const createdAt = String(envRows[0]!['created_at']);
        if (params.actor !== sender && params.actor !== recipient) {
          return err('not_a_party', 'Actor is neither sender nor recipient.');
        }

        this.sql.exec(
          'DELETE FROM mailbox_entries WHERE mail_id = ?',
          params.mailIdHex,
        );
        this.sql.exec(
          'DELETE FROM envelopes WHERE mail_id = ?',
          params.mailIdHex,
        );

        const otherAddr = params.actor === sender ? recipient : sender;
        const otherHost = parseCanonicalAddress(otherAddr).host;
        if (otherHost === params.ownHost) {
          this.sql.exec(
            `INSERT INTO burns (mail_id, sender, recipient, created_at, burned_at, relay, statement)
             VALUES (?, ?, ?, ?, ?, 0, NULL)`,
            params.mailIdHex,
            sender,
            recipient,
            createdAt,
            String(params.nowSec),
          );
          return {ok: true, value: {relay: 'none'}};
        }
        this.sql.exec(
          `INSERT INTO burns (mail_id, sender, recipient, created_at, burned_at, relay, statement)
           VALUES (?, ?, ?, ?, ?, 1, ?)`,
          params.mailIdHex,
          sender,
          recipient,
          createdAt,
          String(params.nowSec),
          toBlob(params.statementBytes),
        );
        return {ok: true, value: {relay: 'pending', targetHost: otherHost}};
      }

      const burnRows = this.sql
        .exec(
          'SELECT sender, recipient, relay FROM burns WHERE mail_id = ?',
          params.mailIdHex,
        )
        .toArray();
      if (burnRows.length === 0) {
        return err('mail_not_found', 'Mail not found.');
      }
      const sender = String(burnRows[0]!['sender']);
      const recipient = String(burnRows[0]!['recipient']);
      const relayState = Number(burnRows[0]!['relay']);
      if (params.actor !== sender && params.actor !== recipient) {
        return err('not_a_party', 'Actor is neither sender nor recipient.');
      }

      const otherAddr = params.actor === sender ? recipient : sender;
      const otherHost = parseCanonicalAddress(otherAddr).host;
      if (otherHost === params.ownHost) {
        return {ok: true, value: {relay: 'none'}};
      }
      if (relayState === 2) {
        return {ok: true, value: {relay: 'done'}};
      }
      this.sql.exec(
        'UPDATE burns SET relay = 1, statement = ? WHERE mail_id = ?',
        toBlob(params.statementBytes),
        params.mailIdHex,
      );
      return {ok: true, value: {relay: 'pending', targetHost: otherHost}};
    });
  }

  /** Marks an outbound burn relay as completed (§11.1 step 6). */
  markBurnRelayed(mailIdHex: string): void {
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        'UPDATE burns SET relay = 2 WHERE mail_id = ? AND relay = 1',
        mailIdHex,
      );
    });
  }

  /** Looks up mail parties for an inbound POST relay/burn (§11.2 step 2). */
  lookupForRelayBurn(
    mailIdHex: string,
  ): {found: false} | {found: true; sender: string; recipient: string} {
    return this.ctx.storage.transactionSync(() => {
      const rows = this.sql
        .exec(
          'SELECT sender, recipient FROM envelopes WHERE mail_id = ?',
          mailIdHex,
        )
        .toArray();
      if (rows.length === 0) {
        return {found: false};
      }
      return {
        found: true,
        sender: String(rows[0]!['sender']),
        recipient: String(rows[0]!['recipient']),
      };
    });
  }

  /** Atomically deletes mail and records burn for verified POST relay/burn (§11.2 step 5). */
  commitRelayBurn(params: {mailIdHex: string; nowSec: number}): void {
    this.ctx.storage.transactionSync(() => {
      const rows = this.sql
        .exec(
          'SELECT sender, recipient, created_at FROM envelopes WHERE mail_id = ?',
          params.mailIdHex,
        )
        .toArray();
      if (rows.length === 0) {
        return;
      }
      const sender = String(rows[0]!['sender']);
      const recipient = String(rows[0]!['recipient']);
      const createdAt = String(rows[0]!['created_at']);
      this.sql.exec(
        'DELETE FROM mailbox_entries WHERE mail_id = ?',
        params.mailIdHex,
      );
      this.sql.exec(
        'DELETE FROM envelopes WHERE mail_id = ?',
        params.mailIdHex,
      );
      this.sql.exec(
        `INSERT OR IGNORE INTO burns (mail_id, sender, recipient, created_at, burned_at, relay, statement)
         VALUES (?, ?, ?, ?, ?, 0, NULL)`,
        params.mailIdHex,
        sender,
        recipient,
        createdAt,
        String(params.nowSec),
      );
    });
  }

  /** Lists an account's block targets (§9.5.10). */
  listBlocks(address: string): DoResult<string[]> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const rows = this.sql
        .exec(
          'SELECT target FROM blocks WHERE address = ? ORDER BY target ASC',
          address,
        )
        .toArray();
      return {ok: true, value: rows.map(r => String(r['target']))};
    });
  }

  /** Adds a block target idempotently (§9.5.10). */
  putBlock(address: string, target: string): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const exists = this.sql
        .exec('SELECT 1 FROM accounts WHERE address = ?', address)
        .toArray();
      if (exists.length === 0) {
        return err('auth_failed', 'Authentication failed.');
      }
      this.sql.exec(
        'INSERT OR IGNORE INTO blocks (address, target) VALUES (?, ?)',
        address,
        target,
      );
      return {ok: true, value: {}};
    });
  }

  /** Removes a block target idempotently (§9.5.10). */
  deleteBlock(
    address: string,
    target: string,
  ): DoResult<Record<string, never>> {
    return this.ctx.storage.transactionSync(() => {
      if (this.isDestroyed(address)) {
        return err('account_destroyed', 'Account was destroyed.');
      }
      const exists = this.sql
        .exec('SELECT 1 FROM accounts WHERE address = ?', address)
        .toArray();
      if (exists.length === 0) {
        return err('auth_failed', 'Authentication failed.');
      }
      this.sql.exec(
        'DELETE FROM blocks WHERE address = ? AND target = ?',
        address,
        target,
      );
      return {ok: true, value: {}};
    });
  }

  /** Exports the entire instance state in one consistent transaction (SPEC.md §16.3). */
  async exportInstance(
    host: string,
    nowSec: number,
  ): Promise<AdminExportResult> {
    const snapshot = this.ctx.storage.transactionSync(() => {
      const accountRows = this.sql
        .exec(
          `SELECT address, identity_key, recovery_key, endorsement
           FROM accounts ORDER BY address ASC`,
        )
        .toArray();
      const accounts: ExportAccount[] = accountRows.map(r => {
        const addr = String(r['address']);
        const reps = this.sql
          .exec(
            `SELECT statement, replaced_key FROM replacements
             WHERE address = ? ORDER BY seq ASC`,
            addr,
          )
          .toArray();
        return {
          address: addr,
          identityKey: toU8(r['identity_key']),
          recoveryKey: toU8(r['recovery_key']),
          endorsement: toU8(r['endorsement']),
          statements: reps.map(x => toU8(x['statement'])),
          replacedKeys: reps.map(x => toU8(x['replaced_key'])),
        };
      });

      const destroyedAddresses = this.sql
        .exec('SELECT address FROM destroyed_addresses ORDER BY address ASC')
        .toArray()
        .map(r => String(r['address']));

      const envelopes: ExportEnvelope[] = this.sql
        .exec(
          `SELECT mail_id, sender, recipient, created_at, data
           FROM envelopes ORDER BY mail_id ASC`,
        )
        .toArray()
        .map(r => ({
          mailIdHex: String(r['mail_id']),
          sender: String(r['sender']),
          recipient: String(r['recipient']),
          createdAt: BigInt(String(r['created_at'])),
          data: toU8(r['data']),
        }));

      const entries: ExportMailboxEntry[] = this.sql
        .exec(
          `SELECT address, folder, mail_id, received_at
           FROM mailbox_entries
           ORDER BY address ASC, folder ASC, seq ASC`,
        )
        .toArray()
        .map(r => {
          const mailIdHex = String(r['mail_id']);
          return {
            address: String(r['address']),
            folder: Number(r['folder']) === 1 ? 1 : 2,
            mailId: decodeHex(mailIdHex, 32),
            mailIdHex,
            receivedAt: BigInt(String(r['received_at'])),
          };
        });

      const blocks: ExportBlock[] = this.sql
        .exec(
          'SELECT address, target FROM blocks ORDER BY address ASC, target ASC',
        )
        .toArray()
        .map(r => ({
          address: String(r['address']),
          target: String(r['target']),
        }));

      const burns: ExportBurn[] = this.sql
        .exec(
          `SELECT mail_id, sender, recipient, created_at, burned_at, relay, statement
           FROM burns ORDER BY mail_id ASC`,
        )
        .toArray()
        .map(r => {
          const mailIdHex = String(r['mail_id']);
          const relayNum = Number(r['relay']);
          const relay: 0 | 1 | 2 = relayNum === 0 ? 0 : relayNum === 1 ? 1 : 2;
          return {
            mailId: decodeHex(mailIdHex, 32),
            mailIdHex,
            sender: String(r['sender']),
            recipient: String(r['recipient']),
            createdAt: BigInt(String(r['created_at'])),
            burnedAt: BigInt(String(r['burned_at'])),
            relay,
            statement: r['statement'] === null ? null : toU8(r['statement']),
          };
        });

      return {
        host,
        exportedAt: BigInt(nowSec),
        accounts,
        destroyedAddresses,
        envelopes,
        entries,
        blocks,
        burns,
      };
    });

    const data = await encodeInstanceExport(snapshot);
    return {ok: true, data};
  }

  /**
   * Validates and imports an Instance Data Export into empty storage (§16.3).
   * Runs inside the Durable Object so large replacement chains stay within the
   * 30-second DO CPU limit rather than the Worker's 10 ms Free plan limit.
   */
  async importInstance(
    raw: Uint8Array,
    expectedHost: string,
  ): Promise<AdminImportResult> {
    if (!this.isDatabaseEmpty()) {
      return {
        ok: false,
        status: 409,
        message: 'Instance storage is not empty.',
      };
    }

    let parsed;
    try {
      parsed = await decodeAndVerifyInstanceExport(raw, expectedHost);
    } catch (e) {
      const msg = e instanceof DecodeError ? e.reason : 'invalid_export';
      return {ok: false, status: 400, message: `Invalid export: ${msg}`};
    }

    // Cloudflare DO transactionSync is synchronous, so async SHA-256 runs first.
    const {decodeEndorsement} = await import('../object/endorsement');
    const {computeFingerprint} = await import('../object/fingerprint');
    const accountExtras: Array<{fingerprint: Uint8Array; notBefore: string}> =
      [];
    for (const acc of parsed.accounts) {
      const fp = await computeFingerprint(acc.identityKey, acc.recoveryKey);
      const end = decodeEndorsement(acc.endorsement);
      accountExtras.push({
        fingerprint: fp,
        notBefore: end.notBefore.toString(10),
      });
    }

    return this.ctx.storage.transactionSync(() => {
      if (!this.isDatabaseEmpty()) {
        return {
          ok: false,
          status: 409,
          message: 'Instance storage is not empty.',
        };
      }

      const seqTrack = new Map<string, number>();

      for (let i = 0; i < parsed.accounts.length; i++) {
        const acc = parsed.accounts[i]!;
        const extra = accountExtras[i]!;
        const inboxEpoch = encodeHex(randomBytes(16));
        const sentEpoch = encodeHex(randomBytes(16));
        this.sql.exec(
          `INSERT INTO accounts (
            address, identity_key, recovery_key, fingerprint,
            endorsement, endorsement_not_before,
            inbox_epoch, sent_epoch, inbox_seq, sent_seq
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)`,
          acc.address,
          toBlob(acc.identityKey),
          toBlob(acc.recoveryKey),
          toBlob(extra.fingerprint),
          toBlob(acc.endorsement),
          extra.notBefore,
          inboxEpoch,
          sentEpoch,
        );
        for (let s = 0; s < acc.statements.length; s++) {
          this.sql.exec(
            `INSERT INTO replacements (address, seq, statement, replaced_key)
             VALUES (?, ?, ?, ?)`,
            acc.address,
            s,
            toBlob(acc.statements[s]!),
            toBlob(acc.replacedKeys[s]!),
          );
        }
      }

      for (const addr of parsed.destroyedAddresses) {
        this.sql.exec(
          'INSERT INTO destroyed_addresses (address) VALUES (?)',
          addr,
        );
      }

      for (const env of parsed.envelopes) {
        this.sql.exec(
          `INSERT INTO envelopes (mail_id, sender, recipient, created_at, size, data)
           VALUES (?, ?, ?, ?, ?, ?)`,
          env.mailIdHex,
          env.sender,
          env.recipient,
          env.createdAt.toString(10),
          env.data.byteLength,
          toBlob(env.data),
        );
      }

      for (const entry of parsed.entries) {
        const key = `${entry.address}\0${entry.folder}`;
        const nextSeq = (seqTrack.get(key) ?? 0) + 1;
        seqTrack.set(key, nextSeq);
        this.sql.exec(
          `INSERT INTO mailbox_entries (address, folder, seq, mail_id, received_at)
           VALUES (?, ?, ?, ?, ?)`,
          entry.address,
          entry.folder,
          nextSeq,
          entry.mailIdHex,
          entry.receivedAt.toString(10),
        );
      }

      for (const [key, maxSeq] of seqTrack) {
        const sep = key.indexOf('\0');
        const addr = key.slice(0, sep);
        const folder = Number(key.slice(sep + 1));
        if (folder === 1) {
          this.sql.exec(
            'UPDATE accounts SET inbox_seq = ? WHERE address = ?',
            maxSeq,
            addr,
          );
        } else {
          this.sql.exec(
            'UPDATE accounts SET sent_seq = ? WHERE address = ?',
            maxSeq,
            addr,
          );
        }
      }

      for (const b of parsed.blocks) {
        this.sql.exec(
          'INSERT INTO blocks (address, target) VALUES (?, ?)',
          b.address,
          b.target,
        );
      }

      for (const burn of parsed.burns) {
        this.sql.exec(
          `INSERT INTO burns (mail_id, sender, recipient, created_at, burned_at, relay, statement)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          burn.mailIdHex,
          burn.sender,
          burn.recipient,
          burn.createdAt.toString(10),
          burn.burnedAt.toString(10),
          burn.relay,
          burn.statement === null ? null : toBlob(burn.statement),
        );
      }

      return {ok: true};
    });
  }
}
