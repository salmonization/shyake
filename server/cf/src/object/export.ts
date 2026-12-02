// SPEC.md §16.3 Instance Data Export (SHYI).

import {ML_DSA_87_PUBLIC_KEY_LEN, SHA256_LEN, sha256} from '../crypto';
import {
  parseBlockTarget,
  parseCanonicalAddress,
  parseCanonicalHost,
} from './address';
import {
  ByteReader,
  bytesEqual,
  ByteWriter,
  DecodeError,
  encodeHex,
} from './bytes';
import {decodeBurnStatement} from './burn';
import {
  decodeEndorsement,
  ENDORSEMENT_SIZE,
  verifyEndorsement,
} from './endorsement';
import {computeMailId, decodeEnvelope} from './envelope';
import {computeFingerprint} from './fingerprint';
import {
  decodeReplacementStatement,
  verifyReplacementStatement,
} from './replacement';

const MAGIC = [0x53, 0x48, 0x59, 0x49] as const;
const VERSION = 1;
const MAX_STATEMENTS = 64;

/** Account record (Kind 1) in an Instance Data Export (SPEC.md §16.3). */
export interface ExportAccount {
  readonly address: string;
  readonly identityKey: Uint8Array;
  readonly recoveryKey: Uint8Array;
  readonly endorsement: Uint8Array;
  readonly statements: readonly Uint8Array[];
  readonly replacedKeys: readonly Uint8Array[];
}

/** Envelope record (Kind 3) in an Instance Data Export (SPEC.md §16.3). */
export interface ExportEnvelope {
  readonly mailIdHex: string;
  readonly sender: string;
  readonly recipient: string;
  readonly createdAt: bigint;
  readonly data: Uint8Array;
}

/** Mailbox entry record (Kind 4) in an Instance Data Export (SPEC.md §16.3). */
export interface ExportMailboxEntry {
  readonly address: string;
  readonly folder: 1 | 2;
  readonly mailId: Uint8Array;
  readonly mailIdHex: string;
  readonly receivedAt: bigint;
}

/** Block record (Kind 5) in an Instance Data Export (SPEC.md §16.3). */
export interface ExportBlock {
  readonly address: string;
  readonly target: string;
}

/** Burn record (Kind 6) in an Instance Data Export (SPEC.md §16.3). */
export interface ExportBurn {
  readonly mailId: Uint8Array;
  readonly mailIdHex: string;
  readonly sender: string;
  readonly recipient: string;
  readonly createdAt: bigint;
  readonly burnedAt: bigint;
  readonly relay: 0 | 1 | 2;
  readonly statement: Uint8Array | null;
}

/** Complete decoded Instance Data Export (SPEC.md §16.3). */
export interface InstanceExportData {
  readonly host: string;
  readonly exportedAt: bigint;
  readonly accounts: readonly ExportAccount[];
  readonly destroyedAddresses: readonly string[];
  readonly envelopes: readonly ExportEnvelope[];
  readonly entries: readonly ExportMailboxEntry[];
  readonly blocks: readonly ExportBlock[];
  readonly burns: readonly ExportBurn[];
}

function writeRecord(w: ByteWriter, kind: number, body: Uint8Array): void {
  w.writeU8(kind);
  w.writeVar32(body);
}

/** Encodes a complete Instance Data Export stream with SHYI header and Kind 7 hash (§16.3). */
export async function encodeInstanceExport(
  data: InstanceExportData,
): Promise<Uint8Array> {
  const host = parseCanonicalHost(data.host).canonical;
  const w = new ByteWriter();
  w.writeBytes(new Uint8Array(MAGIC));
  w.writeU8(VERSION);
  w.writeAscii8(host);
  w.writeU64(data.exportedAt);

  let recordCount = 0n;

  for (const acc of data.accounts) {
    const rw = new ByteWriter();
    rw.writeAscii8(acc.address);
    rw.writeBytes(acc.identityKey);
    rw.writeBytes(acc.recoveryKey);
    rw.writeBytes(acc.endorsement);
    rw.writeU16(acc.statements.length);
    for (const st of acc.statements) {
      rw.writeVar32(st);
    }
    rw.writeU16(acc.replacedKeys.length);
    for (const rk of acc.replacedKeys) {
      rw.writeBytes(rk);
    }
    writeRecord(w, 1, rw.toUint8Array());
    recordCount++;
  }

  for (const addr of data.destroyedAddresses) {
    const rw = new ByteWriter();
    rw.writeAscii8(addr);
    writeRecord(w, 2, rw.toUint8Array());
    recordCount++;
  }

  for (const env of data.envelopes) {
    const rw = new ByteWriter();
    rw.writeVar32(env.data);
    writeRecord(w, 3, rw.toUint8Array());
    recordCount++;
  }

  for (const entry of data.entries) {
    const rw = new ByteWriter();
    rw.writeAscii8(entry.address);
    rw.writeU8(entry.folder);
    rw.writeBytes(entry.mailId);
    rw.writeU64(entry.receivedAt);
    writeRecord(w, 4, rw.toUint8Array());
    recordCount++;
  }

  for (const block of data.blocks) {
    const rw = new ByteWriter();
    rw.writeAscii8(block.address);
    rw.writeAscii8(block.target);
    writeRecord(w, 5, rw.toUint8Array());
    recordCount++;
  }

  for (const burn of data.burns) {
    const rw = new ByteWriter();
    rw.writeBytes(burn.mailId);
    rw.writeAscii8(burn.sender);
    rw.writeAscii8(burn.recipient);
    rw.writeU64(burn.createdAt);
    rw.writeU64(burn.burnedAt);
    rw.writeU8(burn.relay);
    if (burn.statement === null) {
      rw.writeU8(0);
    } else {
      rw.writeU8(1);
      rw.writeVar32(burn.statement);
    }
    writeRecord(w, 6, rw.toUint8Array());
    recordCount++;
  }

  const prefix = w.toUint8Array();
  const hash = await sha256(prefix);

  const endBody = new ByteWriter();
  endBody.writeU64(recordCount);
  endBody.writeBytes(hash);

  const out = new ByteWriter();
  out.writeBytes(prefix);
  writeRecord(out, 7, endBody.toUint8Array());
  return out.toUint8Array();
}

/**
 * Decodes and validates an Instance Data Export stream against all 8 rules of
 * SPEC.md §16.3, including endorsement and replacement chain signatures.
 */
export async function decodeAndVerifyInstanceExport(
  raw: Uint8Array,
  expectedHost: string,
): Promise<InstanceExportData> {
  const canonicalHost = parseCanonicalHost(expectedHost).canonical;
  const r = new ByteReader(raw);

  const magic = r.readBytes(4);
  if (
    magic[0] !== MAGIC[0] ||
    magic[1] !== MAGIC[1] ||
    magic[2] !== MAGIC[2] ||
    magic[3] !== MAGIC[3]
  ) {
    throw new DecodeError('bad_magic');
  }
  const version = r.readU8();
  if (version !== VERSION) {
    throw new DecodeError('bad_version');
  }
  const headerHost = parseCanonicalHost(r.readAscii8()).canonical;
  if (headerHost !== canonicalHost) {
    throw new DecodeError('host_mismatch');
  }
  const exportedAt = r.readU64();

  const accounts: ExportAccount[] = [];
  const destroyedAddresses: string[] = [];
  const envelopes: ExportEnvelope[] = [];
  const entries: ExportMailboxEntry[] = [];
  const blocks: ExportBlock[] = [];
  const burns: ExportBurn[] = [];

  const accountAddresses = new Set<string>();
  const seenAddresses = new Set<string>();
  const envelopeMap = new Map<string, ExportEnvelope>();
  const referencedEnvelopes = new Set<string>();
  const seenEntries = new Set<string>();
  const accountMailReceivedAt = new Map<string, bigint>();
  const seenBlocks = new Set<string>();
  const seenBurns = new Set<string>();

  let lastKind = 0;
  let recordCount = 0n;
  let sawEnd = false;

  while (r.remaining > 0) {
    const recordStart = r.offset;
    const kind = r.readU8();
    if (kind < 1 || kind > 7) {
      throw new DecodeError('bad_record_kind');
    }
    if (kind < lastKind) {
      throw new DecodeError('record_order');
    }
    if (sawEnd) {
      throw new DecodeError('trailing_bytes');
    }
    const body = r.readVar32();
    const br = new ByteReader(body);

    if (kind === 1) {
      const addr = parseCanonicalAddress(br.readAscii8());
      if (addr.host !== canonicalHost) {
        throw new DecodeError('host_mismatch');
      }
      if (seenAddresses.has(addr.canonical)) {
        throw new DecodeError('duplicate_address');
      }
      const identityKey = br.readBytes(ML_DSA_87_PUBLIC_KEY_LEN);
      const recoveryKey = br.readBytes(ML_DSA_87_PUBLIC_KEY_LEN);
      const endorsementBytes = br.readBytes(ENDORSEMENT_SIZE);
      const stmtCount = br.readU16();
      if (stmtCount > MAX_STATEMENTS) {
        throw new DecodeError('list_too_long');
      }
      const statements: Uint8Array[] = [];
      for (let i = 0; i < stmtCount; i++) {
        statements.push(br.readVar32());
      }
      const replacedCount = br.readU16();
      if (replacedCount !== stmtCount) {
        throw new DecodeError('chain_invalid');
      }
      const replacedKeys: Uint8Array[] = [];
      for (let i = 0; i < replacedCount; i++) {
        replacedKeys.push(br.readBytes(ML_DSA_87_PUBLIC_KEY_LEN));
      }
      br.ensureEOF();

      // Rule 3: endorsement verifies with identity_key.
      const decodedEndorsement = decodeEndorsement(endorsementBytes);
      const endResult = await verifyEndorsement(
        decodedEndorsement,
        identityKey,
      );
      if (!endResult.ok) {
        throw new DecodeError(endResult.reason);
      }

      // Rule 3: statements & replaced_keys chain checks (§14.3 step 4, §16.3 check 3).
      await verifyAccountExportChain(
        addr.canonical,
        identityKey,
        recoveryKey,
        statements,
        replacedKeys,
      );

      seenAddresses.add(addr.canonical);
      accountAddresses.add(addr.canonical);
      accounts.push({
        address: addr.canonical,
        identityKey,
        recoveryKey,
        endorsement: endorsementBytes,
        statements,
        replacedKeys,
      });
      recordCount++;
    } else if (kind === 2) {
      const addr = parseCanonicalAddress(br.readAscii8());
      br.ensureEOF();
      if (addr.host !== canonicalHost) {
        throw new DecodeError('host_mismatch');
      }
      if (seenAddresses.has(addr.canonical)) {
        throw new DecodeError('duplicate_address');
      }
      seenAddresses.add(addr.canonical);
      destroyedAddresses.push(addr.canonical);
      recordCount++;
    } else if (kind === 3) {
      const envBytes = br.readVar32();
      br.ensureEOF();
      const decoded = decodeEnvelope(envBytes);
      const mailId = await computeMailId(envBytes);
      const mailIdHex = encodeHex(mailId);
      if (envelopeMap.has(mailIdHex)) {
        throw new DecodeError('duplicate_envelope');
      }
      const env: ExportEnvelope = {
        mailIdHex,
        sender: decoded.sender,
        recipient: decoded.recipient,
        createdAt: decoded.createdAt,
        data: envBytes,
      };
      envelopeMap.set(mailIdHex, env);
      envelopes.push(env);
      recordCount++;
    } else if (kind === 4) {
      const addr = parseCanonicalAddress(br.readAscii8());
      const folder = br.readU8();
      const mailId = br.readBytes(SHA256_LEN);
      const receivedAt = br.readU64();
      br.ensureEOF();
      if (addr.host !== canonicalHost) {
        throw new DecodeError('host_mismatch');
      }
      if (folder !== 1 && folder !== 2) {
        throw new DecodeError('bad_folder');
      }
      if (!accountAddresses.has(addr.canonical)) {
        throw new DecodeError('unknown_account');
      }
      const mailIdHex = encodeHex(mailId);
      const env = envelopeMap.get(mailIdHex);
      if (env === undefined) {
        throw new DecodeError('unknown_envelope');
      }
      if (folder === 1 && env.recipient !== addr.canonical) {
        throw new DecodeError('entry_party_mismatch');
      }
      if (folder === 2 && env.sender !== addr.canonical) {
        throw new DecodeError('entry_party_mismatch');
      }
      const entryKey = `${addr.canonical}\0${folder}\0${mailIdHex}`;
      if (seenEntries.has(entryKey)) {
        throw new DecodeError('duplicate_entry');
      }
      const acctMailKey = `${addr.canonical}\0${mailIdHex}`;
      const prevReceivedAt = accountMailReceivedAt.get(acctMailKey);
      if (prevReceivedAt !== undefined && prevReceivedAt !== receivedAt) {
        throw new DecodeError('received_at_mismatch');
      }
      accountMailReceivedAt.set(acctMailKey, receivedAt);
      seenEntries.add(entryKey);
      referencedEnvelopes.add(mailIdHex);
      entries.push({
        address: addr.canonical,
        folder,
        mailId,
        mailIdHex,
        receivedAt,
      });
      recordCount++;
    } else if (kind === 5) {
      const addr = parseCanonicalAddress(br.readAscii8());
      const targetStr = br.readAscii8();
      br.ensureEOF();
      if (addr.host !== canonicalHost) {
        throw new DecodeError('host_mismatch');
      }
      if (!accountAddresses.has(addr.canonical)) {
        throw new DecodeError('unknown_account');
      }
      const target = parseBlockTarget(targetStr).canonical;
      const blockKey = `${addr.canonical}\0${target}`;
      if (seenBlocks.has(blockKey)) {
        throw new DecodeError('duplicate_block');
      }
      seenBlocks.add(blockKey);
      blocks.push({address: addr.canonical, target});
      recordCount++;
    } else if (kind === 6) {
      const mailId = br.readBytes(SHA256_LEN);
      const sender = parseCanonicalAddress(br.readAscii8());
      const recipient = parseCanonicalAddress(br.readAscii8());
      const createdAt = br.readU64();
      const burnedAt = br.readU64();
      const relay = br.readU8();
      const statement = br.readOptional(() => br.readVar32());
      br.ensureEOF();

      if (relay !== 0 && relay !== 1 && relay !== 2) {
        throw new DecodeError('bad_burn_relay');
      }
      if ((relay === 0) !== (statement === null)) {
        throw new DecodeError('bad_burn_statement_presence');
      }
      if (sender.host !== canonicalHost && recipient.host !== canonicalHost) {
        throw new DecodeError('host_mismatch');
      }
      const mailIdHex = encodeHex(mailId);
      if (seenBurns.has(mailIdHex)) {
        throw new DecodeError('duplicate_burn');
      }
      if (envelopeMap.has(mailIdHex)) {
        throw new DecodeError('burn_envelope_conflict');
      }
      if (statement !== null) {
        const decodedStmt = decodeBurnStatement(statement);
        if (!bytesEqual(decodedStmt.mailId, mailId)) {
          throw new DecodeError('burn_mail_id_mismatch');
        }
        if (
          decodedStmt.actor !== sender.canonical &&
          decodedStmt.actor !== recipient.canonical
        ) {
          throw new DecodeError('burn_actor_mismatch');
        }
      }
      seenBurns.add(mailIdHex);
      burns.push({
        mailId,
        mailIdHex,
        sender: sender.canonical,
        recipient: recipient.canonical,
        createdAt,
        burnedAt,
        relay,
        statement,
      });
      recordCount++;
    } else if (kind === 7) {
      const expectedRecords = br.readU64();
      const expectedHash = br.readBytes(SHA256_LEN);
      br.ensureEOF();
      if (expectedRecords !== recordCount) {
        throw new DecodeError('record_count_mismatch');
      }
      const actualHash = await sha256(raw.subarray(0, recordStart));
      if (!bytesEqual(actualHash, expectedHash)) {
        throw new DecodeError('hash_mismatch');
      }
      sawEnd = true;
    }

    lastKind = kind;
  }

  if (!sawEnd) {
    throw new DecodeError('truncated');
  }

  // Rule 4: at least one entry names each envelope.
  for (const mailIdHex of envelopeMap.keys()) {
    if (!referencedEnvelopes.has(mailIdHex)) {
      throw new DecodeError('unreferenced_envelope');
    }
  }

  return {
    host: canonicalHost,
    exportedAt,
    accounts,
    destroyedAddresses,
    envelopes,
    entries,
    blocks,
    burns,
  };
}

async function verifyAccountExportChain(
  address: string,
  identityKey: Uint8Array,
  recoveryKey: Uint8Array,
  statements: readonly Uint8Array[],
  replacedKeys: readonly Uint8Array[],
): Promise<void> {
  if (statements.length === 0) {
    return;
  }

  const seenFingerprints = new Set<string>();
  const seenIdentityKeys = new Set<string>();

  for (const rk of replacedKeys) {
    const rkHex = encodeHex(rk);
    if (seenIdentityKeys.has(rkHex)) {
      throw new DecodeError('chain_invalid');
    }
    seenIdentityKeys.add(rkHex);
  }
  const currentIdHex = encodeHex(identityKey);
  if (seenIdentityKeys.has(currentIdHex)) {
    throw new DecodeError('chain_invalid');
  }

  let prevNewFp: Uint8Array | null = null;
  let prevNewRecovery: Uint8Array | null = null;
  let prevNewIdentity: Uint8Array | null = null;

  for (let i = 0; i < statements.length; i++) {
    const stmt = decodeReplacementStatement(statements[i]!);
    if (stmt.address !== address) {
      throw new DecodeError('chain_invalid');
    }
    if (i === 0) {
      seenFingerprints.add(encodeHex(stmt.oldFingerprint));
    } else {
      if (!bytesEqual(stmt.oldFingerprint, prevNewFp!)) {
        throw new DecodeError('chain_invalid');
      }
      if (!bytesEqual(replacedKeys[i]!, prevNewIdentity!)) {
        throw new DecodeError('chain_invalid');
      }
      const sigOk = await verifyReplacementStatement(stmt, prevNewRecovery!);
      if (!sigOk) {
        throw new DecodeError('signature_invalid');
      }
    }

    const newFp = await computeFingerprint(
      stmt.newIdentityKey,
      stmt.newRecoveryKey,
    );
    const newFpHex = encodeHex(newFp);
    if (seenFingerprints.has(newFpHex)) {
      throw new DecodeError('chain_invalid');
    }
    seenFingerprints.add(newFpHex);

    prevNewFp = newFp;
    prevNewRecovery = stmt.newRecoveryKey;
    prevNewIdentity = stmt.newIdentityKey;
  }

  if (
    !bytesEqual(prevNewIdentity!, identityKey) ||
    !bytesEqual(prevNewRecovery!, recoveryKey)
  ) {
    throw new DecodeError('chain_invalid');
  }
}
