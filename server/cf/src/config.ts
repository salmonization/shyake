// SPEC.md §4.1.10, §10.5, §12, §13.1, §16.2.

import {isCanonicalLocal, parseCanonicalHost} from './object/address';
import {InstanceDescriptor} from './object/json';

/** Configured invite code definition (SPEC.md §12.2). */
export interface InviteConfig {
  readonly code: string;
  readonly maxUses: number;
  readonly expiresAt: number;
}

/** Parsed and validated instance configuration. */
export interface InstanceConfig {
  readonly host: string;
  readonly registration: 'open' | 'invite' | 'closed';
  readonly invites: ReadonlyMap<string, InviteConfig>;
  readonly reservedLocals: ReadonlySet<string>;
  readonly federation: 'open' | 'allowlist' | 'off';
  readonly federationAllowlist: ReadonlySet<string>;
  readonly powBits: number;
  readonly maxEnvelopeSize: number;
  readonly maxMailboxBytes: number;
  readonly devAllowHosts: ReadonlySet<string>;
  readonly rateLimitDisabled: boolean;
  readonly adminToken: string | null;
  readonly implementation: string;
}

/** Worker environment bindings. */
export interface WorkerEnv {
  readonly INSTANCE: DurableObjectNamespace;
  readonly SHYAKE_CONFIG_JSON?: string;
  readonly SHYAKE_HOST?: string;
  readonly SHYAKE_REGISTRATION?: string;
  readonly SHYAKE_INVITES?: string;
  readonly SHYAKE_RESERVED_LOCALS?: string;
  readonly SHYAKE_FEDERATION?: string;
  readonly SHYAKE_FEDERATION_ALLOWLIST?: string;
  readonly SHYAKE_POW_BITS?: string;
  readonly SHYAKE_MAX_ENVELOPE_SIZE?: string;
  readonly SHYAKE_MAX_MAILBOX_BYTES?: string;
  readonly SHYAKE_DEV_ALLOW_HOSTS?: string;
  readonly SHYAKE_RATE_LIMIT_DISABLED?: string;
  readonly SHYAKE_ADMIN_TOKEN?: string;
}

const DEFAULT_MAX_MAILBOX_BYTES = 100 * 1024 * 1024;
const IMPLEMENTATION_NAME = 'shyake-server-cf v0.1.0';

interface RawConfigJson {
  host?: string;
  registration?: string;
  invites?: Array<{code: string; max_uses: number; expires_at?: number}>;
  reserved_locals?: string[];
  federation?: string;
  federation_allowlist?: string[];
  pow_bits?: number;
  max_envelope_size?: number;
  max_mailbox_bytes?: number;
  dev_allow_hosts?: string[];
  rate_limit_disabled?: boolean;
}

function isValidInviteCode(code: string): boolean {
  if (code.length < 1 || code.length > 64) {
    return false;
  }
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) {
      return false;
    }
  }
  return true;
}

function parseStringList(raw?: string): string[] {
  if (!raw || raw.trim() === '') {
    return [];
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed) as unknown;
    if (!Array.isArray(parsed) || !parsed.every(x => typeof x === 'string')) {
      throw new Error('expected JSON string array');
    }
    return parsed;
  }
  return trimmed
    .split(',')
    .map(s => s.trim())
    .filter(s => s.length > 0);
}

function parseIntStrict(
  raw: string | number | undefined,
  fallback: number,
): number {
  if (raw === undefined || raw === '') {
    return fallback;
  }
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isSafeInteger(n)) {
    throw new Error('invalid integer config value');
  }
  return n;
}

/** Parses and validates instance configuration from Worker env bindings. */
export function loadConfig(env: WorkerEnv): InstanceConfig {
  let jsonCfg: RawConfigJson = {};
  if (env.SHYAKE_CONFIG_JSON && env.SHYAKE_CONFIG_JSON.trim() !== '') {
    jsonCfg = JSON.parse(env.SHYAKE_CONFIG_JSON) as RawConfigJson;
  }

  const hostRaw = env.SHYAKE_HOST ?? jsonCfg.host;
  if (!hostRaw) {
    throw new Error('SHYAKE_HOST is required');
  }
  const host = parseCanonicalHost(hostRaw).canonical;

  const regRaw = env.SHYAKE_REGISTRATION ?? jsonCfg.registration ?? 'open';
  if (regRaw !== 'open' && regRaw !== 'invite' && regRaw !== 'closed') {
    throw new Error('invalid SHYAKE_REGISTRATION');
  }

  const fedRaw = env.SHYAKE_FEDERATION ?? jsonCfg.federation ?? 'open';
  if (fedRaw !== 'open' && fedRaw !== 'allowlist' && fedRaw !== 'off') {
    throw new Error('invalid SHYAKE_FEDERATION');
  }

  const powBits = parseIntStrict(env.SHYAKE_POW_BITS ?? jsonCfg.pow_bits, 22);
  if (powBits < 16 || powBits > 28) {
    throw new Error('SHYAKE_POW_BITS must be 16..28');
  }

  const maxEnvelopeSize = parseIntStrict(
    env.SHYAKE_MAX_ENVELOPE_SIZE ?? jsonCfg.max_envelope_size,
    262144,
  );
  if (maxEnvelopeSize < 65536 || maxEnvelopeSize > 786432) {
    throw new Error('SHYAKE_MAX_ENVELOPE_SIZE must be 65536..786432');
  }

  const rawMailboxBytes = parseIntStrict(
    env.SHYAKE_MAX_MAILBOX_BYTES ?? jsonCfg.max_mailbox_bytes,
    0,
  );
  if (rawMailboxBytes < 0) {
    throw new Error('SHYAKE_MAX_MAILBOX_BYTES must be >= 0');
  }
  const maxMailboxBytes =
    rawMailboxBytes === 0 ? DEFAULT_MAX_MAILBOX_BYTES : rawMailboxBytes;

  const reservedList =
    env.SHYAKE_RESERVED_LOCALS !== undefined
      ? parseStringList(env.SHYAKE_RESERVED_LOCALS)
      : (jsonCfg.reserved_locals ?? []);
  const reservedLocals = new Set<string>();
  for (const loc of reservedList) {
    if (!isCanonicalLocal(loc)) {
      throw new Error('invalid reserved local');
    }
    reservedLocals.add(loc);
  }

  const allowlistRaw =
    env.SHYAKE_FEDERATION_ALLOWLIST !== undefined
      ? parseStringList(env.SHYAKE_FEDERATION_ALLOWLIST)
      : (jsonCfg.federation_allowlist ?? []);
  const federationAllowlist = new Set<string>();
  for (const h of allowlistRaw) {
    federationAllowlist.add(parseCanonicalHost(h).canonical);
  }

  const devAllowRaw =
    env.SHYAKE_DEV_ALLOW_HOSTS !== undefined
      ? parseStringList(env.SHYAKE_DEV_ALLOW_HOSTS)
      : (jsonCfg.dev_allow_hosts ?? []);
  const devAllowHosts = new Set<string>();
  for (const h of devAllowRaw) {
    devAllowHosts.add(parseCanonicalHost(h).canonical);
  }

  let rawInvites: Array<{
    code: string;
    max_uses: number;
    expires_at?: number;
  }> = [];
  if (env.SHYAKE_INVITES && env.SHYAKE_INVITES.trim() !== '') {
    rawInvites = JSON.parse(env.SHYAKE_INVITES) as typeof rawInvites;
  } else if (jsonCfg.invites) {
    rawInvites = jsonCfg.invites;
  }
  const invites = new Map<string, InviteConfig>();
  for (const inv of rawInvites) {
    if (
      typeof inv.code !== 'string' ||
      !isValidInviteCode(inv.code) ||
      !Number.isSafeInteger(inv.max_uses) ||
      inv.max_uses < 1
    ) {
      throw new Error('invalid invite configuration');
    }
    const expiresAt = inv.expires_at ?? 0;
    if (!Number.isSafeInteger(expiresAt) || expiresAt < 0) {
      throw new Error('invalid invite expires_at');
    }
    invites.set(inv.code, {
      code: inv.code,
      maxUses: inv.max_uses,
      expiresAt,
    });
  }

  const rateLimitDisabled =
    env.SHYAKE_RATE_LIMIT_DISABLED === 'true' ||
    jsonCfg.rate_limit_disabled === true;

  const adminToken =
    env.SHYAKE_ADMIN_TOKEN && env.SHYAKE_ADMIN_TOKEN.length > 0
      ? env.SHYAKE_ADMIN_TOKEN
      : null;

  return {
    host,
    registration: regRaw,
    invites,
    reservedLocals,
    federation: fedRaw,
    federationAllowlist,
    powBits,
    maxEnvelopeSize,
    maxMailboxBytes,
    devAllowHosts,
    rateLimitDisabled,
    adminToken,
    implementation: IMPLEMENTATION_NAME,
  };
}

/** Builds the public Instance Descriptor JSON payload (SPEC.md §4.1.10). */
export function buildDescriptor(
  config: InstanceConfig,
): Record<string, unknown> {
  return {
    protocol: 1,
    host: config.host,
    registration: config.registration,
    federation: config.federation,
    max_envelope_size: config.maxEnvelopeSize,
    pow_bits: config.powBits,
    implementation: config.implementation,
  };
}

/** Checks whether the federation policy allows exchanging traffic with host (§12.3). */
export function isFederationAllowed(
  host: string,
  config: InstanceConfig,
): boolean {
  if (config.federation === 'open') {
    return true;
  }
  if (config.federation === 'allowlist') {
    return config.federationAllowlist.has(host);
  }
  return false;
}

export type {InstanceDescriptor};
