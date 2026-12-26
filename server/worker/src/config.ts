import {isHost} from './address';
import {utf8} from './bytes';
import {Descriptor} from './identity';
import {Members, parseJson} from './json';

export interface Invite {
  maxUses: number;
  expiresAt: number;
}

export interface Config {
  host: string;
  registration: Descriptor['registration'];
  invites: Map<string, Invite>;
  reservedLocals: Set<string>;
  federation: Descriptor['federation'];
  allowlist: Set<string>;
  powBits: number;
  maxEnvelopeSize: number;
  maxMailboxBytes: number;
  senderShareBytes: number;
  hostShareBytes: number;
  devAllowHosts: Set<string>;
  rateLimit: number;
  accountRateLimit: number;
  notify: boolean;
  notifyChannels: number;
  adminSecret: string;
}

export type ConfigEnv = Partial<Record<string, unknown>>;

export const IMPLEMENTATION = 'shyake-server-worker 0.1.0';

export class ConfigError extends Error {}

function text(env: ConfigEnv, name: string, fallback: string): string {
  const v = env[name];
  if (v === undefined || v === '') return fallback;
  if (typeof v !== 'string') throw new ConfigError(name);
  return v.trim();
}

function int(
  env: ConfigEnv,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const s = text(env, name, String(fallback));
  const n = /^[0-9]{1,16}$/.test(s) ? Number(s) : NaN;
  if (!(n >= min && n <= max)) throw new ConfigError(name);
  return n;
}

function shareOf(quota: number, percent: number): number {
  return Number((BigInt(quota) * BigInt(percent)) / 100n);
}

function list(env: ConfigEnv, name: string, valid: (s: string) => boolean) {
  const items = text(env, name, '')
    .split(/[\s,]+/)
    .filter(s => s !== '');
  if (!items.every(valid)) throw new ConfigError(name);
  return new Set(items);
}

function oneOf<T extends string>(
  env: ConfigEnv,
  name: string,
  fallback: T,
  values: readonly T[],
): T {
  const v = text(env, name, fallback);
  if (!(values as readonly string[]).includes(v)) throw new ConfigError(name);
  return v as T;
}

const inviteRe = /^[\x21-\x7e]{1,64}$/;

function invites(env: ConfigEnv): Map<string, Invite> {
  const out = new Map<string, Invite>();
  const raw = text(env, 'SHYAKE_INVITES', '[]');
  let items;
  try {
    items = parseJson(utf8(raw));
  } catch {
    throw new ConfigError('SHYAKE_INVITES');
  }
  if (!Array.isArray(items)) throw new ConfigError('SHYAKE_INVITES');
  for (const item of items) {
    if (!(item instanceof Map)) throw new ConfigError('SHYAKE_INVITES');
    const m = new Members(item);
    try {
      const code = m.string('code');
      const maxUses = m.integer('max_uses');
      const expiresAt = item.has('expires_at') ? m.integer('expires_at') : 0;
      if (!inviteRe.test(code) || out.has(code)) throw new Error();
      out.set(code, {maxUses, expiresAt});
    } catch {
      throw new ConfigError('SHYAKE_INVITES');
    }
  }
  return out;
}

const cache = new WeakMap<object, Config>();

export function loadConfig(env: ConfigEnv): Config {
  const hit = cache.get(env);
  if (hit) return hit;
  const host = text(env, 'SHYAKE_HOST', '');
  if (!isHost(host)) throw new ConfigError('SHYAKE_HOST');
  const maxMailboxBytes = int(
    env,
    'SHYAKE_MAX_MAILBOX_BYTES',
    64 << 20,
    1,
    Number.MAX_SAFE_INTEGER,
  );
  const cfg: Config = {
    host,
    registration: oneOf(env, 'SHYAKE_REGISTRATION', 'closed', [
      'open',
      'invite',
      'closed',
    ]),
    invites: invites(env),
    reservedLocals: list(env, 'SHYAKE_RESERVED_LOCALS', s =>
      /^[a-z0-9_]{4,32}$/.test(s),
    ),
    federation: oneOf(env, 'SHYAKE_FEDERATION', 'open', [
      'open',
      'allowlist',
      'off',
    ]),
    allowlist: list(env, 'SHYAKE_FEDERATION_ALLOWLIST', isHost),
    powBits: int(env, 'SHYAKE_POW_BITS', 22, 16, 28),
    maxEnvelopeSize: int(
      env,
      'SHYAKE_MAX_ENVELOPE_SIZE',
      262144,
      65536,
      786432,
    ),
    maxMailboxBytes,
    senderShareBytes: shareOf(
      maxMailboxBytes,
      int(env, 'SHYAKE_SENDER_SHARE_PERCENT', 25, 1, 100),
    ),
    hostShareBytes: shareOf(
      maxMailboxBytes,
      int(env, 'SHYAKE_HOST_SHARE_PERCENT', 50, 1, 100),
    ),
    devAllowHosts: list(env, 'SHYAKE_DEV_ALLOW_HOSTS', isHost),
    rateLimit: int(env, 'SHYAKE_RATE_LIMIT', 600, 0, 1e9),
    accountRateLimit: int(env, 'SHYAKE_ACCOUNT_RATE_LIMIT', 300, 0, 1e9),
    notify: oneOf(env, 'SHYAKE_NOTIFY', 'on', ['on', 'off']) === 'on',
    notifyChannels: int(env, 'SHYAKE_NOTIFY_CHANNELS', 8, 1, 1e6),
    adminSecret: text(env, 'SHYAKE_ADMIN_SECRET', ''),
  };
  cache.set(env, cfg);
  return cfg;
}

export function descriptor(cfg: Config): Descriptor {
  const d: Descriptor = {
    protocol: 1,
    host: cfg.host,
    registration: cfg.registration,
    federation: cfg.federation,
    max_envelope_size: cfg.maxEnvelopeSize,
    pow_bits: cfg.powBits,
  };
  if (cfg.notify) d.notify = true;
  d.implementation = IMPLEMENTATION;
  return d;
}

/** SPEC.md §12.3. */
export function federationAllows(cfg: Config, host: string): boolean {
  if (cfg.federation === 'open') return true;
  return cfg.federation === 'allowlist' && cfg.allowlist.has(host);
}
