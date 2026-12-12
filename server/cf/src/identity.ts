import {hostOf, isAddress, isHost} from './address';
import {fromBase64url, toBase64url} from './bytes';
import {PUBLIC_KEY_SIZE} from './crypto';
import {JsonError, JsonValue, Members, parseJsonObject} from './json';
import {
  Endorsement,
  ReplacementStatement,
  decodeEndorsement,
  decodeReplacement,
} from './objects';

/** An Instance Descriptor (SPEC.md §4.1.10). */
export interface Descriptor {
  protocol: 1;
  host: string;
  registration: 'open' | 'invite' | 'closed';
  federation: 'open' | 'allowlist' | 'off';
  max_envelope_size: number;
  pow_bits: number;
  notify?: boolean;
  implementation?: string;
}

/** A body that is valid JSON but breaks a rule of its endpoint. */
export class BodyError extends Error {
  constructor(readonly reason: string) {
    super(reason);
  }
}

const REGISTRATION = ['open', 'invite', 'closed'];
const FEDERATION = ['open', 'allowlist', 'off'];

export function parseDescriptor(m: Members): Descriptor {
  const protocol = m.integer('protocol');
  const host = m.string('host');
  const registration = m.string('registration');
  const federation = m.string('federation');
  const maxEnvelopeSize = m.integer('max_envelope_size');
  const powBits = m.integer('pow_bits');
  const notify = m.boolean('notify', false);
  const implementation = m.string('implementation', false);
  if (!isHost(host)) throw new BodyError('noncanonical_address');
  if (
    protocol !== 1 ||
    !REGISTRATION.includes(registration) ||
    !FEDERATION.includes(federation) ||
    maxEnvelopeSize < 65536 ||
    maxEnvelopeSize > 786432 ||
    powBits < 16 ||
    powBits > 28
  ) {
    throw new BodyError('descriptor_value');
  }
  const d: Descriptor = {
    protocol,
    host,
    registration: registration as Descriptor['registration'],
    federation: federation as Descriptor['federation'],
    max_envelope_size: maxEnvelopeSize,
    pow_bits: powBits,
  };
  if (notify !== undefined) d.notify = notify;
  if (implementation !== undefined) d.implementation = implementation;
  return d;
}

/** The answer of `GET accounts/<address>` (SPEC.md §9.5.2). */
export interface Identity {
  address: string;
  identityKey: Uint8Array;
  recoveryKey: Uint8Array;
  endorsement: Endorsement;
  replacements: ReplacementStatement[];
  instance: Descriptor;
}

export function binary(v: string, length?: number): Uint8Array {
  const b = fromBase64url(v);
  if (b === null || (length !== undefined && b.length !== length)) {
    throw new JsonError('json_type');
  }
  return b;
}

/** Parses an identity answer for asked as a client does (SPEC.md §9.5.2). */
export function parseIdentity(body: Uint8Array, asked: string): Identity {
  const m = new Members(parseJsonObject(body));
  const address = m.string('address');
  const identityKey = binary(m.string('identity_key'), PUBLIC_KEY_SIZE);
  const recoveryKey = binary(m.string('recovery_key'), PUBLIC_KEY_SIZE);
  const endorsementRaw = binary(m.string('endorsement'));
  const replacementsRaw = m.array('replacements').map(stringOf);
  const links = m.array('links');
  const instance = parseDescriptor(m.object('instance'));
  if (!isAddress(address)) throw new BodyError('noncanonical_address');
  if (address !== asked || instance.host !== hostOf(asked)) {
    throw new BodyError('address_mismatch');
  }
  if (replacementsRaw.length > 64) throw new BodyError('list_too_long');
  checkLinks(links);
  return {
    address,
    identityKey,
    recoveryKey,
    endorsement: decodeEndorsement(endorsementRaw),
    replacements: replacementsRaw.map(r => decodeReplacement(binary(r))),
    instance,
  };
}

/**
 * Checks the links of an identity answer by the rules of SPEC.md §9.1 and
 * §9.5.2. The instance does not use them.
 */
function checkLinks(links: JsonValue[]) {
  if (links.length > 4) throw new BodyError('list_too_long');
  for (const l of links) {
    if (!(l instanceof Map)) throw new JsonError('json_type');
    const m = new Members(l);
    m.string('text');
    binary(m.string('identity_key'), PUBLIC_KEY_SIZE);
    binary(m.string('recovery_key'), PUBLIC_KEY_SIZE);
    binary(m.string('signature'));
    binary(m.string('openpgp_signature'));
  }
}

function stringOf(v: JsonValue): string {
  if (typeof v !== 'string') throw new JsonError('json_type');
  return v;
}

export interface StoredIdentity {
  address: string;
  identityKey: Uint8Array;
  recoveryKey: Uint8Array;
  endorsement: Uint8Array;
  replacements: Uint8Array[];
}

export function identityBody(s: StoredIdentity, instance: Descriptor) {
  return {
    address: s.address,
    identity_key: toBase64url(s.identityKey),
    recovery_key: toBase64url(s.recoveryKey),
    endorsement: toBase64url(s.endorsement),
    replacements: s.replacements.map(toBase64url),
    links: [],
    instance,
  };
}
