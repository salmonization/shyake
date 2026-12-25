import {isAddress} from './address';
import {toBase64url, utf8} from './bytes';
import {
  FingerprintHex,
  PUBLIC_KEY_SIZE,
  fingerprint,
  fingerprintHex,
  verify,
} from './crypto';
import {JsonError, JsonValue, Members, binary} from './json';
import {ReplacementStatement} from './objects';

/** SPEC.md §8.7 and §9.5.12. */
export const MAX_LINKS = 4;
export const MAX_OPENPGP_SIGNATURE = 8192;

/** SPEC.md §8.7. */
export interface Link {
  text: string;
  identityKey: Uint8Array;
  recoveryKey: Uint8Array;
  signature: Uint8Array;
  openpgpSignature: Uint8Array;
}

/** SPEC.md §9.5.2 and §9.5.12. */
export class TooManyLinks extends Error {}

/** SPEC.md §9.1 and §9.5.12. */
export function parseLinks(list: JsonValue[]): Link[] {
  if (list.length > MAX_LINKS) throw new TooManyLinks();
  return list.map(l => {
    if (!(l instanceof Map)) throw new JsonError('json_type');
    const m = new Members(l);
    return {
      text: m.string('text'),
      identityKey: binary(m.string('identity_key'), PUBLIC_KEY_SIZE),
      recoveryKey: binary(m.string('recovery_key'), PUBLIC_KEY_SIZE),
      signature: binary(m.string('signature')),
      openpgpSignature: binary(m.string('openpgp_signature')),
    };
  });
}

export function linkJson(l: Link) {
  return {
    text: l.text,
    identity_key: toBase64url(l.identityKey),
    recovery_key: toBase64url(l.recoveryKey),
    signature: toBase64url(l.signature),
    openpgp_signature: toBase64url(l.openpgpSignature),
  };
}

const textRe =
  /^SHYAKE IDENTITY LINK\naddress: ([^\n]+)\nfingerprint: ([0-9a-f]{64})\nopenpgp: (?:[0-9A-F]{40}|[0-9A-F]{64})\n$/;

/** SPEC.md §8.7. */
export function parseLinkText(
  text: string,
): {address: string; fingerprint: string} | null {
  const m = textRe.exec(text);
  if (m === null || !isAddress(m[1])) return null;
  return {address: m[1], fingerprint: m[2]};
}

export type LinkReason =
  | 'link_text'
  | 'address_mismatch'
  | 'fingerprint_mismatch'
  | 'not_account_identity'
  | 'openpgp_signature_length'
  | 'signature_invalid';

/** SPEC.md §9.5.12. */
export function accountFingerprints(
  current: Uint8Array,
  statements: Pick<ReplacementStatement, 'oldFingerprint'>[],
): Set<FingerprintHex> {
  return new Set(
    [current, ...statements.map(s => s.oldFingerprint)].map(fingerprintHex),
  );
}

/** SPEC.md §9.5.12. */
export async function checkLinkToStore(
  account: string,
  l: Link,
  known: ReadonlySet<FingerprintHex>,
): Promise<LinkReason | null> {
  const t = parseLinkText(l.text);
  if (t === null) return 'link_text';
  if (t.address !== account) return 'address_mismatch';
  const fp = fingerprintHex(await fingerprint(l.identityKey, l.recoveryKey));
  if (fp !== t.fingerprint) return 'fingerprint_mismatch';
  if (!known.has(fp)) return 'not_account_identity';
  const n = l.openpgpSignature.length;
  if (n < 1 || n > MAX_OPENPGP_SIGNATURE) return 'openpgp_signature_length';
  if (
    !(await verify(l.identityKey, utf8(l.text), l.signature, 'shyake/v1/link'))
  ) {
    return 'signature_invalid';
  }
  return null;
}
