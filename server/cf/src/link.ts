import {isAddress} from './address';
import {toBase64url, toHex, utf8} from './bytes';
import {PUBLIC_KEY_SIZE, fingerprint, verify} from './crypto';
import {JsonError, JsonValue, Members, binary} from './json';

/** SPEC.md §8.7 and §9.5.12. */
export const MAX_LINKS = 4;
export const MAX_OPENPGP_SIGNATURE = 8192;

/** A link to an OpenPGP key, as `GET accounts` carries it (SPEC.md §8.7). */
export interface Link {
  text: string;
  identityKey: Uint8Array;
  recoveryKey: Uint8Array;
  signature: Uint8Array;
  openpgpSignature: Uint8Array;
}

/** More links than SPEC.md §9.5.2 and §9.5.12 allow. */
export class TooManyLinks extends Error {}

/**
 * Reads a list of links by the rules of SPEC.md §9.1. The count comes before
 * the members of each link (SPEC.md §9.5.12).
 */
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

/** The address and fingerprint of a link text of SPEC.md §8.7, or null. */
export function parseLinkText(
  text: string,
): {address: string; fingerprint: string} | null {
  const m = textRe.exec(text);
  if (m === null || !isAddress(m[1])) return null;
  return {address: m[1], fingerprint: m[2]};
}

/** The reasons of conformance/vectors/link.json. */
export type LinkReason =
  | 'link_text'
  | 'address_mismatch'
  | 'fingerprint_mismatch'
  | 'not_account_identity'
  | 'openpgp_signature_length'
  | 'signature_invalid';

/**
 * The checks of SPEC.md §9.5.12 on a link that account stores. known holds
 * the account's current fingerprint and the `old_fingerprint` of each of its
 * statements, in lowercase hex. The ML-DSA signature comes last, as the
 * costliest check.
 */
export async function checkLinkToStore(
  account: string,
  l: Link,
  known: ReadonlySet<string>,
): Promise<LinkReason | null> {
  const t = parseLinkText(l.text);
  if (t === null) return 'link_text';
  if (t.address !== account) return 'address_mismatch';
  const fp = toHex(await fingerprint(l.identityKey, l.recoveryKey));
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
