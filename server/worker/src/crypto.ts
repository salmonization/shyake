import {utf8} from './bytes';

export const PUBLIC_KEY_SIZE = 2592;
export const SIGNATURE_SIZE = 4627;

/** The ML-DSA context labels of SPEC.md §5.3. */
export type SignatureContext =
  | 'shyake/v1/endorsement'
  | 'shyake/v1/envelope'
  | 'shyake/v1/burn'
  | 'shyake/v1/replace'
  | 'shyake/v1/request'
  | 'shyake/v1/link'
  | 'shyake/v1/notify';

/**
 * Verifies a pure ML-DSA-87 signature with its context (SPEC.md §5.6). This
 * is the only caller of ML-DSA in the server (D35): the Web Crypto API of
 * workerd, behind the `webcrypto_modern_algorithms` compatibility flag.
 */
export async function verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: SignatureContext,
): Promise<boolean> {
  return verifyWithContext(publicKey, message, signature, utf8(context));
}

/** Verifies with any non-empty context: for the vectors of FIPS 204. */
export async function verifyWithContext(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array,
): Promise<boolean> {
  if (context.length === 0) return false;
  if (publicKey.length !== PUBLIC_KEY_SIZE) return false;
  if (signature.length !== SIGNATURE_SIZE) return false;
  try {
    const key = await crypto.subtle.importKey(
      'raw-public',
      publicKey,
      {name: 'ML-DSA-87'},
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(
      {name: 'ML-DSA-87', context},
      key,
      signature,
      message,
    );
  } catch {
    return false;
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

const fingerprintLabel = utf8('shyake/v1/fingerprint');

/** SPEC.md §5.7. */
export function fingerprint(
  identityKey: Uint8Array,
  recoveryKey: Uint8Array,
): Promise<Uint8Array> {
  const b = new Uint8Array(fingerprintLabel.length + 2 * PUBLIC_KEY_SIZE);
  b.set(fingerprintLabel);
  b.set(identityKey, fingerprintLabel.length);
  b.set(recoveryKey, fingerprintLabel.length + PUBLIC_KEY_SIZE);
  return sha256(b);
}
