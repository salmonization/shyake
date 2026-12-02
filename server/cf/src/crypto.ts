// SPEC.md §3.5, §5.1, §5.3, §5.6, DECISIONS.md D35.

/** ML-DSA-87 public key length in bytes (SPEC.md §5.1). */
export const ML_DSA_87_PUBLIC_KEY_LEN = 2592;

/** ML-DSA-87 signature length in bytes (SPEC.md §5.1). */
export const ML_DSA_87_SIGNATURE_LEN = 4627;

/** ML-KEM-1024 public key length in bytes (SPEC.md §5.1). */
export const ML_KEM_1024_PUBLIC_KEY_LEN = 1568;

/** ML-KEM-1024 ciphertext length in bytes (SPEC.md §5.1). */
export const ML_KEM_1024_CIPHERTEXT_LEN = 1568;

/** SHA-256 digest length in bytes (SPEC.md §5.1). */
export const SHA256_LEN = 32;

/** ML-DSA context strings and hash prefixes (SPEC.md §5.3). */
export const CTX_ENDORSEMENT = 'shyake/v1/endorsement';
export const CTX_ENVELOPE = 'shyake/v1/envelope';
export const CTX_BURN = 'shyake/v1/burn';
export const CTX_REPLACE = 'shyake/v1/replace';
export const CTX_REQUEST = 'shyake/v1/request';
export const PREFIX_FINGERPRINT = 'shyake/v1/fingerprint';
export const PREFIX_POW = 'shyake/v1/pow';

const textEncoder = new TextEncoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/** Computes SHA-256 over the concatenation of parts (SPEC.md §5.1). */
export async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const buf = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    buf.set(p, offset);
    offset += p.byteLength;
  }
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return new Uint8Array(digest);
}

/**
 * Verifies an ML-DSA-87 signature with a non-empty context string using the
 * Workers Web Crypto API (SPEC.md §3.5, §5.3, §5.6, DECISIONS.md D35).
 */
export async function verifyMlDsa87(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: string | Uint8Array,
): Promise<boolean> {
  const ctxBytes =
    typeof context === 'string' ? textEncoder.encode(context) : context;
  if (
    publicKey.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN ||
    signature.byteLength !== ML_DSA_87_SIGNATURE_LEN ||
    ctxBytes.byteLength === 0
  ) {
    return false;
  }
  try {
    // Workers webcrypto_modern_algorithms (FIPS 204 ML-DSA-87).
    const key = await crypto.subtle.importKey(
      'raw-public' as Parameters<SubtleCrypto['importKey']>[0],
      toArrayBuffer(publicKey),
      {name: 'ML-DSA-87'} as Parameters<SubtleCrypto['importKey']>[2],
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(
      {name: 'ML-DSA-87', context: ctxBytes} as Parameters<
        SubtleCrypto['verify']
      >[0],
      key,
      toArrayBuffer(signature),
      toArrayBuffer(message),
    );
  } catch {
    return false;
  }
}

/**
 * Compares two strings in constant time by comparing their SHA-256 digests so
 * neither content nor length leaks timing information.
 */
export async function timingSafeEqualStrings(
  a: string,
  b: string,
): Promise<boolean> {
  const ha = await sha256(textEncoder.encode(a));
  const hb = await sha256(textEncoder.encode(b));
  let diff = 0;
  for (let i = 0; i < ha.byteLength; i++) {
    diff |= ha[i]! ^ hb[i]!;
  }
  return diff === 0;
}

/** Returns n cryptographically secure random bytes (SPEC.md §5.2). */
export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}
