/**
 * Ed25519 signature verification, with the signature and key in canonical form only.
 *
 * tweetnacl checks the signature equation but accepts two things a verifier should not:
 * - Base64 that is not in canonical form. Node's decoder skips characters outside the
 *   alphabet, accepts missing padding and ignores stray bits in the last character, so many
 *   different strings decode to the same 64 bytes. Only the one canonical encoding (standard
 *   alphabet, padded, nothing else) is accepted here.
 * - A signature whose second half, S, is not below the group order L. Adding L to S gives a
 *   second valid-looking signature for the same message (RFC 8032, section 5.1.7, requires
 *   S < L). A signer never produces one.
 *
 * NOTE: We use Node Buffer/TextEncoder rather than tweetnacl-util so the CLI runs under
 * native ESM: tweetnacl-util only exposes a default export there, so named imports fail at
 * runtime.
 */

import nacl from 'tweetnacl';

/** The order of the Ed25519 base point: 2^252 + 27742317777372353535851937790883648493. */
export const ED25519_GROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;

/**
 * Decode `value` only if it is the canonical base64 encoding (standard alphabet, padded, no
 * other characters) of exactly `length` bytes. Returns null otherwise.
 */
export function decodeCanonicalBase64(value: unknown, length: number): Uint8Array | null {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== length || bytes.toString('base64') !== value) return null;
  return new Uint8Array(bytes);
}

/** S, the second half of a 64-byte signature, read as a little-endian integer. */
function signatureScalar(signature: Uint8Array): bigint {
  let s = 0n;
  for (let i = 63; i >= 32; i -= 1) s = (s << 8n) | BigInt(signature[i]);
  return s;
}

/**
 * Why a signature is not in canonical form, or null if it is: canonical base64 of 64 bytes,
 * with S below the group order.
 */
export function signatureEncodingProblem(signatureB64: unknown): string | null {
  if (typeof signatureB64 !== 'string') return 'the signature is not a string';
  const bytes = Buffer.from(signatureB64, 'base64');
  if (bytes.toString('base64') !== signatureB64) {
    return 'the signature is not canonical base64 (standard alphabet, padded, and no other characters)';
  }
  if (bytes.length !== 64) return `the signature decodes to ${bytes.length} bytes, not 64`;
  if (signatureScalar(new Uint8Array(bytes)) >= ED25519_GROUP_ORDER) {
    return 'S, the second half of the signature, is not below the group order L (RFC 8032, section 5.1.7)';
  }
  return null;
}

/**
 * Verify an Ed25519 signature. Never throws: returns false for any invalid input, including a
 * signature or key that is not in canonical form.
 *
 * @param payload - The signed string (its UTF-8 bytes are the message)
 * @param signatureB64 - Canonical base64 of the 64-byte signature
 * @param publicKeyB64 - Canonical base64 of the 32-byte public key
 */
export function verifySignature(payload: string, signatureB64: string, publicKeyB64: string): boolean {
  try {
    if (signatureEncodingProblem(signatureB64) !== null) return false;
    const signatureBytes = decodeCanonicalBase64(signatureB64, 64);
    const publicKeyBytes = decodeCanonicalBase64(publicKeyB64, 32);
    if (signatureBytes === null || publicKeyBytes === null) return false;
    return nacl.sign.detached.verify(new TextEncoder().encode(payload), signatureBytes, publicKeyBytes);
  } catch {
    return false;
  }
}
