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
 * - A public key that is one of the eight points of small order, or that is not a canonical
 *   encoding. Under such a key a signature can be made with no private key at all: with the
 *   identity point, R = identity and S = 0 verify every message. See publicKeyProblem.
 *
 * NOTE: We use Node Buffer/TextEncoder rather than tweetnacl-util so the CLI runs under
 * native ESM: tweetnacl-util only exposes a default export there, so named imports fail at
 * runtime.
 */

import nacl from 'tweetnacl';

/** The order of the Ed25519 base point: 2^252 + 27742317777372353535851937790883648493. */
export const ED25519_GROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;

/** p = 2^255 - 19, the prime of the field the curve is defined over. */
export const ED25519_FIELD_PRIME = (1n << 255n) - 19n;

/**
 * The canonical encodings (hex) of the eight points of small order, the curve's 8-torsion,
 * with the order of each: the identity, one point of order 2, two of order 4 and four of
 * order 8. Under a public key at one of these points, R = identity and S = 0 verify every
 * message whose hash the point's order divides: for the identity, every message.
 */
export const SMALL_ORDER_POINTS: ReadonlyMap<string, number> = new Map([
  ['0100000000000000000000000000000000000000000000000000000000000000', 1],
  ['ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 2],
  ['0000000000000000000000000000000000000000000000000000000000000000', 4],
  ['0000000000000000000000000000000000000000000000000000000000000080', 4],
  ['26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 8],
  ['26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85', 8],
  ['c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 8],
  ['c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa', 8],
]);

/**
 * Why a 32-byte Ed25519 public key is refused, or null if it is not. Refused:
 * - an encoding that is not canonical (RFC 8032, section 5.1.3): its y coordinate, the low
 *   255 bits read as a little-endian integer, is not below p; or x is 0 (y is 1 or p - 1) and
 *   the sign bit, the top bit, is set. tweetnacl reads such an encoding as the point it
 *   spells another way, and these rules cover all six such spellings of small-order points;
 * - one of the eight points of small order (SMALL_ORDER_POINTS).
 * A key of mixed order, a point of large order plus a small-order part, is not checked:
 * signing under it still needs the private scalar of its large-order part. A key a signer
 * generates, the base point times a secret scalar, is a canonical point of large order, so
 * it is never refused.
 */
export function publicKeyProblem(publicKey: Uint8Array): string | null {
  if (publicKey.length !== 32) return `it is ${publicKey.length} bytes, not 32`;
  let y = 0n;
  for (let i = 31; i >= 0; i -= 1) y = (y << 8n) | BigInt(i === 31 ? publicKey[i] & 0x7f : publicKey[i]);
  if (y >= ED25519_FIELD_PRIME) {
    return 'it is not a canonical encoding: its y coordinate is not below p = 2^255 - 19 (RFC 8032, section 5.1.3)';
  }
  if ((publicKey[31] & 0x80) !== 0 && (y === 1n || y === ED25519_FIELD_PRIME - 1n)) {
    return 'it is not a canonical encoding: x is 0 but the sign bit is set (RFC 8032, section 5.1.3)';
  }
  const order = SMALL_ORDER_POINTS.get(Buffer.from(publicKey).toString('hex'));
  if (order !== undefined) {
    const point = order === 1 ? 'the identity point' : `a point of order ${order}`;
    return `it is ${point}, one of the eight points of small order, under which a signature can be made without any private key`;
  }
  return null;
}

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
 * signature or key that is not in canonical form, and a key publicKeyProblem refuses.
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
    if (publicKeyProblem(publicKeyBytes) !== null) return false;
    return nacl.sign.detached.verify(new TextEncoder().encode(payload), signatureBytes, publicKeyBytes);
  } catch {
    return false;
  }
}
