/**
 * Ed25519 Signature Verification for CLI
 *
 * Provides cryptographic verification using tweetnacl.
 * Returns boolean results without throwing for invalid inputs.
 *
 * NOTE: We use Node Buffer/TextEncoder rather than tweetnacl-util so the
 * CLI runs under native ESM (the package is `"type": "module"`). The
 * tweetnacl-util package only exposes a default export under native ESM,
 * so named imports fail at runtime with
 * `SyntaxError: ... does not provide an export named 'decodeBase64'`.
 * Buffer + TextEncoder are stable Node-builtin alternatives.
 */

import nacl from 'tweetnacl';

const decodeUTF8 = (s: string): Uint8Array => new TextEncoder().encode(s);
const decodeBase64 = (s: string): Uint8Array =>
  new Uint8Array(Buffer.from(s, 'base64'));

/**
 * Verify an Ed25519 signature.
 *
 * This function never throws - it returns false for any invalid input
 * (malformed base64, wrong lengths, invalid signature, etc.).
 *
 * @param payload - The original signed string
 * @param signatureB64 - Base64-encoded signature (should be 88 chars for 64 bytes)
 * @param publicKeyB64 - Base64-encoded public key (should be 44 chars for 32 bytes)
 * @returns true if signature is valid, false otherwise
 */
export function verifySignature(
  payload: string,
  signatureB64: string,
  publicKeyB64: string
): boolean {
  try {
    const messageBytes = decodeUTF8(payload);
    const signatureBytes = decodeBase64(signatureB64);
    const publicKeyBytes = decodeBase64(publicKeyB64);

    // Validate lengths before attempting verification
    if (signatureBytes.length !== 64) {
      return false;
    }
    if (publicKeyBytes.length !== 32) {
      return false;
    }

    return nacl.sign.detached.verify(messageBytes, signatureBytes, publicKeyBytes);
  } catch {
    // Any error (invalid base64, etc.) means invalid signature
    return false;
  }
}
