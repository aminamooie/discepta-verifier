/**
 * Tests for Ed25519 verification
 */

import { describe, it, expect } from 'vitest';
import { verifySignature } from '../lib/crypto.js';
import nacl from 'tweetnacl';

// Use Node Buffer instead of tweetnacl-util — the runtime CLI dropped
// that dependency (named exports fail under native ESM), so the test
// must not depend on it either.
const encodeBase64 = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString('base64');

describe('verifySignature', () => {
  // Generate a test keypair for signing
  const keypair = nacl.sign.keyPair();
  const publicKeyB64 = encodeBase64(keypair.publicKey);
  const secretKey = keypair.secretKey;

  function signMessage(message: string): string {
    const messageBytes = new TextEncoder().encode(message);
    const signature = nacl.sign.detached(messageBytes, secretKey);
    return encodeBase64(signature);
  }

  it('returns true for valid signature', () => {
    const message = 'test message';
    const signatureB64 = signMessage(message);

    const result = verifySignature(message, signatureB64, publicKeyB64);
    expect(result).toBe(true);
  });

  it('returns false for tampered message', () => {
    const originalMessage = 'original message';
    const signatureB64 = signMessage(originalMessage);

    const result = verifySignature('tampered message', signatureB64, publicKeyB64);
    expect(result).toBe(false);
  });

  it('returns false for wrong public key', () => {
    const message = 'test message';
    const signatureB64 = signMessage(message);

    const wrongKeypair = nacl.sign.keyPair();
    const wrongKeyB64 = encodeBase64(wrongKeypair.publicKey);

    const result = verifySignature(message, signatureB64, wrongKeyB64);
    expect(result).toBe(false);
  });

  it('returns false for invalid base64 signature', () => {
    const result = verifySignature('message', '!!!invalid!!!', publicKeyB64);
    expect(result).toBe(false);
  });

  it('returns false for invalid base64 public key', () => {
    const message = 'test message';
    const signatureB64 = signMessage(message);

    const result = verifySignature(message, signatureB64, '!!!invalid!!!');
    expect(result).toBe(false);
  });

  it('returns false for wrong length signature', () => {
    const result = verifySignature('message', 'dG9vIHNob3J0', publicKeyB64);
    expect(result).toBe(false);
  });

  it('returns false for wrong length public key', () => {
    const message = 'test message';
    const signatureB64 = signMessage(message);

    const result = verifySignature(message, signatureB64, 'dG9vIHNob3J0');
    expect(result).toBe(false);
  });
});
