/**
 * Only the canonical form of a signature verifies.
 *
 * tweetnacl accepts a signature whose S has the group order L added to it, and Node's base64
 * decoder accepts many spellings of the same bytes (missing padding, stray characters, the
 * URL-safe alphabet, nonzero unused bits). Each gave a second form of a genuine signature
 * that verified. Now each fails with exit 3, and verifySignature() returns false for them.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import nacl from 'tweetnacl';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';
import {
  decodeCanonicalBase64,
  ED25519_GROUP_ORDER,
  signatureEncodingProblem,
  verifySignature,
} from '../lib/crypto.js';

const L = (1n << 252n) + 27742317777372353535851937790883648493n;

/** The signature with L added to S (little-endian bytes 32 to 63): the same signature, another form. */
function addGroupOrder(signatureB64: string): string {
  const bytes = Buffer.from(signatureB64, 'base64');
  let s = 0n;
  for (let i = 63; i >= 32; i -= 1) s = (s << 8n) | BigInt(bytes[i]);
  s += L;
  for (let i = 32; i < 64; i += 1) {
    bytes[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  expect(s).toBe(0n); // S + L still fits in 32 bytes
  return bytes.toString('base64');
}

/** Other spellings of the same 64 bytes that Node's decoder accepts. */
function respellings(signatureB64: string): Record<string, string> {
  expect(signatureB64.endsWith('==')).toBe(true);
  const body = signatureB64.slice(0, -2);
  const last = body[body.length - 1];
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  // The last character carries 2 bits of the final byte and 4 unused bits: set one unused bit.
  const stray = alphabet[alphabet.indexOf(last) | 1];
  const spellings: Record<string, string> = {
    unpadded: body,
    'trailing garbage': `${signatureB64}!!`,
    'a newline inside': `${signatureB64.slice(0, 40)}\n${signatureB64.slice(40)}`,
    'nonzero unused bits': `${body.slice(0, -1)}${stray}==`,
  };
  // The callers pick signatures that hold a + or /, so this spelling always differs.
  const urlSafe = signatureB64.replace(/\+/g, '-').replace(/\//g, '_');
  expect(urlSafe).not.toBe(signatureB64);
  spellings['URL-safe alphabet'] = urlSafe;
  return spellings;
}

/** A sealed v3 certificate whose signature holds a + or a /, so it has a URL-safe respelling. */
function sealWithPlusOrSlash(key: TestKey): ReturnType<typeof v3Cert> {
  for (let i = 0; i < 200; i += 1) {
    const cert = seal(Object.assign(v3Cert(), { analysisId: `analysis-${i}` }), key);
    if (/[+/]/.test(cert.verification.signature.signatureB64)) return cert;
  }
  throw new Error('no signature with + or / in 200 tries');
}

describe('built CLI: non-canonical signatures', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('signature-encoding');
    key = makeKey('key-signature');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function withSignature(signatureB64: string, name: string): string {
    const cert = sealWithPlusOrSlash(key);
    cert.verification.signature.signatureB64 = signatureB64;
    return writeJson(dir, name, cert);
  }

  it('the genuine signature verifies (exit 0)', () => {
    const cert = seal(v3Cert(), key);
    expect(runCli(['verify', writeJson(dir, 'genuine.json', cert), '--manifest', manifestPath]).status).toBe(0);
  });

  it('S + L, a second form of the same signature, fails (exit 3)', () => {
    const genuine = sealWithPlusOrSlash(key).verification.signature.signatureB64;
    const { status, stderr } = runCli(['verify', withSignature(addGroupOrder(genuine), 's-plus-l.json'), '--manifest', manifestPath]);
    expect(status).toBe(3);
    expect(stderr).toContain('Signature is not in canonical form');
    expect(stderr).toContain('not below the group order L');
  });

  it('every other spelling of the same signature bytes fails (exit 3)', () => {
    const genuine = sealWithPlusOrSlash(key).verification.signature.signatureB64;
    for (const [label, spelling] of Object.entries(respellings(genuine))) {
      expect(Buffer.from(spelling, 'base64').equals(Buffer.from(genuine, 'base64')), label).toBe(true);
      const { status, stderr } = runCli(['verify', withSignature(spelling, `respelled-${label.replace(/\W/g, '-')}.json`), '--manifest', manifestPath]);
      expect(status, label).toBe(3);
      expect(stderr, label).toContain('not canonical base64');
    }
  });
});

describe('signatureEncodingProblem() and verifySignature()', () => {
  const pair = nacl.sign.keyPair();
  const publicKeyB64 = Buffer.from(pair.publicKey).toString('base64');
  const sign = (text: string) =>
    Buffer.from(nacl.sign.detached(new TextEncoder().encode(text), pair.secretKey)).toString('base64');
  // A message whose signature holds a + or /, so it has a URL-safe respelling.
  let message = '';
  for (let i = 0; i < 200 && !/[+/]/.test(sign(message)); i += 1) message = `sha256:${i}`;
  const genuine = sign(message);

  it('accepts the genuine signature', () => {
    expect(signatureEncodingProblem(genuine)).toBeNull();
    expect(verifySignature(message, genuine, publicKeyB64)).toBe(true);
  });

  it('exports the Ed25519 group order', () => {
    expect(ED25519_GROUP_ORDER).toBe(L);
  });

  it('rejects S + L, which tweetnacl alone accepts', () => {
    const malleated = addGroupOrder(genuine);
    expect(nacl.sign.detached.verify(new TextEncoder().encode(message), Buffer.from(malleated, 'base64'), pair.publicKey)).toBe(true);
    expect(signatureEncodingProblem(malleated)).toContain('not below the group order L');
    expect(verifySignature(message, malleated, publicKeyB64)).toBe(false);
  });

  it('rejects every non-canonical spelling, and wrong lengths', () => {
    for (const [label, spelling] of Object.entries(respellings(genuine))) {
      expect(signatureEncodingProblem(spelling), label).toContain('not canonical base64');
      expect(verifySignature(message, spelling, publicKeyB64), label).toBe(false);
    }
    expect(signatureEncodingProblem(Buffer.alloc(63).toString('base64'))).toBe('the signature decodes to 63 bytes, not 64');
    expect(signatureEncodingProblem(42)).toBe('the signature is not a string');
  });

  it('decodeCanonicalBase64() takes only canonical base64 of the stated length', () => {
    expect(decodeCanonicalBase64(publicKeyB64, 32)).toEqual(new Uint8Array(pair.publicKey));
    expect(decodeCanonicalBase64(publicKeyB64.replace(/=+$/, ''), 32)).toBeNull();
    expect(decodeCanonicalBase64(publicKeyB64, 31)).toBeNull();
    expect(decodeCanonicalBase64('AAAA', 3)).toEqual(new Uint8Array(3));
    expect(decodeCanonicalBase64(null, 32)).toBeNull();
  });

  it('verifySignature() refuses a public key that is not canonical base64', () => {
    expect(verifySignature(message, genuine, publicKeyB64.replace(/=+$/, ''))).toBe(false);
  });
});
