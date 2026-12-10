/**
 * A key manifest must be well formed and must not contradict itself.
 *
 * verify checks a signature with the entry whose keyId the certificate names. A manifest that
 * lists a keyId twice (say active, then revoked), lists one public key under two keyIds (one
 * revoked, one active), holds a public key that is not 32 bytes of canonical base64, or a
 * keyId that is not a non-empty string, is invalid: exit 7 for verify and for keys list.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';
import { validateManifestStructure } from '../lib/manifest.js';

type Manifest = { keys: Array<Record<string, unknown>> } & Record<string, unknown>;

describe('built CLI: manifests that contradict themselves or hold malformed keys', () => {
  let dir: string;
  let key: TestKey;
  let certPath: string;

  beforeAll(() => {
    dir = tempDir('manifest-integrity');
    key = makeKey('key-1');
    certPath = writeJson(dir, 'cert.json', seal(v3Cert(), key));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function expectInvalid(name: string, manifest: unknown, message: string): void {
    const path = writeJson(dir, name, manifest);
    const verify = runCli(['verify', certPath, '--manifest', path]);
    expect(verify.status, `${name}: verify`).toBe(7);
    expect(verify.stderr, name).toContain(message);
    expect(runCli(['keys', 'list', '--manifest', path]).status, `${name}: keys list`).toBe(7);
  }

  it('the well-formed manifest verifies the certificate (exit 0)', () => {
    expect(runCli(['verify', certPath, '--manifest', writeJson(dir, 'good.json', manifestFor([{ key }]))]).status).toBe(0);
  });

  it('the same keyId listed twice fails, in either order (exit 7)', () => {
    const revokedAt = '2026-06-01T00:00:00.000Z';
    expectInvalid(
      'same-id-active-revoked.json',
      manifestFor([{ key }, { key, status: 'revoked', revokedAt }]),
      'keys[1].keyId repeats keys[0].keyId'
    );
    expectInvalid(
      'same-id-revoked-active.json',
      manifestFor([{ key, status: 'revoked', revokedAt }, { key }]),
      'keys[1].keyId repeats keys[0].keyId'
    );
    const other = makeKey('key-1');
    expectInvalid('same-id-other-key.json', manifestFor([{ key: other }, { key }]), 'keys[1].keyId repeats keys[0].keyId');
  });

  it('the same public key under two keyIds fails, so a revoked key cannot return under an alias (exit 7)', () => {
    const alias = { ...key, keyId: 'key-1-alias' };
    expectInvalid(
      'revoked-key-active-alias.json',
      manifestFor([{ key, status: 'revoked', revokedAt: '2026-06-01T00:00:00.000Z' }, { key: alias }]),
      'keys[1] has the same public key as keys[0]'
    );
  });

  it('a public key that is not canonical base64 of 32 bytes fails (exit 7)', () => {
    const cases: Record<string, string> = {
      'three bytes': 'AAAA',
      '31 bytes': Buffer.alloc(31).toString('base64'),
      '33 bytes': Buffer.alloc(33).toString('base64'),
      unpadded: key.publicKeyBase64.replace(/=+$/, ''),
      'not base64': 'not base64 at all!',
    };
    for (const [label, publicKeyBase64] of Object.entries(cases)) {
      const manifest = manifestFor([{ key }]) as Manifest;
      manifest.keys[0].publicKeyBase64 = publicKeyBase64;
      expectInvalid(`public-key-${label.replace(/\W/g, '-')}.json`, manifest, 'keys[0].publicKeyBase64 must be canonical base64');
    }
  });

  it('a keyId that is a number or empty fails (exit 7)', () => {
    for (const keyId of [42, '']) {
      const manifest = manifestFor([{ key }]) as Manifest;
      manifest.keys[0].keyId = keyId;
      expectInvalid(`key-id-${String(keyId) || 'empty'}.json`, manifest, 'keys[0].keyId must be a non-empty string');
    }
  });

  it('an entry that is not an object fails (exit 7)', () => {
    const manifest = manifestFor([{ key }]) as Manifest;
    (manifest.keys as unknown[]).push(null);
    expectInvalid('null-entry.json', manifest, 'keys[1] must be an object');
  });
});

describe('validateManifestStructure()', () => {
  it('accepts several distinct keys', () => {
    expect(validateManifestStructure(manifestFor([{ key: makeKey('a') }, { key: makeKey('b') }]))).toEqual({
      valid: true,
      errors: [],
    });
  });

  it('rejects a manifest that is not an object', () => {
    for (const value of [null, [], 'keys', 3]) {
      expect(validateManifestStructure(value).valid).toBe(false);
    }
  });
});
