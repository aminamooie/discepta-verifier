/**
 * keys list shows every key verify could use, through the built CLI.
 *
 * verify still accepts an expired key for certificates issued inside its window, and a
 * revoked key with --allow-revoked, so keys list never hides either: it lists and marks them.
 * It prints no manifest "Hash:" line: that value depended on the user's locale.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';

describe('built CLI: keys list', () => {
  let dir: string;
  let expired: TestKey;
  let revoked: TestKey;
  let current: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('keys-list');
    expired = makeKey('old-key');
    revoked = makeKey('revoked-key');
    current = makeKey('current-key');
    manifestPath = writeJson(
      dir,
      'keys.json',
      manifestFor([
        { key: expired, createdAt: '2026-01-01T00:00:00.000Z', expiresAt: '2026-07-01T00:00:00.000Z' },
        { key: revoked, status: 'revoked', revokedAt: '2026-08-01T00:00:00.000Z' },
        { key: current },
      ])
    );
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('verify still accepts the expired key for a certificate issued inside its window (exit 0)', () => {
    // The fixtures' certificates are issued on 2026-06-20, before the key expired.
    const certPath = writeJson(dir, 'old.json', seal(v3Cert(), expired));
    expect(runCli(['verify', certPath, '--manifest', manifestPath]).status).toBe(0);
  });

  it('lists every key, marking the expired and the revoked ones', () => {
    const { status, stdout } = runCli(['keys', 'list', '--manifest', manifestPath]);
    expect(status).toBe(0);
    expect(stdout).toContain('Keys:      3');
    expect(stdout).toContain('old-key');
    expect(stdout).toContain('active, expired (expired: verify still accepts it for certificates issued before its expiry)');
    expect(stdout).toContain('revoked (verify accepts it only with --allow-revoked)');
    expect(stdout).toContain('current-key');
  });

  it('--json carries every key, with expired as a field', () => {
    const { status, stdout } = runCli(['keys', 'list', '--manifest', manifestPath, '--json']);
    expect(status).toBe(0);
    const listed = JSON.parse(stdout);
    expect(listed.keyCount).toBe(3);
    expect(listed.keys.map((k: { keyId: string; expired: boolean }) => [k.keyId, k.expired])).toEqual([
      ['old-key', true],
      ['revoked-key', false],
      ['current-key', false],
    ]);
    expect(listed).not.toHaveProperty('manifestHash');
  });

  it('prints no manifest hash', () => {
    expect(runCli(['keys', 'list', '--manifest', manifestPath]).stdout).not.toContain('Hash:');
  });
});
