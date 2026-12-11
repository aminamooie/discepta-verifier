/**
 * Revoked keys and the key's validity window.
 *
 * A revoked key fails by default (exit 4). --allow-revoked accepts it for a historical check,
 * reports it as revoked and when, and never prints an unqualified "verified". The certificate's
 * issuedAt must sit inside the key's window: not before createdAt, not at or after expiresAt,
 * and, for a revoked key accepted with --allow-revoked, not at or after revokedAt.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { checkKeyValidity } from '../lib/key-validity.js';
import { loadManifest, ManifestSchemaError, type PublicKeyEntry } from '../lib/manifest.js';
import { parseTimestamp } from '../lib/time.js';
import { runCli } from './helpers/cli.js';
import {
  DOCUMENT_TEXT,
  ISSUED_AT,
  KEY_CREATED_AT,
  makeKey,
  manifestFor,
  seal,
  tempDir,
  v1Cert,
  v3Cert,
  writeJson,
  type TestKey,
} from './helpers/fixtures.js';

const MS_BEFORE_ISSUED = '2026-06-20T11:59:59.999Z';
const MS_AFTER_ISSUED = '2026-06-20T12:00:00.001Z';

function ns(iso: string): bigint {
  return BigInt(Date.parse(iso)) * 1_000_000n;
}

describe('parseTimestamp()', () => {
  it('matches Date.parse for ordinary UTC timestamps', () => {
    for (const iso of ['1970-01-01T00:00:00Z', '2026-06-20T12:00:00.000Z', '2026-12-10T23:59:59.999Z']) {
      expect(parseTimestamp(iso)).toBe(ns(iso));
    }
    expect(parseTimestamp('1970-01-01T00:00:00Z')).toBe(0n);
  });

  it('reads a date alone as midnight UTC', () => {
    expect(parseTimestamp('2026-06-20')).toBe(ns('2026-06-20T00:00:00Z'));
  });

  it('applies zone offsets in both directions', () => {
    expect(parseTimestamp('2026-06-20T14:00:00+02:00')).toBe(ns('2026-06-20T12:00:00Z'));
    expect(parseTimestamp('2026-06-20T07:30:00-04:30')).toBe(ns('2026-06-20T12:00:00Z'));
    expect(parseTimestamp('2026-06-20T12:00Z')).toBe(ns('2026-06-20T12:00:00Z'));
    expect(parseTimestamp('2026-06-20t12:00:00z')).toBe(ns('2026-06-20T12:00:00Z'));
  });

  it('keeps fractions exactly, down to the nanosecond', () => {
    expect(parseTimestamp('1970-01-01T00:00:00.000000001Z')).toBe(1n);
    expect(parseTimestamp('1970-01-01T00:00:00.5Z')).toBe(500_000_000n);
    expect(parseTimestamp('1970-01-01T00:00:00.123456789Z')).toBe(123_456_789n);
  });

  it('does not move years 0-99 into the 1900s', () => {
    expect(parseTimestamp('0050-01-01')).toBe(ns('0050-01-01T00:00:00Z'));
    expect(parseTimestamp('0050-01-01')).not.toBe(parseTimestamp('1950-01-01'));
  });

  it('follows the leap-year rules', () => {
    expect(parseTimestamp('2024-02-29')).not.toBeNull();
    expect(parseTimestamp('2000-02-29')).not.toBeNull();
    expect(parseTimestamp('2025-02-29')).toBeNull();
    expect(parseTimestamp('1900-02-29')).toBeNull();
  });

  it('refuses everything else', () => {
    for (const bad of [
      '2026-02-30',
      '2026-04-31',
      '2026-13-01',
      '2026-00-10',
      '2026-06-00',
      '2026-06-20T24:00:00Z',
      '2026-06-20T12:60:00Z',
      '2026-06-20T12:00:60Z',
      '2026-06-20T12:00:00', // no zone: would mean local time
      '2026-06-20 12:00:00Z',
      '2026-06-20T12:00:00.1234567890Z', // 10 fraction digits
      '2026-06-20T12:00:00+24:00',
      '2026-06-20T12:00:00+02:60',
      '20260620',
      '',
      'yesterday',
      ' 2026-06-20',
    ]) {
      expect(parseTimestamp(bad), bad).toBeNull();
    }
    expect(parseTimestamp(1781956800000)).toBeNull();
    expect(parseTimestamp(null)).toBeNull();
    expect(parseTimestamp(undefined)).toBeNull();
  });
});

describe('checkKeyValidity()', () => {
  const base: PublicKeyEntry = {
    keyId: 'k1',
    algo: 'eddsa_ed25519',
    publicKeyBase64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    createdAt: KEY_CREATED_AT,
    status: 'active',
  };

  function code(key: PublicKeyEntry, issuedAt: string, allowRevoked = false): string {
    const result = checkKeyValidity(key, issuedAt, allowRevoked);
    return result.ok ? 'ok' : result.failure.code;
  }

  it('passes an active key inside its window', () => {
    expect(checkKeyValidity(base, ISSUED_AT, false)).toEqual({ ok: true, revoked: false });
  });

  it('window start is inclusive: issuedAt == createdAt passes, 1 ms earlier fails', () => {
    expect(code({ ...base, createdAt: ISSUED_AT }, ISSUED_AT)).toBe('ok');
    expect(code({ ...base, createdAt: MS_AFTER_ISSUED }, ISSUED_AT)).toBe('issued_before_key_created');
  });

  it('window end is exclusive: issuedAt == expiresAt fails, 1 ms before passes', () => {
    expect(code({ ...base, expiresAt: ISSUED_AT }, ISSUED_AT)).toBe('issued_at_or_after_key_expiry');
    expect(code({ ...base, expiresAt: MS_BEFORE_ISSUED }, ISSUED_AT)).toBe('issued_at_or_after_key_expiry');
    expect(code({ ...base, expiresAt: MS_AFTER_ISSUED }, ISSUED_AT)).toBe('ok');
  });

  it('compares at nanosecond precision', () => {
    expect(code({ ...base, createdAt: '2026-06-20T12:00:00.000000002Z' }, '2026-06-20T12:00:00.000000001Z')).toBe(
      'issued_before_key_created'
    );
  });

  it('fails a revoked key unless allowRevoked', () => {
    const revoked: PublicKeyEntry = { ...base, status: 'revoked' };
    const result = checkKeyValidity(revoked, ISSUED_AT, false);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure.code).toBe('key_revoked');
      expect(result.failure.details.revokedAt).toBe('not given in the manifest');
    }
    expect(checkKeyValidity(revoked, ISSUED_AT, true)).toEqual({ ok: true, revoked: true, revokedAt: undefined });
  });

  it('with allowRevoked, revocation end is exclusive: issuedAt == revokedAt fails, 1 ms before passes', () => {
    const revoked: PublicKeyEntry = { ...base, status: 'revoked' };
    expect(code({ ...revoked, revokedAt: ISSUED_AT }, ISSUED_AT, true)).toBe('issued_at_or_after_key_revocation');
    expect(code({ ...revoked, revokedAt: MS_AFTER_ISSUED }, ISSUED_AT, true)).toBe('ok');
    expect(checkKeyValidity({ ...revoked, revokedAt: MS_AFTER_ISSUED }, ISSUED_AT, true)).toEqual({
      ok: true,
      revoked: true,
      revokedAt: MS_AFTER_ISSUED,
    });
  });

  it('allowRevoked still enforces the createdAt/expiresAt window', () => {
    const revoked: PublicKeyEntry = { ...base, status: 'revoked', createdAt: MS_AFTER_ISSUED };
    expect(code(revoked, ISSUED_AT, true)).toBe('issued_before_key_created');
  });

  it('allowRevoked changes nothing for a key that is not revoked', () => {
    expect(checkKeyValidity(base, ISSUED_AT, true)).toEqual({ ok: true, revoked: false });
  });

  it('fails an issuedAt it cannot compare, whatever the key', () => {
    expect(code(base, 'June 20, 2026')).toBe('issued_at_unparseable');
    expect(code(base, '2026-06-20T12:00:00')).toBe('issued_at_unparseable');
  });
});

describe('manifest validation of key dates', () => {
  // A generated key: 32 zero bytes, used here before, is a point of small order, which the
  // manifest check refuses (see weak-keys.test.ts).
  const publicKeyBase64 = makeKey('k1').publicKeyBase64;

  function manifestWith(key: Record<string, unknown>): string {
    return JSON.stringify({
      manifestVersion: 'keys.v1',
      publishedAt: KEY_CREATED_AT,
      keys: [
        {
          keyId: 'k1',
          algo: 'eddsa_ed25519',
          publicKeyBase64,
          createdAt: KEY_CREATED_AT,
          status: 'active',
          ...key,
        },
      ],
    });
  }

  it.each([
    [{ createdAt: 'January 2026' }, 'createdAt must be an RFC 3339 timestamp'],
    [{ expiresAt: 'soon' }, 'expiresAt must be an RFC 3339 timestamp'],
    [{ expiresAt: KEY_CREATED_AT }, 'expiresAt must be later than createdAt'],
    [{ status: 'revoked', revokedAt: 'last week' }, 'revokedAt must be an RFC 3339 timestamp'],
    [{ status: 'active', revokedAt: ISSUED_AT }, "revokedAt is allowed only when status is 'revoked'"],
  ])('rejects %j', (key, message) => {
    expect(() => loadManifest(manifestWith(key))).toThrow(ManifestSchemaError);
    expect(() => loadManifest(manifestWith(key))).toThrow(message);
  });

  it('accepts a revoked key with a revokedAt, and an expiry after createdAt', () => {
    expect(() => loadManifest(manifestWith({ status: 'revoked', revokedAt: ISSUED_AT, expiresAt: '2027-01-01' }))).not.toThrow();
  });
});

describe('built CLI: revoked keys and the validity window', () => {
  let dir: string;
  let key: TestKey;
  let v1Path: string;
  let v3Path: string;

  beforeAll(() => {
    dir = tempDir('key-validity');
    key = makeKey('signing-key');
    v1Path = writeJson(dir, 'v1.json', seal(v1Cert(), key));
    v3Path = writeJson(dir, 'v3.json', seal(v3Cert(DOCUMENT_TEXT), key));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  let counter = 0;
  function manifest(options: { status?: 'active' | 'retiring' | 'revoked'; createdAt?: string; expiresAt?: string; revokedAt?: string }): string {
    counter += 1;
    return writeJson(dir, `keys-${counter}.json`, manifestFor([{ key, ...options }]));
  }

  function verify(cert: string, manifestPath: string, ...extra: string[]) {
    return runCli(['verify', cert, '--manifest', manifestPath, ...extra]);
  }

  function verifyJson(cert: string, manifestPath: string, ...extra: string[]) {
    const result = verify(cert, manifestPath, '--json', ...extra);
    return { status: result.status, json: JSON.parse(result.stdout) };
  }

  it('a revoked key fails by default with exit 4', () => {
    const revoked = manifest({ status: 'revoked', revokedAt: MS_AFTER_ISSUED });
    const human = verify(v3Path, revoked);
    expect(human.status).toBe(4);
    expect(human.stderr).toContain('The signing key is revoked');
    expect(human.stderr).toContain('--allow-revoked');
    expect(human.stdout).not.toContain('verification successful');

    const { status, json } = verifyJson(v3Path, revoked);
    expect(status).toBe(4);
    expect(json.error).toContain('The signing key is revoked');
    expect(json.exitCode).toBe(4);
    expect(json.details.reason).toBe('key_revoked');
    expect(json.details.revokedAt).toBe(MS_AFTER_ISSUED);
  });

  it('--allow-revoked passes a certificate issued before the revocation, qualified, with when', () => {
    const revoked = manifest({ status: 'revoked', revokedAt: MS_AFTER_ISSUED });
    const human = verify(v3Path, revoked, '--allow-revoked');
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('! Signature and hashes check out, but the signing key is revoked');
    expect(human.stdout).toContain(`The signing key is revoked (revokedAt: ${MS_AFTER_ISSUED})`);
    expect(human.stdout).toContain('Signing key: signing-key (revoked)');
    // Never an unqualified "verified": no success headline, no "Verified:" label.
    expect(human.stdout).not.toContain('verification successful');
    expect(human.stdout).not.toMatch(/^\s*(✓|Verified:)/m);

    const { status, json } = verifyJson(v3Path, revoked, '--allow-revoked');
    expect(status).toBe(0);
    expect(json.verdict).toBe('verified_with_revoked_key');
    expect(json.key.status).toBe('revoked');
    expect(json.key.revokedAt).toBe(MS_AFTER_ISSUED);
    expect(json.warnings.join('\n')).toContain('revoked');
  });

  it('--allow-revoked says so when the manifest gives no revocation time', () => {
    const human = verify(v3Path, manifest({ status: 'revoked' }), '--allow-revoked');
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('The signing key is revoked (revokedAt: not given in the manifest)');
  });

  it('--allow-revoked fails a certificate issued at or after the revocation (exit 4)', () => {
    for (const revokedAt of [ISSUED_AT, MS_BEFORE_ISSUED]) {
      const { status, json } = verifyJson(v3Path, manifest({ status: 'revoked', revokedAt }), '--allow-revoked');
      expect(status).toBe(4);
      expect(json.details.reason).toBe('issued_at_or_after_key_revocation');
    }
  });

  it('issuedAt before the key was created fails (exit 4); exactly at createdAt passes', () => {
    const early = verifyJson(v3Path, manifest({ createdAt: MS_AFTER_ISSUED }));
    expect(early.status).toBe(4);
    expect(early.json.details.reason).toBe('issued_before_key_created');
    expect(verify(v3Path, manifest({ createdAt: ISSUED_AT })).status).toBe(0);
  });

  it('issuedAt at or after the key expired fails (exit 4); 1 ms before expiry passes', () => {
    const atExpiry = verifyJson(v3Path, manifest({ expiresAt: ISSUED_AT }));
    expect(atExpiry.status).toBe(4);
    expect(atExpiry.json.details.reason).toBe('issued_at_or_after_key_expiry');
    expect(verify(v3Path, manifest({ expiresAt: MS_AFTER_ISSUED })).status).toBe(0);
  });

  it('a key that has since expired still verifies a certificate issued inside its window', () => {
    // The key expired on 2026-07-01, after the certificate (2026-06-20) and before today.
    const { status, json } = verifyJson(v3Path, manifest({ expiresAt: '2026-07-01T00:00:00Z' }));
    expect(status).toBe(0);
    expect(json.verdict).toBe('verified');
    expect(json.key.expiresAt).toBe('2026-07-01T00:00:00Z');
  });

  it('a bad signature is reported as exit 3 before any key-validity check', () => {
    const other = makeKey('signing-key');
    const forged = writeJson(dir, 'forged.json', seal(v3Cert(DOCUMENT_TEXT), other));
    expect(verify(forged, manifest({ status: 'revoked' })).status).toBe(3);
  });

  it('for v1 and v2 the output says the window was compared with an unsigned issuedAt', () => {
    const { status, json } = verifyJson(v1Path, manifest({}));
    expect(status).toBe(0);
    expect(json.warnings.join('\n')).toContain(
      "analysis.cert.v1 does not sign analysisId, issuedAt or any document field, so the key-validity check compared the key's dates with an issuedAt the signature does not cover"
    );

    const v3 = verifyJson(v3Path, manifest({}));
    expect(v3.json.warnings).toBeUndefined();
  });

  it('a retiring key passes with a visible warning', () => {
    const human = verify(v3Path, manifest({ status: 'retiring' }));
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('Certificate verification successful');
    expect(human.stdout).toContain('! The signing key is retiring');
  });

  it('the human output shows the key window', () => {
    const human = verify(v3Path, manifest({ expiresAt: '2027-01-01T00:00:00Z' }));
    expect(human.stdout).toContain(`Key window:  from ${KEY_CREATED_AT} until 2027-01-01T00:00:00Z`);
  });
});
