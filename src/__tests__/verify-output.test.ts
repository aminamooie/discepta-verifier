/**
 * What verify's human output says, through the built CLI.
 *
 * - Every field the signature does not cover is listed: the count first, the fields of the
 *   certificate format next, then any field the file added. No field is left out; a value past
 *   200 characters is shortened, with its length. A value nested as deep as reading the file
 *   allows, 64 levels, is listed at its full path; one level more is refused when read.
 * - A passing --check-coherence says so, naming the document.
 * - A qualified pass says so first, and --quiet keeps it: a revoked key under
 *   --allow-revoked, a v1 or v2 certificate's unsigned fields, a pipeline_reproducible claim.
 *   --quiet also keeps where the keys came from and the fingerprint.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { runCli } from './helpers/cli.js';
import {
  DOCUMENT_TEXT,
  makeKey,
  manifestFor,
  seal,
  tempDir,
  v1Cert,
  v3Cert,
  writeJson,
  type TestKey,
} from './helpers/fixtures.js';

const REVOKED_AT = '2026-12-01T00:00:00.000Z';
const LEGACY_GAP = 'analysis.cert.v1 does not sign analysisId, issuedAt or any document field';

describe('built CLI: verify output', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;
  let revokedManifest: string;

  beforeAll(() => {
    dir = tempDir('verify-output');
    key = makeKey('key-output');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
    revokedManifest = writeJson(dir, 'keys-revoked.json', manifestFor([{ key, status: 'revoked', revokedAt: REVOKED_AT }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('lists every field the signature does not cover, even past 100 added ones, with the count first', () => {
    const cert = seal(v3Cert(), key) as unknown as Record<string, unknown>;
    const padded: Record<string, unknown> = {};
    for (let i = 0; i < 120; i += 1) padded[`filler${i}`] = i;
    Object.assign(padded, cert, { approvedBy: 'Board of Directors' });
    const { status, stdout } = runCli(['verify', writeJson(dir, 'padded.json', padded), '--manifest', manifestPath]);
    expect(status).toBe(0);
    // The format's own unsigned fields (documentId, filename, ingestedAt) and the 121 added ones.
    expect(stdout).toContain('Not covered by the signature (could have been changed after signing): 124 fields');
    expect(stdout).toContain('Not part of the certificate format: 121 fields');
    expect(stdout).toContain('approvedBy');
    expect(stdout).toContain('Board of Directors');
    expect(stdout).toContain('filler0');
    expect(stdout).toContain('filler119');
    // Fields of the format come before the added ones, whatever the file's order.
    expect(stdout.indexOf('document.filename')).toBeLessThan(stdout.indexOf('filler0'));
    expect(stdout).not.toContain('more (see --json)');
  });

  it('says in the first line of a pass how many fields are not signed, also with --quiet', () => {
    const firstLine = (cert: unknown, ...options: string[]) => {
      const { status, stdout } = runCli(['verify', writeJson(dir, 'first-line.json', cert), '--manifest', manifestPath, ...options]);
      expect(status).toBe(0);
      return stdout.split('\n')[0];
    };
    const signed = seal(v3Cert(), key) as unknown as Record<string, unknown> & { document: Record<string, unknown> };
    const three = '✓ Certificate verification successful. 3 fields are not signed and could have been changed';
    expect(firstLine(signed)).toBe(three);
    expect(firstLine(signed, '--quiet')).toBe(three);
    expect(firstLine({ ...signed, approvedBy: 'the board' }, '--quiet')).toBe(three.replace('3 fields', '4 fields'));

    // A file from which the unsigned fields were taken out still passes. The line follows the file.
    const { documentId, filename, ingestedAt, ...document } = signed.document;
    expect([documentId, filename, ingestedAt]).not.toContain(undefined);
    expect(firstLine({ ...signed, document: { ...document, filename } })).toBe(
      '✓ Certificate verification successful. 1 field is not signed and could have been changed'
    );
    expect(firstLine({ ...signed, document })).toBe('✓ Certificate verification successful');
  });

  it('shortens a value past 200 characters, giving its length, and --json gives it whole', () => {
    const long = 'x'.repeat(300);
    const certPath = writeJson(dir, 'long-value.json', { ...seal(v3Cert(), key), note: long });
    const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath]);
    expect(status).toBe(0);
    expect(stdout).toMatch(/\n +note +x{200}\.\.\. \(300 characters\)\n/);
    expect(stdout).not.toContain('x'.repeat(201));
    const json = JSON.parse(runCli(['verify', certPath, '--manifest', manifestPath, '--json']).stdout);
    expect(json.notCoveredBySignature.note).toBe(long);
  });

  it('lists a value nested 64 levels deep at its full path, in both outputs; one level more is refused (exit 2)', () => {
    const nest = (objects: number): unknown => {
      let deep: unknown = 'bottom';
      for (let i = 0; i < objects; i += 1) deep = { a: deep };
      return deep;
    };
    // The certificate is level 1, so 63 objects under "deep" reach level 64.
    const certPath = writeJson(dir, 'deep.json', { ...seal(v3Cert(), key), deep: nest(63) });
    const at = ['deep', ...Array<string>(63).fill('a')].join('.');
    const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath]);
    expect(status).toBe(0);
    expect(stdout).toContain(`${at}  bottom`);
    expect(stdout).not.toContain('not shown');
    const json = JSON.parse(runCli(['verify', certPath, '--manifest', manifestPath, '--json']).stdout);
    expect(json.notCoveredBySignature).toMatchObject({ [at]: 'bottom' });

    const tooDeep = writeJson(dir, 'too-deep.json', { ...seal(v3Cert(), key), deep: nest(64) });
    const refused = runCli(['verify', tooDeep, '--manifest', manifestPath]);
    expect(refused.status).toBe(2);
    expect(refused.stderr).toContain(`JSON nested deeper than 64 levels (at $.${at}, character `);
  });

  it('a passing --check-coherence says so, naming the document', () => {
    const docPath = join(dir, 'document.md');
    writeFileSync(docPath, DOCUMENT_TEXT);
    const certPath = writeJson(dir, 'coherent.json', seal(v3Cert(), key));
    const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', docPath]);
    expect(status).toBe(0);
    expect(stdout).toContain(`Verified:     review-record coherence against ${resolve(docPath)}`);
    const plain = runCli(['verify', certPath, '--manifest', manifestPath]);
    expect(plain.stdout).not.toContain('review-record coherence');

    const json = JSON.parse(runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', docPath, '--json']).stdout);
    expect(json.coherenceChecked).toBe(true);
    expect(json.coherenceDocument).toBe(resolve(docPath));
  });

  it('a run that finds the signing key reports it even when a later check fails', () => {
    const fingerprint = /"fingerprint": "sha256:[0-9a-f]{64}"/;
    const certPath = writeJson(dir, 'for-failures.json', seal(v3Cert(), key));
    // The document does not match: coherence fails after the key check (exit 3).
    const otherDoc = join(dir, 'other.md');
    writeFileSync(otherDoc, 'Some other document.');
    const coherence = runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', otherDoc]);
    expect(coherence.status).toBe(3);
    expect(coherence.stderr).toMatch(fingerprint);
    expect(coherence.stderr).toContain(`"path": "${manifestPath}"`);
    // A missing document fails after the key check too (exit 1).
    const missing = runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', join(dir, 'missing.md')]);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toMatch(fingerprint);
    // A signature by another key with the same keyId fails at the signature check (exit 3).
    const forged = writeJson(dir, 'forged.json', seal(v3Cert(), makeKey('key-output')));
    const signature = runCli(['verify', forged, '--manifest', manifestPath]);
    expect(signature.status).toBe(3);
    expect(signature.stderr).toMatch(fingerprint);
  });

  it('a v1 pass says up front what v1 does not sign', () => {
    const { status, stdout } = runCli(['verify', writeJson(dir, 'v1.json', seal(v1Cert(), key)), '--manifest', manifestPath]);
    expect(status).toBe(0);
    expect(stdout.split('\n')[0]).toBe(`! Signature and hashes check out, but ${LEGACY_GAP}`);
    expect(stdout).not.toContain('Certificate verification successful');
  });

  it('--allow-revoked says the check cannot tell a backdated forgery made with a stolen key', () => {
    const certPath = writeJson(dir, 'revoked-v3.json', seal(v3Cert(), key));
    const { status, stdout } = runCli(['verify', certPath, '--manifest', revokedManifest, '--allow-revoked']);
    expect(status).toBe(0);
    expect(stdout.split('\n')[0]).toBe('! Signature and hashes check out, but the signing key is revoked');
    expect(stdout).toContain('stolen key and a backdated issuedAt');
  });

  it('a signed pipeline_reproducible claim gets a plain notice that it is not checked', () => {
    const cert = v3Cert();
    cert.claimLevel = 'pipeline_reproducible';
    const { status, stdout } = runCli(['verify', writeJson(dir, 'reproducible.json', seal(cert, key)), '--manifest', manifestPath]);
    expect(status).toBe(0);
    expect(stdout).toContain("claimLevel pipeline_reproducible is the issuer's claim, and this verifier does not check it");
  });

  describe('--quiet', () => {
    it('keeps a revoked-key pass qualified, with the key source and fingerprint', () => {
      const certPath = writeJson(dir, 'quiet-revoked.json', seal(v3Cert(), key));
      const { status, stdout } = runCli(['verify', certPath, '--manifest', revokedManifest, '--allow-revoked', '--quiet']);
      expect(status).toBe(0);
      expect(stdout).toContain('! Signature and hashes check out, but the signing key is revoked');
      expect(stdout).toContain('stolen key and a backdated issuedAt');
      expect(stdout).toContain(`Keys from:   ${revokedManifest} (--manifest)`);
      expect(stdout).toContain('Fingerprint: sha256:');
      expect(stdout).not.toContain('Covered by the signature');
    });

    it('keeps a v1 pass qualified, with the warning as well as the first line', () => {
      const certPath = writeJson(dir, 'quiet-v1.json', seal(v1Cert(), key));
      const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath, '--quiet']);
      expect(status).toBe(0);
      expect(stdout.split('\n')[0]).toBe(`! Signature and hashes check out, but ${LEGACY_GAP}`);
      expect(stdout).toContain(
        "so the key-validity check compared the key's dates with an issuedAt the signature does not cover"
      );
      expect(stdout).toContain('Fingerprint: sha256:');
    });

    it('keeps the notices for a retiring key and a pipeline_reproducible claim', () => {
      const cert = v3Cert();
      cert.claimLevel = 'pipeline_reproducible';
      const certPath = writeJson(dir, 'quiet-notices.json', seal(cert, key));
      const retiring = writeJson(dir, 'keys-retiring.json', manifestFor([{ key, status: 'retiring' }]));
      const { status, stdout } = runCli(['verify', certPath, '--manifest', retiring, '--quiet']);
      expect(status).toBe(0);
      expect(stdout).toContain('! The signing key is retiring');
      expect(stdout).toContain("claimLevel pipeline_reproducible is the issuer's claim, and this verifier does not check it");
    });

    it('keeps the coherence line', () => {
      const docPath = join(dir, 'quiet-document.md');
      writeFileSync(docPath, DOCUMENT_TEXT);
      const certPath = writeJson(dir, 'quiet-coherent.json', seal(v3Cert(), key));
      const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', docPath, '--quiet']);
      expect(status).toBe(0);
      expect(stdout).toContain(`review-record coherence against ${resolve(docPath)}`);
    });

    it('prints a plain pass in three lines: the verdict, where the keys came from, the fingerprint', () => {
      const certPath = writeJson(dir, 'quiet-v3.json', seal(v3Cert(), key));
      const { status, stdout } = runCli(['verify', certPath, '--manifest', manifestPath, '--quiet']);
      expect(status).toBe(0);
      expect(stdout.trimEnd().split('\n')).toEqual([
        '✓ Certificate verification successful. 3 fields are not signed and could have been changed',
        `  Keys from:   ${manifestPath} (--manifest)`,
        expect.stringMatching(/^ {2}Fingerprint: sha256:[0-9a-f]{64}$/),
      ]);
    });
  });
});
