/**
 * Reading certificates and key manifests strictly, through the built CLI.
 *
 * JSON.parse keeps the last of two members with the same name, reads 1e400 as Infinity
 * (which canonical JSON writes as null) and reads 9007199254740993 as 9007199254740992. Each
 * let a certificate verify while its text said something else. The verifier now rejects them:
 * exit 2 for a certificate, exit 7 for a manifest.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';

const BS = '\\';

describe('built CLI: strict reading of certificates and manifests', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('strict-input');
    key = makeKey('key-strict');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function writeText(name: string, text: string): string {
    const path = join(dir, name);
    writeFileSync(path, text);
    return path;
  }

  /** A sealed v3 certificate as pretty JSON text. */
  function sealedText(edit?: (cert: ReturnType<typeof v3Cert>) => void): string {
    const cert = v3Cert();
    edit?.(cert);
    return JSON.stringify(seal(cert, key), null, 2);
  }

  /** The text with a forged first title placed before the real one, which JSON.parse would keep. */
  function withShadowedTitle(text: string, name: string): string {
    const real = '"title": "A claim"';
    expect(text).toContain(real);
    return text.replace(real, `${name}: "No issues found",\n        ${real}`);
  }

  it('the unaltered certificate verifies (exit 0)', () => {
    expect(runCli(['verify', writeText('plain.json', sealedText()), '--manifest', manifestPath]).status).toBe(0);
  });

  it('a member name given twice in a certificate fails (exit 2)', () => {
    const path = writeText('duplicate-title.json', withShadowedTitle(sealedText(), '"title"'));
    const { status, stderr } = runCli(['verify', path, '--manifest', manifestPath]);
    expect(status).toBe(2);
    expect(stderr).toContain('Duplicate member name "title"');
  });

  it('the second name may be spelled with an escape: still the same name (exit 2)', () => {
    const path = writeText('escaped-title.json', withShadowedTitle(sealedText(), `"${BS}u0074itle"`));
    const { status, stderr } = runCli(['verify', path, '--manifest', manifestPath]);
    expect(status).toBe(2);
    expect(stderr).toContain('Duplicate member name "title"');
  });

  it('a number too large to read fails, even where JSON.parse would read it as null (exit 2)', () => {
    const text = sealedText();
    expect(text).toContain('"rejection_reason": null');
    const path = writeText('overflow.json', text.replace('"rejection_reason": null', '"rejection_reason": 1e400'));
    const { status, stderr } = runCli(['verify', path, '--manifest', manifestPath]);
    expect(status).toBe(2);
    expect(stderr).toContain('1e400');
  });

  it('an integer beyond 2^53 - 1 in the findings that would read back as another number fails (exit 2)', () => {
    const text = sealedText((cert) => {
      cert.findingsCore.metrics.riskScore = 9007199254740992;
    });
    expect(text).toContain('9007199254740992');
    // The issuer writes the value as JavaScript does: that form verifies.
    expect(runCli(['verify', writeText('big-canonical.json', text), '--manifest', manifestPath]).status).toBe(0);
    const path = writeText('big-other-digits.json', text.replace('9007199254740992', '9007199254740993'));
    const { status, stderr } = runCli(['verify', path, '--manifest', manifestPath]);
    expect(status).toBe(2);
    expect(stderr).toContain('9007199254740993');
  });

  it('a certificate file that starts with a byte-order mark is read without it (exit 0)', () => {
    const path = writeText('bom.json', '\u{FEFF}' + sealedText());
    expect(runCli(['verify', path, '--manifest', manifestPath]).status).toBe(0);
  });

  it('a member name given twice in a key manifest fails (exit 7), for verify and keys list', () => {
    const text = JSON.stringify(manifestFor([{ key }]), null, 2);
    expect(text).toContain('"status": "active"');
    const path = writeText('keys-duplicate-status.json', text.replace('"status": "active"', '"status": "revoked",\n      "status": "active"'));
    const cert = writeText('for-manifest.json', sealedText());
    const verify = runCli(['verify', cert, '--manifest', path]);
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain('Duplicate member name "status"');
    expect(runCli(['keys', 'list', '--manifest', path]).status).toBe(7);
  });

  it('a number too large to read in a key manifest fails (exit 7)', () => {
    const manifest = { ...manifestFor([{ key }]), note: 0 };
    const path = writeText('keys-overflow.json', JSON.stringify(manifest).replace('"note":0', '"note":1e400'));
    const cert = writeText('for-overflow-manifest.json', sealedText());
    expect(runCli(['verify', cert, '--manifest', path]).status).toBe(7);
  });

  it('diff reads both certificates the same strict way (exit 2)', () => {
    const good = writeText('diff-good.json', sealedText());
    const shadowed = writeText('diff-shadowed.json', withShadowedTitle(sealedText(), '"title"'));
    const { status, stderr } = runCli(['diff', good, shadowed]);
    expect(status).toBe(2);
    expect(stderr).toContain('Duplicate member name "title"');
  });
});
