/**
 * Terminal-escape injection: certificate and manifest strings are printed safely.
 *
 * A v1/v2 certificate's analysisId and document fields are not covered by the signature, so
 * anyone can put an ESC sequence in them without breaking verification. Printed raw, such a
 * sequence could clear the screen and draw a fake result. Human output must show every
 * control and invisible formatting character as a visible escape; JSON output must stay
 * JSON that parses back to the exact original value.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { clean, detailLines, toJson } from '../lib/output.js';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, writeJson, type TestKey } from './helpers/fixtures.js';

// Everything clean() escapes, except the newline our own output puts between lines.
const RAW_UNSAFE =
  /[\x00-\x09\x0b-\x1f\x7f-\x9f\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{2064}\u{2066}-\u{2069}\u{feff}]/u;

// Clear the screen, home the cursor and print a fake green tick; then a C1 CSI, a
// right-to-left override and a newline.
const HOSTILE = 'id\x1b[2J\x1b[H\x1b[32m✓ forged\x1b[0m\x9b31m\u{202E}gnp.exe\nsecond line';

describe('clean()', () => {
  it('escapes C0, DEL and C1 controls as \\xNN', () => {
    expect(clean('a\x1b[31mb')).toBe('a\\x1b[31mb');
    expect(clean('\x00\x07\x7f\x9b')).toBe('\\x00\\x07\\x7f\\x9b');
    expect(clean('line1\nline2\r')).toBe('line1\\x0aline2\\x0d');
  });

  it('escapes invisible Unicode formatting characters as a backslash, u and four hex digits', () => {
    expect(clean('a\u{202E}b\u{200B}c\u{2066}d\u{FEFF}e\u{2028}f')).toBe(
      'a\\u202eb\\u200bc\\u2066d\\ufeffe\\u2028f'
    );
  });

  it('leaves ordinary text, accents and symbols alone', () => {
    const text = 'Café — €5, naïve 日本語 ✓ ⚠️ sha256:abc';
    expect(clean(text)).toBe(text);
  });

  it('turns non-strings into text', () => {
    expect(clean(42)).toBe('42');
    expect(clean(undefined)).toBe('undefined');
  });
});

describe('toJson()', () => {
  it('parses back to the exact original value', () => {
    const value = { analysisId: HOSTILE, nested: [HOSTILE] };
    expect(JSON.parse(toJson(value))).toEqual(value);
  });

  it('writes no raw control or formatting characters', () => {
    expect(toJson({ analysisId: HOSTILE })).not.toMatch(RAW_UNSAFE);
  });
});

describe('detailLines()', () => {
  it('cleans string, array, object and Error details, one safe line per item', () => {
    for (const details of [HOSTILE, [HOSTILE, 'ok'], { stored: HOSTILE }, new Error(HOSTILE)]) {
      const lines = detailLines(details);
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines) expect(line).not.toMatch(RAW_UNSAFE);
    }
  });
});

describe('built CLI: hostile strings', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('output-safety');
    key = makeKey('key-output-safety');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  /** A signed v1 cert whose UNSIGNED analysisId and filename were then set to HOSTILE. */
  function hostileV1(): string {
    const cert = seal(v1Cert(), key);
    cert.analysisId = HOSTILE;
    cert.document.filename = HOSTILE;
    return writeJson(dir, 'hostile-v1.json', cert);
  }

  it('verify (human): passes, and prints the hostile ID escaped, never raw', () => {
    const { status, stdout, stderr } = runCli(['verify', hostileV1(), '--key-file', manifestPath, '--no-network']);
    expect(status).toBe(0);
    expect(stdout).not.toMatch(RAW_UNSAFE);
    expect(stderr).not.toMatch(RAW_UNSAFE);
    expect(stdout).toContain('id\\x1b[2J\\x1b[H\\x1b[32m');
  });

  it('verify --json: stays JSON and carries the exact original value', () => {
    const { status, stdout } = runCli(['verify', hostileV1(), '--key-file', manifestPath, '--no-network', '--json']);
    expect(status).toBe(0);
    expect(stdout).not.toMatch(RAW_UNSAFE);
    expect(JSON.stringify(JSON.parse(stdout))).toContain(JSON.stringify(HOSTILE));
  });

  it('verify failure: a hostile key ID in the error message is escaped (exit 3)', () => {
    const cert = seal(v1Cert(), key);
    cert.verification.signature.publicKeyId = HOSTILE;
    const certPath = writeJson(dir, 'hostile-key-id.json', cert);
    const { status, stderr } = runCli(['verify', certPath, '--key-file', manifestPath, '--no-network']);
    expect(status).toBe(3);
    expect(stderr).toContain('not found in manifest');
    expect(stderr).toContain('\\x1b[2J');
    expect(stderr).not.toMatch(RAW_UNSAFE);
  });

  it('verify failure: a hostile value in a key manifest error is escaped (exit 7)', () => {
    const manifest = manifestFor([{ key }]) as { keys: Array<Record<string, unknown>> };
    manifest.keys[0].status = HOSTILE;
    const badManifest = writeJson(dir, 'hostile-manifest.json', manifest);
    const certPath = writeJson(dir, 'plain-v1.json', seal(v1Cert(), key));
    const { status, stderr } = runCli(['verify', certPath, '--key-file', badManifest, '--no-network']);
    expect(status).toBe(7);
    expect(stderr).toContain('\\x1b[2J');
    expect(stderr).not.toMatch(RAW_UNSAFE);
  });

  it('diff failure: a hostile finding ID in a validation error is escaped (exit 2)', () => {
    const good = writeJson(dir, 'diff-from.json', seal(v1Cert(), key));
    const cert = seal(v1Cert(), key);
    cert.findingsCore.claims[0].id = HOSTILE;
    const bad = writeJson(dir, 'diff-to.json', cert);
    const { status, stderr } = runCli(['diff', good, bad]);
    expect(status).toBe(2);
    expect(stderr).toContain('\\x1b[2J');
    expect(stderr).not.toMatch(RAW_UNSAFE);
  });

  it('keys list: a hostile key ID in a manifest is escaped', () => {
    const hostileKey = { ...makeKey(), keyId: HOSTILE };
    const path = writeJson(dir, 'hostile-key-manifest.json', manifestFor([{ key: hostileKey }]));
    const { status, stdout } = runCli(['keys', 'list', '--source', 'file', '--file', path]);
    expect(status).toBe(0);
    expect(stdout).toContain('id\\x1b[2J');
    expect(stdout).not.toMatch(RAW_UNSAFE);
  });
});
