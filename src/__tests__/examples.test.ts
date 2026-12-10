/**
 * The examples in examples/: the committed certificate, key manifest and tampered copies give
 * the exit codes the README documents; a fresh run of make-examples.mjs gives the same; the
 * committed certificate is what the generator makes from document.md (only the signature,
 * which depends on the throwaway key, differs); and no file holds the key's private half.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';
import nacl from 'tweetnacl';
import { ROOT, runCli } from './helpers/cli.js';
import { tempDir } from './helpers/fixtures.js';

const EXAMPLES = join(ROOT, 'examples');

interface Case {
  name: string;
  args: (dir: string) => string[];
  exit: number;
  message: string;
}

const verify = (dir: string, cert: string, manifest = 'keys.json', ...extra: string[]) => [
  'verify',
  join(dir, cert),
  '--manifest',
  join(dir, manifest),
  ...extra,
];

const CASES: Case[] = [
  { name: 'certificate.json verifies', args: (d) => verify(d, 'certificate.json'), exit: 0, message: 'Certificate verification successful' },
  {
    name: 'certificate.json matches document.md',
    args: (d) => verify(d, 'certificate.json', 'keys.json', '--check-coherence', join(EXAMPLES, 'document.md')),
    exit: 0,
    message: 'Certificate verification successful',
  },
  { name: 'an edited finding', args: (d) => verify(d, 'tampered/findings.json'), exit: 3, message: 'findingsDataHash mismatch' },
  { name: 'an edited claim level', args: (d) => verify(d, 'tampered/claim-level.json'), exit: 3, message: 'Root hash mismatch' },
  { name: 'an edited ledger row', args: (d) => verify(d, 'tampered/ledger.json'), exit: 3, message: 'candidateLedgerHash mismatch' },
  { name: 'a copy re-signed with another key', args: (d) => verify(d, 'tampered/re-signed.json'), exit: 3, message: 'Signature verification failed' },
  { name: 'a removed signature', args: (d) => verify(d, 'tampered/no-signature.json'), exit: 2, message: 'Certificate schema validation failed' },
  { name: 'an edited filename, which the signature does not cover', args: (d) => verify(d, 'tampered/filename.json'), exit: 0, message: 'board-approved-plan.md' },
  {
    name: 'a one-word change to the document',
    args: (d) => verify(d, 'certificate.json', 'keys.json', '--check-coherence', join(d, 'tampered', 'document.md')),
    exit: 3,
    message: 'documentHash mismatch',
  },
  { name: 'a revoked key', args: (d) => verify(d, 'certificate.json', 'tampered/keys-revoked.json'), exit: 4, message: 'The signing key is revoked' },
  {
    name: 'a revoked key, checked historically',
    args: (d) => verify(d, 'certificate.json', 'tampered/keys-revoked.json', '--allow-revoked'),
    exit: 0,
    message: 'Signature and hashes check out, but the signing key is revoked',
  },
];

function expectCase(dir: string, c: Case): void {
  const { status, stdout, stderr } = runCli(c.args(dir));
  expect({ status, output: (stdout + stderr).includes(c.message) }).toEqual({ status: c.exit, output: true });
}

describe('committed examples', () => {
  it.each(CASES)('$name: exit $exit', (c) => expectCase(EXAMPLES, c));

  it('the edited filename is listed as not covered by the signature', () => {
    const { stdout } = runCli(verify(EXAMPLES, 'tampered/filename.json'));
    const notCovered = stdout.split('Not covered by the signature')[1];
    expect(notCovered).toMatch(/document\.filename\s+board-approved-plan\.md/);
  });
});

describe('a fresh run of make-examples.mjs', () => {
  let dir: string;

  beforeAll(() => {
    dir = tempDir('examples');
    const run = spawnSync(process.execPath, [join(EXAMPLES, 'make-examples.mjs'), dir], { encoding: 'utf-8' });
    expect(run.status, run.stderr).toBe(0);
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it.each(CASES)('$name: exit $exit', (c) => expectCase(dir, c));

  it('makes the committed certificate again, apart from the key-dependent signature', () => {
    const read = (base: string, name: string) => JSON.parse(readFileSync(join(base, name), 'utf-8'));
    for (const name of ['certificate.json', 'tampered/findings.json', 'tampered/re-signed.json', 'tampered/filename.json']) {
      const committed = read(EXAMPLES, name);
      const fresh = read(dir, name);
      expect(fresh.verification.signature.signatureB64).not.toBe(committed.verification.signature.signatureB64);
      fresh.verification.signature.signatureB64 = committed.verification.signature.signatureB64;
      expect(fresh, name).toEqual(committed);
    }
    const committedKeys = read(EXAMPLES, 'keys.json');
    const freshKeys = read(dir, 'keys.json');
    freshKeys.keys[0].publicKeyBase64 = committedKeys.keys[0].publicKeyBase64;
    expect(freshKeys).toEqual(committedKeys);
  });
});

describe('the example key is throwaway', () => {
  const manifest = JSON.parse(readFileSync(join(EXAMPLES, 'keys.json'), 'utf-8'));
  const publicKey = Buffer.from(manifest.keys[0].publicKeyBase64, 'base64');

  function files(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
      const path = join(dir, name);
      return statSync(path).isDirectory() ? files(path) : [path];
    });
  }

  it('says so in the manifest', () => {
    expect(manifest.comment).toContain('Throwaway example key');
  });

  it('no file in examples/ holds its private half, as a seed or as a full secret key', () => {
    const base64 = /[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==/g;
    let checked = 0;
    for (const path of files(EXAMPLES)) {
      for (const token of readFileSync(path, 'utf-8').match(base64) ?? []) {
        const bytes = Buffer.from(token, 'base64');
        if (bytes.length === 64) {
          // tweetnacl secret keys are seed || public key.
          expect(Buffer.compare(bytes.subarray(32), publicKey), path).not.toBe(0);
        }
        if (bytes.length === 32) {
          const derived = nacl.sign.keyPair.fromSeed(new Uint8Array(bytes)).publicKey;
          expect(Buffer.compare(Buffer.from(derived), publicKey), path).not.toBe(0);
        }
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(5);
  });
});
