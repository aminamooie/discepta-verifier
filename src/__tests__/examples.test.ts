/**
 * The examples in examples/: the committed certificate, key manifest and tampered copies give
 * the exit codes that examples/README.md documents; a fresh run of make-examples.mjs gives the same; the
 * committed certificate is what the generator makes from document.md (only the signature,
 * which depends on the throwaway key, differs); `npm run examples` writes to a new temporary
 * folder, never over the committed files; and no file holds the key's private half.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import nacl from 'tweetnacl';
import { ROOT, runCli } from './helpers/cli.js';
import { tempDir } from './helpers/fixtures.js';
import type { CertificateFinding } from '../lib/schema.js';

const EXAMPLES = join(ROOT, 'examples');

/** True only when A and B are the same type. */
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
/** The issuer's type at 5e295dc4 is `evidence?: string[]`; the typecheck fails if this one differs. */
const EVIDENCE_TYPE_IS_THE_ISSUERS: Same<CertificateFinding['evidence'], string[] | undefined> = true;

/** Every finding in a certificate file, of all four kinds. */
function findingsIn(path: string): CertificateFinding[] {
  const cert = JSON.parse(readFileSync(path, 'utf-8'));
  return ['claims', 'assumptions', 'contradictions', 'questions'].flatMap((kind) => cert.findingsCore[kind]);
}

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

  it("writes each finding's evidence as a list of quotes, the type the issuer gives it", () => {
    expect(EVIDENCE_TYPE_IS_THE_ISSUERS).toBe(true);
    for (const path of [join(EXAMPLES, 'certificate.json'), join(dir, 'certificate.json')]) {
      const findings = findingsIn(path);
      expect(findings).toHaveLength(4);
      for (const finding of findings) {
        expect(Array.isArray(finding.evidence), `${path} ${finding.id}`).toBe(true);
        expect(finding.evidence?.length).toBeGreaterThan(0);
        for (const quote of finding.evidence ?? []) expect(typeof quote).toBe('string');
      }
    }
  });
});

describe('npm run examples', () => {
  /** Every file under examples/ with the SHA-256 of its bytes. */
  function snapshot(dir: string, base = dir): Record<string, string> {
    const out: Record<string, string> = {};
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) Object.assign(out, snapshot(path, base));
      else out[path.slice(base.length + 1)] = createHash('sha256').update(readFileSync(path)).digest('hex');
    }
    return out;
  }

  it('without an output folder writes to a new temporary folder and leaves the committed examples alone', () => {
    const script = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf-8')).scripts.examples;
    expect(script).toBe('node examples/make-examples.mjs');
    const before = snapshot(EXAMPLES);
    const run = spawnSync(process.execPath, ['examples/make-examples.mjs'], { cwd: ROOT, encoding: 'utf-8' });
    expect(run.status, run.stderr).toBe(0);
    const written = /^Wrote the examples to (.+)$/m.exec(run.stdout)?.[1];
    expect(written).toBeDefined();
    try {
      expect(written!.startsWith(join(tmpdir(), 'discepta-verifier-examples-'))).toBe(true);
      expect(statSync(join(written!, 'certificate.json')).isFile()).toBe(true);
      expect(snapshot(EXAMPLES)).toEqual(before);
    } finally {
      if (written && written.startsWith(tmpdir())) rmSync(written, { recursive: true, force: true });
    }
  });

  it("decodes document.md as the issuer does (WHATWG UTF-8: one leading byte-order mark dropped)", () => {
    const source = readFileSync(join(EXAMPLES, 'make-examples.mjs'), 'utf-8');
    expect(source).toContain("const documentText = new TextDecoder('utf-8').decode(documentBytes);");
    expect(source).not.toContain("documentBytes.toString('utf8')");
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
