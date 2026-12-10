/**
 * v3 runtime smoke: the BUILT CLI, run as a child process.
 *
 * Runs `node dist/index.js` (the package's `bin` target, built from the current source by the
 * global setup) against analysis.cert.v3 certificates signed in the test with a throwaway key,
 * and checks the exit codes and verdicts a user would see. Running dist/ instead of the
 * TypeScript source matters: the test runner transpiles modules differently from Node's native
 * ESM loader, so an import that works under the runner can still fail in the shipped CLI.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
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
import type { AnalysisCertificateV3 } from '../lib/schema.js';

let dir: string;
let key: TestKey;
let manifestPath: string;
let docPath: string;

beforeAll(() => {
  dir = tempDir('v3-smoke');
  key = makeKey('key-v3-smoke');
  manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  docPath = join(dir, 'memo.md');
  writeFileSync(docPath, DOCUMENT_TEXT);
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** Seal a v3 cert, then apply `tamper` AFTER signing, so the stored hashes and signature stay intact. */
function writeCert(name: string, tamper?: (cert: AnalysisCertificateV3) => void): string {
  const cert = seal(v3Cert(), key);
  tamper?.(cert);
  return writeJson(dir, name, cert);
}

function verify(certPath: string, ...extra: string[]) {
  const result = runCli(['verify', certPath, '--no-network', '--key-file', manifestPath, '--json', ...extra]);
  return { status: result.status, json: JSON.parse(result.stdout) };
}

describe('built CLI: analysis.cert.v3', () => {
  it('verifies a well-formed signed v3 certificate (exit 0)', () => {
    const { status, json } = verify(writeCert('valid.json'));
    expect(status).toBe(0);
    expect(json.valid).toBe(true);
  });

  it('rejects an embedded ledger row edited after signing (exit 3, candidateLedgerHash mismatch)', () => {
    // The root binds the ledger HASH, not the rows: only the recompute from the embedded
    // rows can catch this edit.
    const { status, json } = verify(
      writeCert('tampered-ledger.json', (c) => {
        c.candidateLedger[0].contract_status = 'rejected_schema';
      })
    );
    expect(status).toBe(3);
    expect(json.valid).toBe(false);
    expect(json.error).toContain('candidateLedgerHash mismatch');
  });

  it('rejects a malformed (null) ledger row at the structure check (exit 2), without crashing', () => {
    const { status, json } = verify(
      writeCert('null-ledger-row.json', (c) => {
        (c.candidateLedger as unknown[])[0] = null;
      })
    );
    expect(status).toBe(2);
    expect(json.valid).toBe(false);
    expect(json.error).toContain('schema validation failed');
  });
});

describe('built CLI: --check-coherence', () => {
  it('passes when the document matches the certified bytes, text and spans (exit 0)', () => {
    const { status, json } = verify(writeCert('coherent.json'), '--check-coherence', docPath);
    expect(status).toBe(0);
    expect(json.valid).toBe(true);
    expect(json.coherenceChecked).toBe(true);
  });

  it('fails on a same-length but different document (exit 3, documentHash)', () => {
    const changed = DOCUMENT_TEXT.replace('Revenue', 'Rovenue');
    expect(changed.length).toBe(DOCUMENT_TEXT.length);
    const changedPath = join(dir, 'same-length.md');
    writeFileSync(changedPath, changed);
    const { status, json } = verify(writeCert('coherent-b.json'), '--check-coherence', changedPath);
    expect(status).toBe(3);
    expect(json.error).toMatch(/documentHash/);
  });

  it('fails on a document of a different length (exit 3, byteSize)', () => {
    const longerPath = join(dir, 'longer.md');
    writeFileSync(longerPath, DOCUMENT_TEXT + ' Extra sentence.');
    const { status, json } = verify(writeCert('coherent-c.json'), '--check-coherence', longerPath);
    expect(status).toBe(3);
    expect(json.error).toMatch(/byteSize/);
  });

  it('refuses a source that is not text-passthrough-v1 (exit 1)', () => {
    // Signed with the PDF extractor recorded, so the certificate itself is valid and only
    // the coherence gate fires.
    const unsealed = v3Cert();
    unsealed.document.textExtractorVersion = 'pdf-extractor-v1';
    const certPath = writeJson(dir, 'pdf-source.json', seal(unsealed, key));
    const { status, json } = verify(certPath, '--check-coherence', docPath);
    expect(status).toBe(1);
    expect(json.error).toMatch(/text-passthrough-v1/);
  });

  it('refuses --check-coherence on a v1 certificate (exit 1)', () => {
    const certPath = writeJson(dir, 'v1.json', seal(v1Cert(), key));
    const { status, json } = verify(certPath, '--check-coherence', docPath);
    expect(status).toBe(1);
    expect(json.error).toMatch(/requires an analysis\.cert\.v3 certificate/);
  });
});
