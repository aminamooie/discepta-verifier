/**
 * Values the root joins must be unambiguous.
 *
 * The root is its values joined with newlines and hashed. A newline inside a value, an object
 * or array (written as "[object Object]" or "a,b"), a number where text belongs, or a lone
 * surrogate (written as U+FFFD) lets two different certificates share one root, and so one
 * signature. Each test signs one certificate and shows that the verifier now rejects it, or
 * its altered twin, before hashing (exit 2). The root recipe itself is unchanged: the parity
 * tests pin it.
 *
 * Missing, null and "" stay accepted and stay the same value in the root, and a missing or
 * null byteSize stays accepted: the issuer's byte_size column is nullable.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';
import { reconstructRootHash, rootComponentErrors } from '../lib/schema.js';

describe('built CLI: root values that could be read two ways', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('root-components');
    key = makeKey('key-root');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function verify(name: string, cert: unknown): { status: number | null; stderr: string } {
    const { status, stderr } = runCli(['verify', writeJson(dir, name, cert), '--manifest', manifestPath]);
    return { status, stderr };
  }

  it('a newline moved from one signed value into the next: both forms fail (exit 2)', () => {
    const signed = seal(v3Cert(), key);
    signed.lineage.coreSchemaVersion = 'v2\nred-team-77';
    seal(signed, key);
    // Moving "red-team-77\n" into the source lineage leaves the joined root text unchanged.
    const moved = structuredClone(signed);
    moved.lineage.coreSchemaVersion = 'v2';
    moved.lineage.sourceLineage = { sourceAnalysisId: 'red-team-77\n' } as never;
    expect(reconstructRootHash(moved)).toBe(signed.hashes.certificateRootHash);

    for (const [name, cert] of [['newline-signed.json', signed], ['newline-moved.json', moved]] as const) {
      const { status, stderr } = verify(name, cert);
      expect(status).toBe(2);
      expect(stderr).toContain('control character U+000A');
    }
  });

  it('any other control character in a signed value fails too, in v1 as in v3 (exit 2)', () => {
    const cert = v1Cert();
    cert.lineage.engineVersion = '1.0\t0';
    const { status, stderr } = verify('tab-v1.json', seal(cert, key));
    expect(status).toBe(2);
    expect(stderr).toContain('lineage.engineVersion contains the control character U+0009');
  });

  it('an object or array in place of analysisId fails, though it gives the same root text (exit 2)', () => {
    const signed = seal(Object.assign(v3Cert(), { analysisId: '[object Object]' }), key);
    const asObject = { ...signed, analysisId: { forged: true } };
    expect(reconstructRootHash(asObject as never)).toBe(signed.hashes.certificateRootHash);
    expect(verify('analysis-object.json', asObject).status).toBe(2);

    const signedList = seal(Object.assign(v3Cert(), { analysisId: 'a,b' }), key);
    const asArray = { ...signedList, analysisId: ['a', 'b'] };
    const { status, stderr } = verify('analysis-array.json', asArray);
    expect(status).toBe(2);
    expect(stderr).toContain('analysisId must be a string or null; got an array');
  });

  it('a number where the format has text, or text where it has a number, fails (exit 2)', () => {
    const signed = seal(Object.assign(v3Cert(), { analysisId: '12345' }), key);
    expect(verify('analysis-number.json', { ...signed, analysisId: 12345 }).status).toBe(2);

    const sized = seal(v3Cert(), key);
    const asText = structuredClone(sized) as unknown as { document: { byteSize: unknown } };
    asText.document.byteSize = String(sized.document.byteSize);
    const { status, stderr } = verify('byte-size-text.json', asText);
    expect(status).toBe(2);
    expect(stderr).toContain('document.byteSize must be a whole number of bytes');
  });

  it('a byte size that is negative, fractional or beyond 2^53 - 1 fails (exit 2)', () => {
    for (const byteSize of [-1, 1.5, 2 ** 53]) {
      const cert = v3Cert();
      cert.document.byteSize = byteSize;
      expect(verify(`byte-size-${byteSize}.json`, seal(cert, key)).status, String(byteSize)).toBe(2);
    }
    const cert = v3Cert();
    cert.hashes.candidateLedgerByteSize = -5;
    expect(verify('ledger-byte-size.json', seal(cert, key)).status).toBe(2);
  });

  it('a lone surrogate, which the root would encode like U+FFFD, fails (exit 2)', () => {
    const signed = seal(Object.assign(v3Cert(), { analysisId: 'x\u{FFFD}' }), key);
    const lone = { ...signed, analysisId: 'x' + String.fromCharCode(0xd800) };
    expect(reconstructRootHash(lone as never)).toBe(signed.hashes.certificateRootHash);
    const { status, stderr } = verify('lone-surrogate.json', lone);
    expect(status).toBe(2);
    expect(stderr).toContain('lone surrogate, U+D800');
  });

  it('still accepts what the issuer can write: a missing or null byteSize, an unformatted v3 sourceCoreHash (exit 0)', () => {
    const missing = v3Cert() as unknown as { document: Record<string, unknown> };
    delete missing.document.byteSize;
    expect(verify('byte-size-missing.json', seal(missing as never, key)).status).toBe(0);

    const nulled = v3Cert() as unknown as { document: Record<string, unknown> };
    nulled.document.byteSize = null;
    expect(verify('byte-size-null.json', seal(nulled as never, key)).status).toBe(0);

    const lineage = v3Cert();
    lineage.lineage.sourceLineage = { sourceAnalysisId: 'analysis-0', sourceCoreHash: 'not-a-hash' };
    expect(verify('source-lineage-loose.json', seal(lineage, key)).status).toBe(0);
  });

  it('two ledger rows with the same step_id and ordinal_in_step fail (exit 2): their order would change the ledger hash', () => {
    const cert = v3Cert();
    cert.candidateLedger.push({ ...cert.candidateLedger[0], local_id: 'c2', accepted_finding_id: null });
    const { status, stderr } = verify('ledger-tie.json', seal(cert, key));
    expect(status).toBe(2);
    expect(stderr).toContain('has the same step_id and ordinal_in_step as candidateLedger[0]');
  });
});

describe('rootComponentErrors()', () => {
  it('finds nothing wrong with a sealed certificate of each version', () => {
    const key = makeKey();
    expect(rootComponentErrors(seal(v1Cert(), key) as never)).toEqual([]);
    expect(rootComponentErrors(seal(v3Cert(), key) as never)).toEqual([]);
  });

  it('treats absent, null and "" alike: all allowed', () => {
    const cert = v3Cert() as unknown as Record<string, Record<string, unknown>>;
    cert.lineage.sourceLineage = { sourceAnalysisId: '', sourceCoreHash: null };
    cert.hashes.candidateLedgerByteSize = null;
    cert.document.byteSize = null;
    expect(rootComponentErrors(cert as never)).toEqual([]);
  });

  it('rejects a source lineage that is not an object', () => {
    const cert = v3Cert() as unknown as Record<string, Record<string, unknown>>;
    cert.lineage.sourceLineage = 'red-team-77';
    expect(rootComponentErrors(cert as never)).toEqual([
      'lineage.sourceLineage must be an object or null, not string "red-team-77"',
    ]);
  });
});
