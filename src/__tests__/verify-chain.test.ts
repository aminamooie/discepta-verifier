/**
 * The verification chain through the library, called directly, on sealed certificates and key
 * manifests written to disk and read back: the structure check, the findings, core and ledger
 * hashes recomputed, the root rebuilt, the key looked up by ID and the signature checked.
 * Then, one edit at a time, which step catches a change made after sealing.
 *
 * These tests do not run the CLI. The built command, with its exit codes, is run in
 * runtime-smoke.test.ts, v3-runtime-smoke.test.ts, examples.test.ts and the other files that
 * use runCli.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync, rmSync } from 'node:fs';
import { computeCandidateLedgerHash } from '../lib/candidate-ledger.js';
import { verifySignature } from '../lib/crypto.js';
import { computeCoreHash, computeFindingsDataHash } from '../lib/hash.js';
import { getKeyById, loadManifestFromFile } from '../lib/manifest.js';
import {
  CERTIFICATE_SCHEMA_VERSION_V3,
  reconstructRootHash,
  validateCertificateStructure,
  type AnalysisCertificateV3,
  type AnyAnalysisCertificate,
} from '../lib/schema.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v2Cert, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';

let dir: string;
let key: TestKey;
let manifestPath: string;

beforeAll(() => {
  dir = tempDir('verify-chain');
  key = makeKey('chain-key');
  manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** A value written to disk as JSON and read back, as verify reads a certificate. */
function roundTrip<T>(name: string, value: T): T {
  return JSON.parse(readFileSync(writeJson(dir, name, value), 'utf-8')) as T;
}

interface Steps {
  structure: boolean;
  findingsDataHash: boolean;
  coreHash: boolean;
  candidateLedgerHash: boolean;
  root: boolean;
  keyFound: boolean;
  signature: boolean;
}

/** Each step verify takes before the key-validity check, run on its own. */
async function runChain(cert: AnyAnalysisCertificate, manifestFile: string): Promise<Steps> {
  const findingsDataHash = computeFindingsDataHash(cert.findingsCore);
  const coreHash = computeCoreHash(
    cert.findingsCore,
    cert.lineage.engineVersion,
    cert.lineage.promptSetVersion,
    findingsDataHash
  );
  const v3 = cert.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3 ? (cert as AnalysisCertificateV3) : null;
  const entry = getKeyById(await loadManifestFromFile(manifestFile), cert.verification.signature.publicKeyId);
  return {
    structure: validateCertificateStructure(cert).valid,
    findingsDataHash: findingsDataHash === cert.hashes.findingsDataHash,
    coreHash: coreHash === cert.hashes.coreHash,
    candidateLedgerHash: v3 === null || computeCandidateLedgerHash(v3.candidateLedger) === v3.hashes.candidateLedgerHash,
    root: reconstructRootHash(cert) === cert.hashes.certificateRootHash,
    keyFound: entry !== null,
    signature:
      entry !== null &&
      verifySignature(cert.hashes.certificateRootHash, cert.verification.signature.signatureB64, entry.publicKeyBase64),
  };
}

const EVERY_STEP_PASSES: Steps = {
  structure: true,
  findingsDataHash: true,
  coreHash: true,
  candidateLedgerHash: true,
  root: true,
  keyFound: true,
  signature: true,
};

describe('the verification chain, on files read from disk', () => {
  it.each([
    ['v1', () => v1Cert()],
    ['v2', () => v2Cert()],
    ['v3', () => v3Cert()],
  ] as const)('a sealed %s certificate and its manifest pass every step', async (version, make) => {
    const cert = roundTrip(`${version}.json`, seal(make(), key));
    expect(await runChain(cert, manifestPath)).toEqual(EVERY_STEP_PASSES);
  });

  it('a manifest without the signing key gives no key, and so no signature check', async () => {
    const cert = roundTrip('other-key.json', seal(v1Cert(), key));
    const otherManifest = writeJson(dir, 'other-keys.json', manifestFor([{ key: makeKey('other-key') }]));
    expect(await runChain(cert, otherManifest)).toEqual({ ...EVERY_STEP_PASSES, keyFound: false, signature: false });
  });

  it('a manifest that gives the keyId another public key: the key is found, but the signature fails', async () => {
    const cert = roundTrip('swapped-key.json', seal(v1Cert(), key));
    const swapped = writeJson(dir, 'swapped-keys.json', manifestFor([{ key: makeKey(key.keyId) }]));
    expect(await runChain(cert, swapped)).toEqual({ ...EVERY_STEP_PASSES, signature: false });
  });

  it('the lookup finds a revoked key by its ID: what a revocation means is the command\'s call', async () => {
    const revoked = writeJson(dir, 'revoked.json', manifestFor([{ key, status: 'revoked', revokedAt: '2026-07-01T00:00:00Z' }]));
    expect(getKeyById(await loadManifestFromFile(revoked), key.keyId)?.status).toBe('revoked');
  });

  it('a file that is not a certificate fails the structure check', () => {
    const result = validateCertificateStructure(roundTrip('not-a-cert.json', { not: 'a certificate' }));
    expect(result.valid).toBe(false);
    expect(result.errors.length).toBeGreaterThan(0);
  });
});

describe('which step catches an edit made after sealing (v1)', () => {
  const cases: Array<[string, (cert: AnyAnalysisCertificate) => void, Partial<Steps>]> = [
    // Signed root values: the rebuilt root differs from the signed one.
    ['hashes.coreHash', (c) => (c.hashes.coreHash = 'sha256:' + 'f'.repeat(64)), { coreHash: false, root: false }],
    ['lineage.engineVersion', (c) => (c.lineage.engineVersion = '2.0.0'), { coreHash: false, root: false }],
    ['lineage.promptSetVersion', (c) => (c.lineage.promptSetVersion = 'v999'), { coreHash: false, root: false }],
    ['lineage.coreSchemaVersion', (c) => (c.lineage.coreSchemaVersion = 'v999'), { root: false }],
    // findingsCore is not in the root: the root still matches, and only the recomputed
    // findings and core hashes catch the edit.
    [
      'findingsCore (a claim added)',
      (c) => {
        c.findingsCore.claims.push({ id: 'C-002', type: 'claim', title: 'Injected claim', severity: 'low' });
      },
      { findingsDataHash: false, coreHash: false },
    ],
  ];

  it.each(cases)('%s', async (_label, edit, failing) => {
    const cert = seal(v1Cert(), key);
    edit(cert);
    expect(await runChain(roundTrip('edited.json', cert), manifestPath)).toEqual({ ...EVERY_STEP_PASSES, ...failing });
  });
});
