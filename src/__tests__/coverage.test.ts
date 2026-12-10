/**
 * Which fields the signature covers, and how the output labels them.
 *
 * v1 and v2 roots bind only the schema version, the core hash and the method versions (v2 adds
 * the source lineage), so analysisId, issuedAt and every document field must be labelled "not
 * covered by the signature" in human and JSON output. v3 binds more.
 *
 * The contract test at the top checks the labels against the real verification chain: for
 * every leaf of a sealed certificate, changing it makes verification fail exactly when the
 * leaf is labelled covered.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { LEDGER_HASHED_FIELDS, computeCandidateLedgerHash, type CandidateLedgerRow } from '../lib/candidate-ledger.js';
import { classifyPath, describeCoverage, entriesToObject, renderPath, type PathSegment } from '../lib/coverage.js';
import { verifySignature } from '../lib/crypto.js';
import { computeCoreHash, computeFindingsDataHash } from '../lib/hash.js';
import {
  CERTIFICATE_SCHEMA_VERSION_V3,
  reconstructRootHash,
  validateCertificateStructure,
  type AnyAnalysisCertificate,
  type AnalysisCertificateV3,
} from '../lib/schema.js';
import { runCli } from './helpers/cli.js';
import {
  DOCUMENT_TEXT,
  makeKey,
  manifestFor,
  seal,
  tempDir,
  v1Cert,
  v2Cert,
  v3Cert,
  writeJson,
  type TestKey,
} from './helpers/fixtures.js';

type Json = Record<string, unknown>;

const SIGNATURE_BLOCK = new Set(['verification.signature.algorithm', 'verification.signature.publicKeyId', 'verification.signature.signatureB64']);

/** The verify command's checks, steps 1 to 7, composed from the real functions. */
function verifies(cert: Json, key: TestKey): boolean {
  try {
    const c = cert as unknown as AnyAnalysisCertificate;
    if (!validateCertificateStructure(c).valid) return false;
    const root = reconstructRootHash(c);
    if (root !== c.hashes.certificateRootHash) return false;
    if (computeFindingsDataHash(c.findingsCore) !== c.hashes.findingsDataHash) return false;
    const core = computeCoreHash(c.findingsCore, c.lineage.engineVersion, c.lineage.promptSetVersion, c.hashes.findingsDataHash);
    if (core !== c.hashes.coreHash) return false;
    if (c.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3) {
      const v3 = c as AnalysisCertificateV3;
      if (computeCandidateLedgerHash(v3.candidateLedger) !== v3.hashes.candidateLedgerHash) return false;
    }
    return verifySignature(root, c.verification.signature.signatureB64, key.publicKeyBase64);
  } catch {
    return false;
  }
}

/** Every leaf (scalar, empty array, empty object), found independently of coverage.ts. */
function leaves(value: unknown, path: PathSegment[] = []): Array<[PathSegment[], unknown]> {
  if (Array.isArray(value)) {
    return value.length === 0 ? [[path, value]] : value.flatMap((item, i) => leaves(item, [...path, i]));
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value);
    return keys.length === 0 ? [[path, value]] : keys.flatMap((k) => leaves((value as Json)[k], [...path, k]));
  }
  return [[path, value]];
}

/** A different value of the same kind; hashes stay well-formed so only the binding is tested. */
function changed(value: unknown): unknown {
  if (typeof value === 'string') {
    if (/^sha256:[0-9a-f]{64}$/.test(value)) return value.slice(0, -1) + (value.endsWith('0') ? '1' : '0');
    return value + 'x';
  }
  if (typeof value === 'number') return value + 1;
  if (typeof value === 'boolean') return !value;
  if (value === null) return 'x';
  if (Array.isArray(value)) return ['x'];
  return { x: 'x' };
}

function withLeaf(cert: Json, path: PathSegment[], value: unknown): Json {
  const copy = structuredClone(cert);
  let node: Json = copy;
  for (const segment of path.slice(0, -1)) node = node[segment as string] as Json;
  node[path[path.length - 1] as string] = value;
  return copy;
}

/** Unknown fields an issuer never wrote, in places a reader might trust. */
function addExtras(cert: Json): Json {
  const c = cert as Json & { document: Json; lineage: Json; verification: Json };
  c.note = 'Verified by the issuer';
  c['hashes.coreHash'] = 'sha256:' + '7'.repeat(64);
  c.extra = { deep: { value: 1 } };
  c.document.contentType = 'text/markdown';
  c.lineage.manifestHash = 'sha256:' + 'c'.repeat(64);
  c.verification.note = 'checked';
  return cert;
}

function fullV3(): Json {
  const cert = v3Cert(DOCUMENT_TEXT) as unknown as Json & { hashes: Json; lineage: Json; candidateLedger: Json[] };
  cert.hashes.candidateLedgerFileHash = 'sha256:' + 'b'.repeat(64);
  cert.hashes.candidateLedgerByteSize = 2048;
  cert.hashes.reproducibilityProfileHash = 'sha256:' + 'd'.repeat(64);
  cert.hashes.reviewerAttestationHash = 'sha256:' + 'f'.repeat(64);
  cert.lineage.sourceLineage = { sourceAnalysisId: 'analysis-source-001', sourceCoreHash: 'sha256:' + '9'.repeat(64) };
  cert.candidateLedger[0].reviewer_note = 'looked fine';
  return addExtras(cert);
}

describe('coverage labels match the verification chain (contract)', () => {
  const key = makeKey('k1');
  const cases: Array<[string, () => Json]> = [
    ['v1', () => addExtras(v1Cert() as unknown as Json)],
    ['v2', () => addExtras(v2Cert() as unknown as Json)],
    ['v3', fullV3],
  ];

  it.each(cases)('%s: changing a leaf fails verification exactly when it is labelled covered', (_name, build) => {
    const cert = seal(build() as unknown as AnyAnalysisCertificate, key) as unknown as Json;
    expect(verifies(cert, key)).toBe(true);
    let checked = 0;
    for (const [path, value] of leaves(cert)) {
      const label = classifyPath(cert.schemaVersion, path, value);
      if (label === 'signature_block') {
        expect(SIGNATURE_BLOCK.has(renderPath(path))).toBe(true);
        continue;
      }
      const bound = !verifies(withLeaf(cert, path, changed(value)), key);
      expect({ path: renderPath(path), covered: label === 'covered' }).toEqual({ path: renderPath(path), covered: bound });
      checked += 1;
    }
    expect(checked).toBeGreaterThan(20);
  });
});

describe('LEDGER_HASHED_FIELDS', () => {
  const row = (v3Cert(DOCUMENT_TEXT).candidateLedger[0] as unknown) as Json;

  it('lists 15 distinct fields, each of which changes the ledger hash', () => {
    expect(new Set(LEDGER_HASHED_FIELDS).size).toBe(15);
    const base = computeCandidateLedgerHash([row as unknown as CandidateLedgerRow]);
    for (const field of LEDGER_HASHED_FIELDS) {
      const edited = { ...row, [field]: changed(row[field]) };
      expect(computeCandidateLedgerHash([edited as unknown as CandidateLedgerRow]), field).not.toBe(base);
    }
  });

  it('any other field leaves the hash unchanged', () => {
    const base = computeCandidateLedgerHash([row as unknown as CandidateLedgerRow]);
    const edited = { ...row, id: 'row-1', created_at: '2026-01-01', reviewer_note: 'x' };
    expect(computeCandidateLedgerHash([edited as unknown as CandidateLedgerRow])).toBe(base);
  });
});

describe('describeCoverage()', () => {
  const key = makeKey('k1');
  const paths = (entries: Array<{ path: string }>) => entries.map((e) => e.path).sort();

  it('v1: only the schema version, hashes and method versions are covered', () => {
    const coverage = describeCoverage(seal(v1Cert(), key) as unknown as Json);
    expect(paths(coverage.covered)).toEqual(
      [
        'schemaVersion',
        'hashes.certificateRootHash',
        'hashes.coreHash',
        'hashes.findingsDataHash',
        'lineage.coreSchemaVersion',
        'lineage.engineVersion',
        'lineage.promptSetVersion',
      ].sort()
    );
    expect(paths(coverage.notCovered)).toEqual(
      [
        'analysisId',
        'issuedAt',
        'document.byteSize',
        'document.documentHash',
        'document.documentId',
        'document.filename',
        'document.ingestedAt',
        'lineage.promptSetHash',
      ].sort()
    );
    expect(coverage.coveredStructures).toEqual(['findingsCore']);
  });

  it('v2: adds the source lineage, and nothing else', () => {
    const coverage = describeCoverage(seal(v2Cert(), key) as unknown as Json);
    expect(paths(coverage.covered)).toContain('lineage.sourceLineage.sourceAnalysisId');
    expect(paths(coverage.covered)).toContain('lineage.sourceLineage.sourceCoreHash');
    expect(paths(coverage.covered)).toHaveLength(9);
    expect(paths(coverage.notCovered)).toContain('analysisId');
    expect(paths(coverage.notCovered)).toContain('issuedAt');
  });

  it('v3: binds analysisId, issuedAt and the document hashes; leaves only the document labels uncovered', () => {
    const coverage = describeCoverage(seal(v3Cert(DOCUMENT_TEXT), key) as unknown as Json);
    for (const path of [
      'analysisId',
      'issuedAt',
      'claimLevel',
      'document.documentHash',
      'document.byteSize',
      'document.canonicalTextHash',
      'document.textExtractorVersion',
      'lineage.promptSetHash',
      'hashes.candidateLedgerHash',
    ]) {
      expect(paths(coverage.covered)).toContain(path);
    }
    expect(paths(coverage.notCovered)).toEqual(['document.documentId', 'document.filename', 'document.ingestedAt']);
    expect(coverage.coveredStructures).toEqual(['findingsCore', 'candidateLedger']);
  });

  it('a key literally named "hashes.coreHash" is not hashes.coreHash', () => {
    const cert = seal(v1Cert(), key) as unknown as Json;
    cert['hashes.coreHash'] = 'sha256:' + '7'.repeat(64);
    const coverage = describeCoverage(cert);
    expect(paths(coverage.notCovered)).toContain('["hashes.coreHash"]');
    expect(paths(coverage.covered)).not.toContain('["hashes.coreHash"]');
  });

  it('ledger row fields outside the hashed 15 are not covered', () => {
    const cert = seal(v3Cert(DOCUMENT_TEXT), key) as unknown as Json & { candidateLedger: Json[] };
    cert.candidateLedger[0].reviewer_note = 'x';
    expect(paths(describeCoverage(cert).notCovered)).toContain('candidateLedger[0].reviewer_note');
  });

  it('an object at a signed position is not covered (the root would hold only its text form)', () => {
    const cert = seal(v1Cert(), key) as unknown as Json & { lineage: Json };
    cert.lineage.engineVersion = {};
    const coverage = describeCoverage(cert);
    expect(paths(coverage.notCovered)).toContain('lineage.engineVersion');
    expect(paths(coverage.covered)).not.toContain('lineage.engineVersion');
  });

  it('keeps a "__proto__" key as data in the JSON output', () => {
    const cert = JSON.parse(JSON.stringify(seal(v1Cert(), key)).replace(/^\{/, '{"__proto__":"planted",')) as Json;
    const notCovered = entriesToObject(describeCoverage(cert).notCovered);
    expect(Object.prototype.hasOwnProperty.call(notCovered, '__proto__')).toBe(true);
    expect(JSON.stringify(notCovered)).toContain('"__proto__":"planted"');
  });

  it('caps very deep unknown nesting at one entry', () => {
    const cert = seal(v1Cert(), key) as unknown as Json;
    let deep: Json = { end: true };
    for (let i = 0; i < 200; i += 1) deep = { d: deep };
    cert.extra = deep;
    const extra = describeCoverage(cert).notCovered.filter((e) => e.path.startsWith('extra'));
    expect(extra).toHaveLength(1);
    expect(String(extra[0].value)).toContain('nested more than 64 levels');
  });
});

describe('built CLI: coverage labels in human and JSON output', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('coverage');
    key = makeKey('k1');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function human(cert: unknown, name: string): { status: number | null; covered: string; notCovered: string } {
    const result = runCli(['verify', writeJson(dir, name, cert), '--manifest', manifestPath]);
    const [covered, notCovered = ''] = result.stdout.split('Not covered by the signature');
    return { status: result.status, covered: covered.slice(covered.indexOf('Covered by the signature')), notCovered };
  }

  function json(cert: unknown, name: string) {
    const result = runCli(['verify', writeJson(dir, name, cert), '--manifest', manifestPath, '--json']);
    return { status: result.status, out: JSON.parse(result.stdout) };
  }

  it.each([
    ['v1', () => v1Cert()],
    ['v2', () => v2Cert()],
  ])('%s human output labels analysisId, issuedAt and the document fields not covered', (name, build) => {
    const { status, covered, notCovered } = human(seal(build(), key), `${name}-human.json`);
    expect(status).toBe(0);
    for (const field of ['analysisId', 'issuedAt', 'document.']) {
      expect(covered).not.toContain(field);
    }
    for (const field of [
      'analysisId',
      'issuedAt',
      'document.documentId',
      'document.filename',
      'document.documentHash',
      'document.byteSize',
      'document.ingestedAt',
    ]) {
      expect(notCovered).toContain(field);
    }
    expect(covered).toContain('hashes.coreHash');
    expect(covered).toContain('findingsCore');
  });

  it.each([
    ['v1', () => v1Cert()],
    ['v2', () => v2Cert()],
  ])('%s JSON output labels them under notCoveredBySignature, with no unlabelled copies', (name, build) => {
    const { status, out } = json(seal(build(), key), `${name}-json.json`);
    expect(status).toBe(0);
    expect(out.notCoveredBySignature).toMatchObject({
      analysisId: 'analysis-legacy-001',
      issuedAt: '2026-06-20T12:00:00.000Z',
      'document.filename': 'memo.md',
      'document.documentId': 'doc-1',
      'document.byteSize': 4096,
    });
    const coveredFields = Object.keys(out.coveredBySignature.fields);
    expect(coveredFields.filter((f) => f === 'analysisId' || f === 'issuedAt' || f.startsWith('document.'))).toEqual([]);
    expect(out).not.toHaveProperty('analysisId');
    expect(out).not.toHaveProperty('issuedAt');
    expect(out.coveredBySignature.structures).toEqual(['findingsCore']);
  });

  it('v3 JSON output covers analysisId, issuedAt and the document hashes', () => {
    const { status, out } = json(seal(v3Cert(DOCUMENT_TEXT), key), 'v3-json.json');
    expect(status).toBe(0);
    expect(out.coveredBySignature.fields).toMatchObject({
      analysisId: 'analysis-v3-001',
      issuedAt: '2026-06-20T12:00:00.000Z',
      claimLevel: 'review_record',
      'document.textExtractorVersion': 'text-passthrough-v1',
    });
    expect(Object.keys(out.notCoveredBySignature).sort()).toEqual(['document.documentId', 'document.filename', 'document.ingestedAt']);
    expect(out.coveredBySignature.structures).toEqual(['findingsCore', 'candidateLedger']);
  });

  it('an analysisId edited after signing still verifies in v1 (labelled not covered) but fails in v3', () => {
    const v1 = seal(v1Cert(), key);
    v1.analysisId = 'someone-else-analysis';
    const legacy = human(v1, 'v1-edited.json');
    expect(legacy.status).toBe(0);
    expect(legacy.notCovered).toContain('someone-else-analysis');

    const v3 = seal(v3Cert(DOCUMENT_TEXT), key);
    v3.analysisId = 'someone-else-analysis';
    expect(runCli(['verify', writeJson(dir, 'v3-edited.json', v3), '--manifest', manifestPath]).status).toBe(3);
  });

  it('an unknown field whose name carries an escape sequence is listed, escaped, as not covered', () => {
    const cert = seal(v1Cert(), key) as unknown as Json;
    cert['note\x1b[2J'] = 'x';
    const { status, notCovered } = human(cert, 'hostile-key.json');
    expect(status).toBe(0);
    // The key is quoted as JSON, so ESC appears as the six characters backslash-u-0-0-1-b.
    expect(notCovered).toContain('["note' + '\\' + 'u001b[2J"]');
    expect(notCovered).not.toContain('\x1b');
  });
});
