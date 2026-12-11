/**
 * A required root value must be present, not null and not "".
 *
 * The root writes a missing value, null and "" alike, as an empty line. v1 and v2 passed with
 * lineage.engineVersion, promptSetVersion or coreSchemaVersion missing or null (Codex run 2,
 * item 4), and every version passed with a lineage or document that was not a JSON object,
 * since every value in it then read as missing. The issuer has always written each required
 * value as a non-empty string, inside JSON objects, so none of its certificates is refused.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { validateCertificateStructure } from '../lib/schema.js';
import { ROOT, runCli } from './helpers/cli.js';
import {
  bytesHash,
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

/** A certificate edited into shapes its type forbids. */
type Json = Record<string, any>;

const METHOD_VERSIONS = ['engineVersion', 'promptSetVersion', 'coreSchemaVersion'] as const;
const EMPTY: Array<[string, unknown]> = [
  ['missing', undefined],
  ['null', null],
  ['""', ''],
];

function errorsOf(cert: unknown): string[] {
  return validateCertificateStructure(JSON.parse(JSON.stringify(cert))).errors;
}

describe('built CLI: a required root value missing, null or ""', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;
  let counter = 0;

  beforeAll(() => {
    dir = tempDir('required-values');
    key = makeKey('required-values-key');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function verify(cert: Json, json = false) {
    counter += 1;
    return runCli(['verify', writeJson(dir, `cert-${counter}.json`, cert), '--manifest', manifestPath, ...(json ? ['--json'] : [])]);
  }

  /** Codex's cases: the example certificate made v1 or v2, then sealed again with our key. */
  function legacyFromExample(version: 'v1' | 'v2', coreSchemaVersion: unknown): Json {
    const cert = JSON.parse(readFileSync(join(ROOT, 'examples', 'certificate.json'), 'utf-8')) as Json;
    cert.schemaVersion = `analysis.cert.${version}`;
    if (version === 'v2') cert.lineage.sourceLineage = { sourceAnalysisId: 'source', sourceCoreHash: bytesHash('source') };
    cert.lineage.coreSchemaVersion = coreSchemaVersion;
    return seal(cert as never, key) as Json;
  }

  it('the example made v1 or v2 and sealed again verifies with its core-schema version (exit 0)', () => {
    for (const version of ['v1', 'v2'] as const) {
      const result = verify(legacyFromExample(version, 'v2'));
      expect(result.status, version).toBe(0);
    }
  });

  it.each([
    ['v1', null],
    ['v1', undefined],
    ['v2', null],
    ['v2', undefined],
  ] as const)("Codex's case: %s with lineage.coreSchemaVersion %s fails (exit 2)", (version, value) => {
    const cert = legacyFromExample(version, value);
    expect('coreSchemaVersion' in JSON.parse(JSON.stringify(cert.lineage))).toBe(value === null);

    const human = verify(cert);
    expect(human.status).toBe(2);
    expect(human.stdout).toBe('');
    expect(human.stderr).toContain('✗ Certificate schema validation failed');
    expect(human.stderr).toContain('lineage.coreSchemaVersion is required');

    const json = verify(cert, true);
    expect(json.status).toBe(2);
    const failure = JSON.parse(json.stdout);
    expect(failure.exitCode).toBe(2);
    expect(failure.details).toEqual(['lineage.coreSchemaVersion is required']);
  });

  it('v1 with lineage.coreSchemaVersion "", which gives the same root and signature as missing, fails too (exit 2)', () => {
    const empty = legacyFromExample('v1', '');
    const missing = legacyFromExample('v1', undefined);
    expect(empty.hashes.certificateRootHash).toBe(missing.hashes.certificateRootHash);
    expect(empty.verification.signature.signatureB64).toBe(missing.verification.signature.signatureB64);
    const result = verify(empty);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('lineage.coreSchemaVersion is required');
  });

  it.each(METHOD_VERSIONS)('v1 and v2: lineage.%s missing, null or "" fails (exit 2)', (field) => {
    for (const make of [v1Cert, v2Cert]) {
      for (const [label, value] of EMPTY) {
        const cert = make() as unknown as Json;
        cert.lineage[field] = value;
        const result = verify(seal(cert as never, key) as Json);
        expect(result.status, `${cert.schemaVersion} ${label}`).toBe(2);
        expect(result.stderr, `${cert.schemaVersion} ${label}`).toContain(`lineage.${field} is required`);
      }
    }
  });

  it('v2: an empty lineage.sourceLineage.sourceAnalysisId fails (exit 2)', () => {
    const cert = v2Cert() as unknown as Json;
    cert.lineage.sourceLineage.sourceAnalysisId = '';
    const result = verify(seal(cert as never, key) as Json);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('lineage.sourceLineage.sourceAnalysisId is required');
  });

  it('v3: an empty analysisId or issuedAt fails (exit 2)', () => {
    for (const field of ['analysisId', 'issuedAt']) {
      const cert = v3Cert() as unknown as Json;
      cert[field] = '';
      const result = verify(seal(cert as never, key) as Json);
      expect(result.status, field).toBe(2);
      expect(result.stderr, field).toContain(`${field} is required`);
    }
  });

  it.each([
    ['v1', 'lineage', ''],
    ['v1', 'lineage', 0],
    ['v1', 'lineage', false],
    ['v1', 'document', ''],
    ['v3', 'lineage', ''],
    ['v3', 'lineage', 0],
    ['v3', 'document', ''],
    ['v3', 'document', false],
  ] as const)('%s with %s %j, every value in it read as missing: fails (exit 2)', (version, field, value) => {
    const cert = (version === 'v1' ? v1Cert() : v3Cert()) as unknown as Json;
    cert[field] = value;
    const result = verify(seal(cert as never, key) as Json);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain(value === '' ? `${field} is required` : `${field} must be an object, not`);
  });
});

describe('validateCertificateStructure(): required values', () => {
  const key = makeKey('required-values-unit');

  it('finds nothing wrong with a sealed certificate of each version, or the example', () => {
    expect(errorsOf(seal(v1Cert(), key))).toEqual([]);
    expect(errorsOf(seal(v2Cert(), key))).toEqual([]);
    expect(errorsOf(seal(v3Cert(), key))).toEqual([]);
    expect(errorsOf(JSON.parse(readFileSync(join(ROOT, 'examples', 'certificate.json'), 'utf-8')))).toEqual([]);
  });

  it.each(METHOD_VERSIONS)('v1 and v2: lineage.%s missing, null or "" is reported by name', (field) => {
    for (const make of [v1Cert, v2Cert]) {
      for (const [, value] of EMPTY) {
        const cert = seal(make(), key) as unknown as Json;
        cert.lineage[field] = value;
        expect(errorsOf(cert)).toEqual([`lineage.${field} is required`]);
      }
    }
  });

  it('every version: a required top-level field that is "" is reported like a missing one', () => {
    for (const make of [v1Cert, v2Cert, v3Cert]) {
      for (const field of ['schemaVersion', 'issuedAt', 'analysisId']) {
        const cert = seal(make(), key) as unknown as Json;
        cert[field] = '';
        expect(errorsOf(cert), `${cert.schemaVersion} ${field}`).toContain(`${field} is required`);
      }
    }
  });

  it('every version: a field that holds others must be a JSON object', () => {
    for (const make of [v1Cert, v2Cert, v3Cert]) {
      for (const field of ['document', 'lineage', 'hashes', 'findingsCore', 'verification']) {
        for (const [value, shown] of [
          [0, 'number 0'],
          [false, 'boolean false'],
          ['x', 'string "x"'],
          [[], 'an array'],
        ] as const) {
          const cert = seal(make(), key) as unknown as Json;
          cert[field] = value;
          expect(errorsOf(cert), `${field} ${shown}`).toEqual([`${field} must be an object, not ${shown}`]);
        }
        const cert = seal(make(), key) as unknown as Json;
        cert[field] = '';
        expect(errorsOf(cert)).toEqual([`${field} is required`]);
      }
    }
  });
});
