/**
 * A malformed value never makes the CLI throw.
 *
 * A template literal or String() calls a value's toString, which a JSON value such as
 * {"toString": null} makes throw. A finding ID of that value exited 1, not 2, and a signed
 * metrics.riskScore of that value printed "✓ Certificate verification successful" and then
 * failed with exit 1, or passed with exit 0 under --json. Now the values the output reads for
 * itself must have the type the issuer writes (exit 2, before anything is printed), every other
 * value is printed as text or JSON text, and so is a value a message names.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { quoted } from '../lib/schema.js';
import { checkKeyValidity } from '../lib/key-validity.js';
import type { PublicKeyEntry } from '../lib/manifest.js';
import { clean } from '../lib/output.js';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v2Cert, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';

/** A certificate or manifest edited into shapes its type forbids. */
type Json = Record<string, any>;

/** A JSON object whose toString is null: String() and template literals throw on it. */
const HOSTILE = JSON.parse('{"toString":null}') as object;

describe('clean() and quoted(): never throw', () => {
  it('clean() writes an object or array as JSON text, and a primitive as String() does', () => {
    expect(clean(HOSTILE)).toBe('{"toString":null}');
    expect(clean(JSON.parse('{"toString":null,"valueOf":null}'))).toBe('{"toString":null,"valueOf":null}');
    expect(clean([1, HOSTILE])).toBe('[1,{"toString":null}]');
    expect(clean(40)).toBe('40');
    expect(clean(null)).toBe('null');
    expect(clean(undefined)).toBe('undefined');
    expect(clean(true)).toBe('true');
    const esc = String.fromCodePoint(0x1b);
    expect(clean(`a${esc}b`)).toBe('a\\x1bb');
    // Inside JSON text the escape character is already written as a JSON escape.
    expect(clean({ text: `a${esc}b` })).toBe(JSON.stringify({ text: `a${esc}b` }));
    expect(clean({ text: `a${esc}b` })).not.toContain(esc);
  });

  it('checkKeyValidity() names an issuedAt that is not a string without throwing', () => {
    const key = makeKey('validity-key');
    const entry = manifestFor([{ key }]).keys as PublicKeyEntry[];
    const result = checkKeyValidity(entry[0], HOSTILE as never, false);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.failure.code).toBe('issued_at_unparseable');
      expect(result.failure.details).toEqual({ issuedAt: '{"toString":null}' });
    }
  });

  it('quoted() keeps a string in single quotes, and writes anything else as JSON text cut at 60 characters', () => {
    expect(quoted('analysis.cert.v9')).toBe("'analysis.cert.v9'");
    expect(quoted(HOSTILE)).toBe('{"toString":null}');
    expect(quoted(5)).toBe('5');
    expect(quoted(null)).toBe('null');
    expect(quoted(undefined)).toBe('undefined');
    expect(quoted({ long: 'x'.repeat(100) })).toBe(`${JSON.stringify({ long: 'x'.repeat(100) }).slice(0, 60)}...`);
  });
});

describe('built CLI: a malformed value in a certificate', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;
  let counter = 0;

  beforeAll(() => {
    dir = tempDir('malformed-values');
    key = makeKey('malformed-values-key');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function verify(cert: Json, json: boolean) {
    counter += 1;
    const path = writeJson(dir, `cert-${counter}.json`, cert);
    return runCli(['verify', path, '--manifest', manifestPath, ...(json ? ['--json'] : [])]);
  }

  /** Exit 2 in both modes, with `message` among the details and nothing printed before it. */
  function expectSchemaFailure(cert: Json, message: string) {
    const human = verify(cert, false);
    expect(human.status).toBe(2);
    expect(human.stdout).toBe('');
    expect(human.stderr.startsWith('✗ Certificate schema validation failed\n')).toBe(true);
    expect(human.stderr).toContain(message);

    const json = verify(cert, true);
    expect(json.status).toBe(2);
    expect(json.stderr).toBe('');
    const failure = JSON.parse(json.stdout);
    expect(failure.error).toBe('Certificate schema validation failed');
    expect(failure.exitCode).toBe(2);
    expect(failure.details).toContain(message);
  }

  it.each([
    ['v1', v1Cert],
    ['v3', v3Cert],
  ] as const)("the reported case, %s: a finding ID {\"toString\": null} is a schema failure (exit 2), not a crash", (_v, make) => {
    const cert = make() as unknown as Json;
    cert.findingsCore.claims[0].id = HOSTILE;
    expectSchemaFailure(
      seal(cert as never, key) as Json,
      'Invalid finding ID {"toString":null} in findingsCore.claims (expected format: C-001, A-001, X-001, Q-001)'
    );
  });

  it.each([
    ['v1', v1Cert],
    ['v3', v3Cert],
  ] as const)("the reported case, %s: a signed metrics.riskScore {\"toString\": null} fails (exit 2) before any verdict is printed", (_v, make) => {
    const cert = make() as unknown as Json;
    cert.findingsCore.metrics.riskScore = HOSTILE;
    expectSchemaFailure(seal(cert as never, key) as Json, 'findingsCore.metrics.riskScore must be a number, not an object');
  });

  it('a risk score of any other type than a number, or none, fails too (exit 2)', () => {
    for (const [value, shown] of [
      ['40', 'string "40"'],
      [null, 'null'],
      [[40], 'an array'],
    ] as const) {
      const cert = v3Cert() as unknown as Json;
      cert.findingsCore.metrics.riskScore = value;
      expectSchemaFailure(seal(cert as never, key) as Json, `findingsCore.metrics.riskScore must be a number, not ${shown}`);
    }
    const missing = v3Cert() as unknown as Json;
    delete missing.findingsCore.metrics.riskScore;
    expectSchemaFailure(seal(missing as never, key) as Json, 'findingsCore.metrics.riskScore is required');
  });

  it('every risk score the issuer writes passes: 0, a whole number, and the Pre-Mortem rounding of an average', () => {
    for (const riskScore of [0, 40, 100, 75]) {
      for (const make of [v1Cert, v2Cert, v3Cert]) {
        const cert = make() as unknown as Json;
        cert.findingsCore.metrics.riskScore = riskScore;
        expect(verify(seal(cert as never, key) as Json, true).status, `${cert.schemaVersion} ${riskScore}`).toBe(0);
      }
    }
  });

  it('schemaVersion and claimLevel {"toString": null}: named in the message as JSON text (exit 2)', () => {
    const legacy = seal(v1Cert(), key) as unknown as Json;
    legacy.schemaVersion = HOSTILE;
    expectSchemaFailure(
      legacy,
      'schemaVersion must be one of [analysis.cert.v1, analysis.cert.v2], got {"toString":null}'
    );
    // Sealed first: the root joins its values as text, so it cannot even be computed over this
    // value. verify refuses it before computing the root.
    const v3 = seal(v3Cert(), key) as unknown as Json;
    v3.claimLevel = HOSTILE;
    expectSchemaFailure(v3, 'claimLevel must be one of [review_record, pipeline_reproducible], got {"toString":null}');
  });

  it('a key ID or signature that is not a string fails (exit 2), in every version', () => {
    for (const make of [v1Cert, v2Cert, v3Cert]) {
      for (const field of ['publicKeyId', 'signatureB64']) {
        for (const [value, shown] of [
          [HOSTILE, 'an object'],
          [7, 'number 7'],
          [true, 'boolean true'],
        ] as const) {
          const cert = seal(make(), key) as unknown as Json;
          cert.verification.signature[field] = value;
          expectSchemaFailure(cert, `verification.signature.${field} must be a string, not ${shown}`);
        }
      }
    }
  });

  it('v1 and v2: an issuedAt that is not a string fails (exit 2); before, the key-validity message threw', () => {
    for (const make of [v1Cert, v2Cert]) {
      for (const [value, shown] of [
        [HOSTILE, 'an object'],
        [1750420800000, 'number 1750420800000'],
      ] as const) {
        const cert = seal(make(), key) as unknown as Json;
        cert.issuedAt = value;
        expectSchemaFailure(cert, `issuedAt must be a string, not ${shown}`);
      }
    }
  });

  it('a field the output does not read for itself is listed whatever its type, an object by its members (exit 0)', () => {
    const cert = v1Cert() as unknown as Json;
    cert.document.filename = HOSTILE;
    cert.analysisId = HOSTILE;
    const sealed = seal(cert as never, key) as Json;
    const human = verify(sealed, false);
    expect(human.status).toBe(0);
    expect(human.stdout).toMatch(/\n {4}analysisId\.toString +null\n/);
    expect(human.stdout).toMatch(/\n {4}document\.filename\.toString +null\n/);
    const json = verify(sealed, true);
    expect(json.status).toBe(0);
    const notCovered = JSON.parse(json.stdout).notCoveredBySignature;
    expect(notCovered['analysisId.toString']).toBeNull();
    expect(notCovered['document.filename.toString']).toBeNull();
  });
});

describe('built CLI: a malformed value in a key manifest', () => {
  let dir: string;
  let key: TestKey;
  let certPath: string;
  let counter = 0;

  beforeAll(() => {
    dir = tempDir('malformed-manifest');
    key = makeKey('malformed-manifest-key');
    certPath = writeJson(dir, 'cert.json', seal(v3Cert(), key));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function manifestWith(edit: (manifest: Json) => void): string {
    const manifest = manifestFor([{ key }]) as Json;
    edit(manifest);
    counter += 1;
    return writeJson(dir, `keys-${counter}.json`, manifest);
  }

  it.each([
    ['manifestVersion', (m: Json) => (m.manifestVersion = HOSTILE), 'manifestVersion must be \'keys.v1\', got {"toString":null}'],
    ['algo', (m: Json) => (m.keys[0].algo = HOSTILE), 'keys[0].algo must be \'eddsa_ed25519\', got {"toString":null}'],
    ['status', (m: Json) => (m.keys[0].status = HOSTILE), 'keys[0].status must be one of [active, retiring, revoked], got {"toString":null}'],
  ] as const)('%s {"toString": null}: the manifest is refused (exit 7) with the value named as JSON text', (_label, edit, message) => {
    const manifestPath = manifestWith(edit);
    const human = runCli(['verify', certPath, '--manifest', manifestPath]);
    expect(human.status).toBe(7);
    expect(human.stdout).toBe('');
    expect(human.stderr).toContain(message);
    const json = runCli(['verify', certPath, '--manifest', manifestPath, '--json']);
    expect(json.status).toBe(7);
    expect(JSON.stringify(JSON.parse(json.stdout).details)).toContain(JSON.stringify(message).slice(1, -1));
  });

  it('publishedAt {"toString": null}: the looser rule, listed as JSON text (exit 0)', () => {
    const manifestPath = manifestWith((m) => (m.publishedAt = HOSTILE));
    const human = runCli(['keys', 'list', '--manifest', manifestPath]);
    expect(human.status).toBe(0);
    expect(human.stdout).toContain('  Published: {"toString":null}\n');
    const json = runCli(['keys', 'list', '--manifest', manifestPath, '--json']);
    expect(json.status).toBe(0);
    expect(JSON.parse(json.stdout).publishedAt).toEqual({ toString: null });
    expect(runCli(['verify', certPath, '--manifest', manifestPath]).status).toBe(0);
  });
});
