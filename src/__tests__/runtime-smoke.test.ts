/**
 * Runtime smoke test of the BUILT CLI, run the way an installed package runs it: the file that
 * package.json's "bin" names, under node, on certificates of every version.
 *
 * Library tests run through vitest's own TypeScript transform; this runs the compiled output, so
 * an import that only fails under plain Node, or a wrong bin path, fails here.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { DIST_ENTRY, ROOT, runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v2Cert, writeJson, type TestKey } from './helpers/fixtures.js';

const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf-8')) as { bin: Record<string, string> };

describe('built CLI runtime smoke', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('runtime-smoke');
    key = makeKey('smoke-key');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  function verify(name: string, cert: unknown) {
    const result = runCli(['verify', writeJson(dir, name, cert), '--manifest', manifestPath]);
    return { status: result.status, output: result.stdout + result.stderr };
  }

  it('package.json bin is the built entry the tests run, and it starts with a node shebang', () => {
    expect(join(ROOT, pkg.bin['discepta-verifier'])).toBe(DIST_ENTRY);
    expect(readFileSync(DIST_ENTRY, 'utf-8').split('\n')[0]).toBe('#!/usr/bin/env node');
  });

  it('verifies the example v3 certificate (exit 0)', () => {
    const { status } = runCli(['verify', 'examples/certificate.json', '--manifest', 'examples/keys.json']);
    expect(status).toBe(0);
  });

  it('rejects the example certificate with its lineage edited (exit 3, root mismatch)', () => {
    const cert = JSON.parse(readFileSync(join(ROOT, 'examples', 'certificate.json'), 'utf-8'));
    cert.lineage.engineVersion = '9.9.9';
    const result = runCli(['verify', writeJson(dir, 'v3-lineage.json', cert), '--manifest', 'examples/keys.json']);
    expect(result.status).toBe(3);
    expect(result.stderr).toContain('Root hash mismatch');
  });

  it('verifies a v1 certificate (exit 0)', () => {
    expect(verify('v1.json', seal(v1Cert(), key)).status).toBe(0);
  });

  it('rejects a v1 certificate with an edited finding (exit 3, findingsDataHash mismatch)', () => {
    const cert = seal(v1Cert(), key);
    cert.findingsCore.claims[0].title = 'Edited after signing';
    const { status, output } = verify('v1-findings.json', cert);
    expect(status).toBe(3);
    expect(output).toContain('findingsDataHash mismatch');
  });

  it('rejects a v1 certificate with an edited engine version (exit 3, root mismatch)', () => {
    const cert = seal(v1Cert(), key);
    cert.lineage.engineVersion = '9.9.9';
    const { status, output } = verify('v1-lineage.json', cert);
    expect(status).toBe(3);
    expect(output).toContain('Root hash mismatch');
  });

  it('verifies a v2 certificate (exit 0)', () => {
    expect(verify('v2.json', seal(v2Cert(), key)).status).toBe(0);
  });

  it('rejects a v2 certificate without its source lineage (exit 2)', () => {
    const cert = seal(v2Cert(), key);
    delete cert.lineage.sourceLineage;
    const { status, output } = verify('v2-no-lineage.json', cert);
    expect(status).toBe(2);
    expect(output).toContain('schema validation failed');
  });

  it('rejects a v2 certificate with an edited source lineage (exit 3, root mismatch)', () => {
    const cert = seal(v2Cert(), key);
    cert.lineage.sourceLineage!.sourceCoreHash = 'sha256:' + '8'.repeat(64);
    const { status, output } = verify('v2-lineage.json', cert);
    expect(status).toBe(3);
    expect(output).toContain('Root hash mismatch');
  });
});
