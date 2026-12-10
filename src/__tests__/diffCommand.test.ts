/**
 * The diff command, run as the built CLI on sealed certificates.
 *
 * diff compares two files as written and checks no signature or hash; it must say so and
 * never state something it did not check. It reports structural drift (the stored core hash
 * or document hash differs, exit 5), counts all four kinds of finding, and with --verbose
 * names the findings added, removed or changed by ID. It never reports "narrative drift".
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';

describe('built CLI: diff', () => {
  let dir: string;
  let key: TestKey;
  let original: string;

  beforeAll(() => {
    dir = tempDir('diff-command');
    key = makeKey('key-diff-cli');
    original = writeJson(dir, 'original.json', seal(v3Cert(), key));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('a certificate against itself: no structural drift, no finding changed (exit 0)', () => {
    const { status, stdout } = runCli(['diff', original, original, '--verbose']);
    expect(status).toBe(0);
    expect(stdout).toContain('No structural drift: the stored core hashes and document hashes are the same');
    expect(stdout).toContain('checks no signature or hash: run verify on both');
    expect(stdout).toContain('No finding added, removed or changed');
  });

  it("a finding's text changed under the same ID, both files sealed: structural drift naming it (exit 5)", () => {
    const edited = v3Cert();
    edited.findingsCore.claims[0].title = 'A different claim';
    edited.findingsCore.claims[0].description = 'Reworded';
    const changed = writeJson(dir, 'reworded.json', seal(edited, key));
    // Both certificates are genuine: each verifies on its own.
    const manifest = writeJson(dir, 'keys.json', manifestFor([{ key }]));
    expect(runCli(['verify', original, '--manifest', manifest]).status).toBe(0);
    expect(runCli(['verify', changed, '--manifest', manifest]).status).toBe(0);

    const { status, stdout } = runCli(['diff', original, changed, '--verbose']);
    expect(status).toBe(5);
    expect(stdout).toContain('Structural drift: the stored core hash or document hash differs');
    expect(stdout).toContain('Changed claims (same ID, different content): C-001');
    expect(stdout).not.toContain('No finding added, removed or changed');
    expect(stdout).not.toContain('No individual findings changed');
  });

  it('counts questions, and names an added one (exit 5)', () => {
    const more = v3Cert();
    more.findingsCore.questions.push({ id: 'Q-001', type: 'question', title: 'Who signs off?' });
    const { status, stdout } = runCli(['diff', original, writeJson(dir, 'question.json', seal(more, key)), '--verbose']);
    expect(status).toBe(5);
    expect(stdout).toContain('questions 0 → 1');
    expect(stdout).toContain('Added questions: Q-001');
  });

  it('a file whose findings were edited without new hashes: no "narrative drift", and a warning that one file fails verify (exit 0)', () => {
    const tampered = seal(v3Cert(), key);
    tampered.findingsCore.claims.pop();
    const path = writeJson(dir, 'claim-removed.json', tampered);
    const { status, stdout } = runCli(['diff', original, path, '--verbose']);
    expect(status).toBe(0);
    expect(stdout.toLowerCase()).not.toContain('narrative');
    expect(stdout).toContain('at least one of these files would fail verify');
    expect(stdout).toContain('Removed claims: C-001');
  });

  it('--json carries the same result, with no narrative class', () => {
    const { status, stdout } = runCli(['diff', original, original, '--json']);
    expect(status).toBe(0);
    const result = JSON.parse(stdout);
    expect(result.driftType).toBe('none');
    expect(result).not.toHaveProperty('narrativeDrift');
    expect(result.counts.from).toEqual({ claims: 1, assumptions: 1, contradictions: 0, questions: 0 });
  });

  it('a file that is not a valid certificate fails (exit 2)', () => {
    const broken = writeJson(dir, 'broken.json', { schemaVersion: 'analysis.cert.v3' });
    expect(runCli(['diff', original, broken]).status).toBe(2);
  });
});
