/**
 * Packaging: what `npm pack` would publish.
 *
 * Runs `npm pack --dry-run --json --ignore-scripts` and checks the file list. Scripts are
 * skipped because the global setup has already built dist/ from the current source; the
 * `prepack` script runs the same build on a real `npm pack` or `npm publish`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './helpers/cli.js';

let files: string[];

beforeAll(() => {
  const r = spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    cwd: ROOT,
    encoding: 'utf-8',
  });
  if (r.status !== 0) {
    throw new Error(`npm pack --dry-run failed (exit ${r.status}):\n${r.stderr}`);
  }
  const [pack] = JSON.parse(r.stdout) as Array<{ files: Array<{ path: string }> }>;
  files = pack.files.map((f) => f.path).sort();
});

describe('npm pack contents', () => {
  it('ships the bin entry point, the licence, the docs and the manifest', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf-8'));
    expect(pkg.bin['discepta-verifier']).toBe('./dist/index.js');
    expect(files).toContain('dist/index.js');
    expect(files).toContain('LICENSE');
    expect(files).toContain('docs/certificates.md');
    expect(files).toContain('package.json');
  });

  it('ships nothing outside dist/, docs/, README.md, LICENSE and package.json', () => {
    const allowed = (p: string) =>
      p.startsWith('dist/') || p.startsWith('docs/') || ['README.md', 'LICENSE', 'package.json'].includes(p);
    expect(files.filter((p) => !allowed(p))).toEqual([]);
  });

  it('ships no tests, TypeScript sources or source maps', () => {
    expect(files.filter((p) => /__tests__|\.test\.|\.spec\.|\.ts$|\.map$/.test(p))).toEqual([]);
  });
});
