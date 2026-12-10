/**
 * The built CLI's general behaviour: version, help, and the reproduce stub.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, runCli } from './helpers/cli.js';

describe('built CLI', () => {
  it('--version prints the version in package.json', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf-8'));
    const { status, stdout } = runCli(['--version']);
    expect(status).toBe(0);
    expect(stdout.trim()).toBe(pkg.version);
  });

  it('--help lists every command', () => {
    const { status, stdout } = runCli(['--help']);
    expect(status).toBe(0);
    for (const command of ['verify', 'diff', 'keys', 'reproduce']) {
      expect(stdout).toContain(command);
    }
  });

  it('reproduce always exits 2: pipeline reproducibility is not checked', () => {
    const { status, stderr } = runCli(['reproduce', 'any-certificate.json']);
    expect(status).toBe(2);
    expect(stderr).toContain('not available');
  });

  it('an unknown command exits 1', () => {
    expect(runCli(['no-such-command']).status).toBe(1);
  });
});
