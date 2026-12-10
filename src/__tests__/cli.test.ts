/**
 * The built CLI's general behaviour: version, help, the reproduce stub, and how every
 * command reports a failure.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, writeJson } from './helpers/fixtures.js';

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

describe('built CLI: every command reports a failure the same way', () => {
  const dir = tempDir('failures');
  const key = makeKey('failure-key');
  const cert = writeJson(dir, 'cert.json', seal(v1Cert(), key));
  const manifest = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  const broken = join(dir, 'broken.json');
  writeFileSync(broken, '{"schemaVersion": ');
  const missing = join(dir, 'missing.json');
  const env = { XDG_CACHE_HOME: tempDir('failures-cache') };

  const cases: Array<[string, string[], number]> = [
    ['verify, a file that does not exist', ['verify', missing, '--manifest', manifest], 1],
    ['verify, a file that is not JSON', ['verify', broken, '--manifest', manifest], 2],
    ['verify, a manifest file that does not exist', ['verify', cert, '--manifest', missing], 7],
    ['verify, no manifest at all', ['verify', cert], 9],
    ['keys list, --manifest and --url together', ['keys', 'list', '--manifest', manifest, '--url', 'https://keys.example.invalid/k.json'], 1],
    ['keys list, nothing cached', ['keys', 'list'], 9],
    ['keys pull, a URL with a password', ['keys', 'pull', '--url', 'https://a:b@keys.example.invalid/k.json'], 2],
    ['diff, a file that is not JSON', ['diff', cert, broken], 2],
    ['reproduce', ['reproduce', cert], 2],
  ];

  it.each(cases)('%s: --json prints one object, {error, details, exitCode}, and nothing else', (_label, args, code) => {
    const { status, stdout, stderr } = runCli([...args, '--json'], { env });
    expect(status).toBe(code);
    expect(stderr).toBe('');
    const failure = JSON.parse(stdout);
    expect(typeof failure.error).toBe('string');
    expect(failure.exitCode).toBe(code);
    expect(Object.keys(failure).filter((name) => !['error', 'details', 'exitCode'].includes(name))).toEqual([]);
  });

  it.each(cases)('%s: without --json, "✗" and the message on stderr, and nothing on stdout', (_label, args, code) => {
    const { status, stdout, stderr } = runCli(args, { env });
    expect(status).toBe(code);
    expect(stdout).toBe('');
    expect(stderr.startsWith('✗ ')).toBe(true);
  });
});
