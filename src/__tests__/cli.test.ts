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
    // Usage errors, which Commander finds before any command runs.
    ['a missing argument', ['verify'], 1],
    ['an unknown option', ['verify', cert, '--no-such-option'], 1],
    ['an unknown command', ['no-such-command'], 1],
    ['a missing required option', ['keys', 'pull'], 1],
    ['no command at all', [], 1],
    ['keys without its command', ['keys'], 1],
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

describe('built CLI: a usage error is reported like any other failure, with exit 1', () => {
  const usage: Array<[string, string[], string, string | undefined]> = [
    ['a missing argument', ['verify'], "Missing required argument 'certificate'", undefined],
    ['an unknown option', ['verify', 'certificate.json', '--no-such-option'], "Unknown option '--no-such-option'", undefined],
    ['an unknown command', ['no-such-command'], "Unknown command 'no-such-command'", undefined],
    ['an unknown command near a known one', ['verfy', 'certificate.json'], "Unknown command 'verfy'", '(Did you mean verify?)'],
    ['a missing option value', ['verify', 'certificate.json', '--manifest'], "Option '--manifest <file>' argument missing", undefined],
    ['a missing required option', ['keys', 'pull'], "Required option '--url <url>' not specified", undefined],
  ];

  it.each(usage)('%s, --json first: the message as the error, on stdout', (_label, args, message, details) => {
    const { status, stdout, stderr } = runCli(['--json', ...args]);
    expect(status).toBe(1);
    expect(stderr).toBe('');
    const expected = details === undefined ? { error: message, exitCode: 1 } : { error: message, details, exitCode: 1 };
    expect(JSON.parse(stdout)).toEqual(expected);
  });

  it.each(usage)('%s, without --json: "✗", the message and any suggestion on stderr', (_label, args, message, details) => {
    const { status, stdout, stderr } = runCli(args);
    expect(status).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toBe(`✗ ${message}\n${details === undefined ? '' : `  ${details}\n`}`);
  });

  it('--json after an unknown option still gives JSON', () => {
    const { status, stdout, stderr } = runCli(['verify', 'certificate.json', '--no-such-option', '--json']);
    expect(status).toBe(1);
    expect(stderr).toBe('');
    expect(JSON.parse(stdout)).toEqual({ error: "Unknown option '--no-such-option'", exitCode: 1 });
  });

  it('a "--json" after "--" is an operand, not the option', () => {
    const { status, stdout, stderr } = runCli(['no-such-command', '--', '--json']);
    expect(status).toBe(1);
    expect(stdout).toBe('');
    expect(stderr).toBe("✗ Unknown command 'no-such-command'\n");
  });

  it.each([
    ['no command at all', [] as string[], 'Usage: discepta-verifier [options] [command]'],
    ['keys without its command', ['keys'], 'Usage: discepta-verifier keys [options] [command]'],
  ])('%s: the details are the usage, which lists the commands', (_label, args, first) => {
    const json = runCli([...args, '--json']);
    expect(json.status).toBe(1);
    expect(json.stderr).toBe('');
    const failure = JSON.parse(json.stdout);
    expect(failure.error).toBe('Missing or unknown command');
    expect(failure.exitCode).toBe(1);
    expect(failure.details[0]).toBe(first);
    expect(failure.details.join('\n')).toContain('Commands:');

    const human = runCli(args);
    expect(human.status).toBe(1);
    expect(human.stdout).toBe('');
    expect(human.stderr.startsWith(`✗ Missing or unknown command\n  ${first}\n`)).toBe(true);
  });

  it('--help, help <command> and --version still print to stdout and exit 0, with --json too', () => {
    for (const args of [['--help'], ['help', 'verify'], ['keys', '--help'], ['--version'], ['--json', '--help'], ['--json', '--version']]) {
      const { status, stdout, stderr } = runCli(args);
      expect(status, args.join(' ')).toBe(0);
      expect(stderr, args.join(' ')).toBe('');
      expect(stdout.length, args.join(' ')).toBeGreaterThan(0);
    }
  });
});
