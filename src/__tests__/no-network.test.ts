/**
 * `verify` never uses the network, as the README, docs/certificates.md and `--help` say.
 *
 * Every run here preloads helpers/no-network.mjs (`node --import`), which makes each Node.js
 * function that can reach the network fail, after writing the function's name to a log. `verify`
 * runs on every example case, passing and failing, with keys from a --manifest file, from the
 * per-user cache and from nowhere. Each run must give its usual exit code and leave nothing in the
 * log but the line that shows the block was in place.
 *
 * Two checks keep that from passing for the wrong reason. The block catches every function it
 * replaces, called the way a program calls it. And it catches `keys pull` and `keys list --url`,
 * the commands that do fetch, so it would catch `verify` if `verify` fetched.
 */

import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { DIST_ENTRY, ROOT } from './helpers/cli.js';

const BLOCK = pathToFileURL(join(ROOT, 'src', '__tests__', 'helpers', 'no-network.mjs')).href;

interface BlockedRun {
  status: number | null;
  output: string;
  /** Every line the block wrote: "loaded", then the name of each network function called. */
  log: string[];
}

/**
 * Run `node --import <block> <args>` from the package root, with plain output and an empty
 * per-user cache unless `env` names another. A child that hangs is killed, so it fails.
 */
function runBlocked(args: string[], env: Record<string, string> = {}): BlockedRun {
  const dir = mkdtempSync(join(tmpdir(), 'discepta-verifier-no-network-'));
  const log = join(dir, 'network-calls.log');
  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    FORCE_COLOR: '0',
    XDG_CACHE_HOME: join(dir, 'empty-cache'),
    NO_NETWORK_LOG: log,
    ...env,
  };
  delete childEnv.NO_COLOR;
  const result = spawnSync(process.execPath, ['--import', BLOCK, ...args], {
    cwd: ROOT,
    encoding: 'utf-8',
    env: childEnv,
    timeout: 15_000,
  });
  let lines: string[] = [];
  try {
    lines = readFileSync(log, 'utf-8').split('\n').filter((line) => line !== '');
  } catch {
    // No log means the block never loaded; the checks on `log` then fail.
  }
  return { status: result.status, output: result.stdout + result.stderr, log: lines };
}

/** Calls each function the block replaces, as a program would, and reports what happened. */
const PROBE = `
import { readFileSync } from 'node:fs';
import { connect as netConnect, createServer } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { get as httpGet } from 'node:http';
import { get as httpsGet } from 'node:https';
import { connect as http2Connect } from 'node:http2';
import { createSocket } from 'node:dgram';
import { lookup, resolve4, Resolver } from 'node:dns';
import { resolveTxt } from 'node:dns/promises';
import { execFile, spawnSync } from 'node:child_process';
import { Worker } from 'node:worker_threads';

const host = 'keys.example.invalid';
const calls = {
  fetch: () => fetch('https://' + host + '/keys.json'),
  WebSocket: () => new WebSocket('wss://' + host + '/'),
  'net.connect': () => netConnect(443, host),
  'tls.connect': () => tlsConnect(443, host),
  'http.get': () => httpGet('http://' + host + '/'),
  'https.get': () => httpsGet('https://' + host + '/'),
  'http2.connect': () => http2Connect('https://' + host),
  'net.Server.listen': () => createServer().listen(0),
  'dgram.createSocket': () => createSocket('udp4'),
  'dns.lookup': () => lookup(host, () => {}),
  'dns.resolve4': () => resolve4(host, () => {}),
  'dns.Resolver.resolve4': () => new Resolver().resolve4(host, () => {}),
  'dns/promises.resolveTxt': () => resolveTxt(host),
  'child_process.spawnSync': () => spawnSync('curl', ['https://' + host]),
  'child_process.execFile': () => execFile('curl', ['https://' + host]),
  'worker_threads.Worker': () => new Worker('0', { eval: true }),
};
const logged = () => readFileSync(process.env.NO_NETWORK_LOG, 'utf-8').split('\\n').filter(Boolean).length;
const report = {};
for (const [name, call] of Object.entries(calls)) {
  const before = logged();
  let threw = false;
  try {
    await call();
  } catch {
    threw = true;
  }
  report[name] = { threw, logged: logged() - before };
}
console.log(JSON.stringify(report));
`;

const MANIFEST = ['--manifest', 'examples/keys.json'];
const REVOKED = ['--manifest', 'examples/tampered/keys-revoked.json'];

/** Every example case, passing and failing, with the exit code `verify` gives without the block. */
const VERIFY_CASES: Array<{ name: string; args: string[]; exit: number }> = [
  { name: 'the example certificate', args: ['examples/certificate.json', ...MANIFEST], exit: 0 },
  { name: 'the same, with --json', args: ['examples/certificate.json', ...MANIFEST, '--json'], exit: 0 },
  {
    name: 'the same, against its document',
    args: ['examples/certificate.json', ...MANIFEST, '--check-coherence', 'examples/document.md'],
    exit: 0,
  },
  { name: 'an edited finding', args: ['examples/tampered/findings.json', ...MANIFEST], exit: 3 },
  { name: 'an edited filename', args: ['examples/tampered/filename.json', ...MANIFEST], exit: 0 },
  {
    name: 'an edited document',
    args: ['examples/certificate.json', ...MANIFEST, '--check-coherence', 'examples/tampered/document.md'],
    exit: 3,
  },
  { name: 'an edited ledger row', args: ['examples/tampered/ledger.json', ...MANIFEST], exit: 3 },
  { name: 'a raised claim level', args: ['examples/tampered/claim-level.json', ...MANIFEST], exit: 3 },
  { name: 'a copy re-signed with another key', args: ['examples/tampered/re-signed.json', ...MANIFEST], exit: 3 },
  { name: 'a removed signature', args: ['examples/tampered/no-signature.json', ...MANIFEST], exit: 2 },
  { name: 'a revoked key', args: ['examples/certificate.json', ...REVOKED], exit: 4 },
  { name: 'a revoked key, with --allow-revoked', args: ['examples/certificate.json', ...REVOKED, '--allow-revoked'], exit: 0 },
  { name: 'no key manifest at all', args: ['examples/certificate.json'], exit: 9 },
];

describe('the network block', () => {
  it('stops and records every function it replaces, called the way a program calls it', () => {
    const run = runBlocked(['--input-type=module', '--eval', PROBE]);
    expect(run.status, run.output).toBe(0);
    expect(run.log[0]).toBe('loaded');
    const report = JSON.parse(run.output) as Record<string, { threw: boolean; logged: number }>;
    expect(Object.keys(report)).toHaveLength(16);
    for (const [name, { threw, logged }] of Object.entries(report)) {
      expect({ name, threw, recorded: logged > 0 }).toEqual({ name, threw: true, recorded: true });
    }
  });

  it.each([
    ['keys pull --url', ['keys', 'pull', '--url', 'https://keys.example.invalid/keys.json']],
    ['keys list --url', ['keys', 'list', '--url', 'https://keys.example.invalid/keys.json']],
  ])('catches %s, which fetches: exit 9, with the fetch on record', (_name, args) => {
    const run = runBlocked([DIST_ENTRY, ...args]);
    expect(run.status, run.output).toBe(9);
    expect(run.output).toContain('Failed to fetch the key manifest');
    expect(run.log).toEqual(['loaded', 'fetch']);
  });
});

describe('verify uses no network', () => {
  it.each(VERIFY_CASES)('$name: exit $exit', ({ args, exit }) => {
    const run = runBlocked([DIST_ENTRY, 'verify', ...args]);
    expect(run.status, run.output).toBe(exit);
    expect(run.log).toEqual(['loaded']);
  });

  it('with keys from the per-user cache: exit 0', () => {
    const cacheHome = mkdtempSync(join(tmpdir(), 'discepta-verifier-no-network-cache-'));
    mkdirSync(join(cacheHome, 'discepta-verifier'));
    copyFileSync(join(ROOT, 'examples', 'keys.json'), join(cacheHome, 'discepta-verifier', 'manifest.json'));
    const run = runBlocked([DIST_ENTRY, 'verify', 'examples/certificate.json'], { XDG_CACHE_HOME: cacheHome });
    expect(run.status, run.output).toBe(0);
    expect(run.output).toContain('(per-user cache; the URL it came from is not recorded)');
    expect(run.log).toEqual(['loaded']);
  });
});
