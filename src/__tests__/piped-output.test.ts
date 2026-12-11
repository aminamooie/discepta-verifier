/**
 * Output written to a pipe arrives whole.
 *
 * On macOS, Node writes to a pipe asynchronously, and a pipe holds 64 KiB. A process that
 * exits right after writing loses whatever was still queued: a 2,000-key `keys list --json`
 * stopped at 65,536 bytes and did not parse. Every run must exit only once stdout and stderr
 * have written everything, pass or failure, with the same exit codes as before. These tests run
 * the built CLI with stdout and stderr as pipes, as `cli | jq` would.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { DIST_ENTRY, ROOT, runCli, runCliAsync } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, writeJson } from './helpers/fixtures.js';

const KEYS = 2000;

function largeManifest(): Record<string, unknown> {
  return {
    manifestVersion: 'keys.v1',
    publishedAt: '2026-01-01T00:00:00Z',
    keys: Array.from({ length: KEYS }, (_, i) => ({
      keyId: `key-${i}`,
      algo: 'eddsa_ed25519',
      publicKeyBase64: Buffer.from(
        generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x as string,
        'base64url'
      ).toString('base64'),
      createdAt: '2026-01-01T00:00:00Z',
      status: 'active',
    })),
  };
}

describe('built CLI: long output through a pipe', () => {
  let dir: string;
  let manifestPath: string;
  let manifestJson: string;
  let failing: string;
  let keysPath: string;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    dir = tempDir('piped-output');
    const manifest = largeManifest();
    manifestJson = JSON.stringify(manifest);
    manifestPath = writeJson(dir, 'large-manifest.json', manifest);

    // A signed certificate whose 2,000 claims all have IDs the schema refuses.
    const key = makeKey('pipe-key');
    keysPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
    const cert = v1Cert();
    cert.findingsCore.claims = Array.from({ length: 2000 }, (_, i) => ({
      id: `bad-${i}`,
      type: 'claim' as const,
      title: 'A claim',
      description: 'd',
    }));
    failing = writeJson(dir, 'large-schema-failure.json', seal(cert, key));

    server = createServer((req, res) => {
      res.writeHead(req.url === '/large-manifest.json' ? 200 : 404, { 'content-type': 'application/json' });
      res.end(req.url === '/large-manifest.json' ? manifestJson : '');
    });
    await new Promise<void>((done, fail) => {
      server.once('error', fail);
      server.listen(0, '127.0.0.1', () => done());
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((done) => server.close(() => done()));
  });

  it('keys list --json of 2,000 keys parses in full (exit 0)', () => {
    const result = runCli(['keys', 'list', '--manifest', manifestPath, '--json']);
    expect(result.status).toBe(0);
    expect(Buffer.byteLength(result.stdout)).toBeGreaterThan(65536);
    const out = JSON.parse(result.stdout);
    expect(out.keyCount).toBe(KEYS);
    expect(out.keys).toHaveLength(KEYS);
    expect(out.keys[KEYS - 1].keyId).toBe(`key-${KEYS - 1}`);
  });

  it('keys list of 2,000 keys prints through to its last line (exit 0)', () => {
    const result = runCli(['keys', 'list', '--manifest', manifestPath]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(`key-${KEYS - 1}`);
    expect(result.stdout.trimEnd().split('\n').pop()).toContain('Trust rests on these fingerprints');
  });

  it('keys pull --json of 2,000 keys parses in full (exit 0)', async () => {
    const result = await runCliAsync(['keys', 'pull', '--url', `${base}/large-manifest.json`, '--json'], {
      env: { XDG_CACHE_HOME: tempDir('piped-pull') },
    });
    expect(result.status).toBe(0);
    const out = JSON.parse(result.stdout);
    expect(out.keyCount).toBe(KEYS);
    expect(out.keys).toHaveLength(KEYS);
  });

  it('a schema failure listing 2,000 errors parses in full with --json (exit 2)', () => {
    const result = runCli(['verify', failing, '--manifest', keysPath, '--json']);
    expect(result.status).toBe(2);
    expect(Buffer.byteLength(result.stdout)).toBeGreaterThan(65536);
    const out = JSON.parse(result.stdout);
    expect(out.exitCode).toBe(2);
    expect(out.details).toHaveLength(2000);
    expect(out.details[1999]).toContain("'bad-1999'");
  });

  it('the same failure without --json prints all 2,000 errors on stderr (exit 2)', () => {
    const result = runCli(['verify', failing, '--manifest', keysPath]);
    expect(result.status).toBe(2);
    const lines = result.stderr.trimEnd().split('\n');
    expect(lines).toHaveLength(2001);
    expect(lines[2000]).toContain("'bad-1999'");
  });

  it('a reader that closes the pipe early: the run keeps its own exit code, and nothing crashes', () => {
    const run = (args: string) => {
      const script = `"${process.execPath}" "${DIST_ENTRY}" ${args} 2>"${join(dir, 'stderr.txt')}" | head -c 10 >/dev/null; echo "\${PIPESTATUS[0]}"; cat "${join(dir, 'stderr.txt')}"`;
      return spawnSync('/bin/bash', ['-c', script], { cwd: ROOT, encoding: 'utf-8', env: { ...process.env, FORCE_COLOR: '0' } });
    };
    const failed = run('verify examples/tampered/findings.json --manifest examples/keys.json --json');
    expect(failed.stdout.split('\n')[0]).toBe('3');
    expect(failed.stdout).not.toContain('EPIPE');
    const listed = run(`keys list --manifest "${manifestPath}" --json`);
    expect(listed.stdout.split('\n')[0]).toBe('0');
    expect(listed.stdout).not.toContain('EPIPE');
  });
});
