/**
 * A key manifest URL can carry a credential (https://user:pass@host/...) or a token in its
 * query (a presigned link, say). `keys pull` and `keys list --url` refuse the first (exit 2)
 * before fetching anything. They fetch the second as given, but record and print only its
 * origin and path. No message repeats a URL whole. Most cases run the built CLI against a
 * server on this machine.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { checkManifestUrl, ManifestUrlError } from '../lib/manifest.js';
import { runCli, runCliAsync } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, writeJson } from './helpers/fixtures.js';

const PASSWORD = 'hunter2-PASSWORD';
const TOKEN = 'SECRET-TOKEN-4f9a';

/** The exception checkManifestUrl throws for `url`, or undefined. */
function refusal(url: string): ManifestUrlError | undefined {
  try {
    checkManifestUrl(url);
  } catch (error) {
    return error as ManifestUrlError;
  }
  return undefined;
}

/** Every file in a per-user cache folder, as one text. */
function cacheText(cacheHome: string): string {
  const dir = join(cacheHome, 'discepta-verifier');
  return readdirSync(dir)
    .map((name) => readFileSync(join(dir, name), 'utf-8'))
    .join('\n');
}

describe('checkManifestUrl(): credentials, and what a refusal repeats', () => {
  it('refuses a URL with a username, a password or both, with exit code 2, and repeats neither', () => {
    for (const url of [
      `https://alice:${PASSWORD}@keys.example.invalid/manifest.json`,
      `https://:${PASSWORD}@keys.example.invalid/manifest.json`,
      'https://alice@keys.example.invalid/manifest.json',
      `http://alice:${PASSWORD}@127.0.0.1:8080/keys.json`,
    ]) {
      const error = refusal(url);
      expect(error, url).toBeInstanceOf(ManifestUrlError);
      expect(error?.exitCode, url).toBe(2);
      expect(error?.message).toContain('username or password');
      expect(error?.message).not.toContain(PASSWORD);
      expect(error?.message).not.toContain('alice');
    }
  });

  it('refuses a string that is not a URL (exit code 1) without repeating it', () => {
    const error = refusal(`keys.example.invalid/manifest.json?token=${TOKEN}`);
    expect(error).toBeInstanceOf(ManifestUrlError);
    expect(error?.exitCode).toBe(1);
    expect(error?.message).not.toContain(TOKEN);
  });

  it('accepts a URL with a query, which the fetch then uses as given', () => {
    expect(checkManifestUrl(`https://keys.example.com/manifest.json?token=${TOKEN}`).search).toBe(`?token=${TOKEN}`);
  });
});

describe('built CLI: a manifest URL with credentials or a token', () => {
  let dir: string;
  let cert: string;
  let server: Server;
  let base: string;
  /** The request target of every request the server received, query included. */
  const requests: string[] = [];

  beforeAll(async () => {
    dir = tempDir('manifest-url');
    const key = makeKey('url-key');
    cert = writeJson(dir, 'cert.json', seal(v1Cert(), key));
    const served = JSON.stringify(manifestFor([{ key }]));
    server = createServer((req, res) => {
      requests.push(req.url ?? '');
      if ((req.url ?? '').split('?')[0] === '/keys.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(served);
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    // Fail at once with the listen error (a port refused, say), not with a hook timeout.
    await new Promise<void>((done, fail) => {
      server.once('error', fail);
      server.listen(0, '127.0.0.1', () => done());
    });
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((done) => server.close(() => done()));
    rmSync(dir, { recursive: true, force: true });
  });

  it('keys pull and keys list --url refuse a URL with a username or password (exit 2): nothing fetched or printed', async () => {
    const cacheHome = tempDir('credential-url');
    const url = `${base.replace('http://', `http://alice:${PASSWORD}@`)}/keys.json`;
    const before = requests.length;
    for (const args of [
      ['keys', 'pull', '--url', url],
      ['keys', 'pull', '--url', url, '--json'],
      ['keys', 'list', '--url', url],
      ['keys', 'list', '--url', url, '--json'],
    ]) {
      const r = await runCliAsync(args, { env: { XDG_CACHE_HOME: cacheHome } });
      const label = args.join(' ');
      expect(r.status, label).toBe(2);
      expect(r.stdout + r.stderr, label).toContain('username or password');
      expect(r.stdout + r.stderr, label).not.toContain(PASSWORD);
      expect(r.stdout, label).not.toContain('Fetching');
      if (args.includes('--json')) expect(JSON.parse(r.stdout).exitCode, label).toBe(2);
    }
    expect(requests.length).toBe(before);
    expect(existsSync(join(cacheHome, 'discepta-verifier'))).toBe(false);
  });

  it('keys pull fetches a URL with a token as given, but neither the cache nor any output holds the token', async () => {
    const cacheHome = tempDir('token-url');
    const env = { XDG_CACHE_HOME: cacheHome };
    const url = `${base}/keys.json?token=${TOKEN}#fragment-${TOKEN}`;

    const before = requests.length;
    const pull = await runCliAsync(['keys', 'pull', '--url', url], { env });
    expect(pull.status, pull.stderr).toBe(0);
    // The server received the query, so the fetch used the URL as given. (No HTTP client
    // sends the fragment.)
    expect(requests.slice(before)).toEqual([`/keys.json?token=${TOKEN}`]);
    expect(pull.stdout).toContain(`Fetching from ${base}/keys.json...`);
    expect(pull.stdout).toContain(`From:      ${base}/keys.json at `);
    expect(pull.stdout + pull.stderr).not.toContain(TOKEN);
    expect(cacheText(cacheHome)).not.toContain(TOKEN);
    const record = JSON.parse(readFileSync(join(cacheHome, 'discepta-verifier', 'manifest-source.json'), 'utf-8'));
    expect(record.url).toBe(`${base}/keys.json`);

    const pullJson = await runCliAsync(['keys', 'pull', '--url', url, '--json'], { env });
    expect(pullJson.status).toBe(0);
    expect(pullJson.stdout).not.toContain(TOKEN);
    const pulled = JSON.parse(pullJson.stdout);
    expect(pulled.url).toBe(`${base}/keys.json`);
    expect(pulled.pulledFrom.url).toBe(`${base}/keys.json`);
    expect(cacheText(cacheHome)).not.toContain(TOKEN);

    // verify and keys list print the recorded source, without the token.
    for (const args of [['verify', cert], ['verify', cert, '--json'], ['keys', 'list'], ['keys', 'list', '--json']]) {
      const r = runCli(args, { env });
      const label = args.join(' ');
      expect(r.status, label).toBe(0);
      expect(r.stdout, label).toContain(`${base}/keys.json`);
      expect(r.stdout + r.stderr, label).not.toContain(TOKEN);
    }
  });

  it('keys list --url fetches a URL with a token as given, and shows where it came from without the token', async () => {
    const url = `${base}/keys.json?token=${TOKEN}`;
    const before = requests.length;
    const json = await runCliAsync(['keys', 'list', '--url', url, '--json']);
    expect(json.status, json.stderr).toBe(0);
    expect(requests.slice(before)).toEqual([`/keys.json?token=${TOKEN}`]);
    expect(json.stdout).not.toContain(TOKEN);
    expect(JSON.parse(json.stdout).location).toBe(`${base}/keys.json`);

    const human = await runCliAsync(['keys', 'list', '--url', url]);
    expect(human.status).toBe(0);
    expect(human.stdout).toContain(`Source:    ${base}/keys.json (url)`);
    expect(human.stdout + human.stderr).not.toContain(TOKEN);
  });

  it('a failed fetch names the URL without its query (exit 9)', async () => {
    for (const command of ['pull', 'list']) {
      const r = await runCliAsync(['keys', command, '--url', `${base}/missing.json?token=${TOKEN}`]);
      expect(r.status, command).toBe(9);
      expect(r.stderr, command).toContain(`Failed to fetch the key manifest from ${base}/missing.json`);
      expect(r.stdout + r.stderr, command).not.toContain(TOKEN);
    }
  });

  it('a string that is not a URL is refused (exit 1) without being repeated', () => {
    const r = runCli(['keys', 'pull', '--url', `keys.example.invalid/manifest.json?token=${TOKEN}`]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('Not a valid URL');
    expect(r.stdout + r.stderr).not.toContain(TOKEN);
  });

  it('a source record that holds a query, as an older build could write, is printed without it', async () => {
    const cacheHome = tempDir('old-record');
    const env = { XDG_CACHE_HOME: cacheHome };
    expect((await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], { env })).status).toBe(0);
    const recordPath = join(cacheHome, 'discepta-verifier', 'manifest-source.json');
    const record = JSON.parse(readFileSync(recordPath, 'utf-8'));
    writeFileSync(recordPath, JSON.stringify({ ...record, url: `${base}/keys.json?token=${TOKEN}` }));
    for (const args of [['verify', cert], ['keys', 'list', '--json']]) {
      const r = runCli(args, { env });
      const label = args.join(' ');
      expect(r.status, label).toBe(0);
      expect(r.stdout, label).toContain(`${base}/keys.json`);
      expect(r.stdout + r.stderr, label).not.toContain(TOKEN);
    }
  });
});
