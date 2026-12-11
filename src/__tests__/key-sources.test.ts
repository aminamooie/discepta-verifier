/**
 * Where keys come from: the trust anchor.
 *
 * verify checks a signature with the manifest entry whose keyId the certificate names, so whoever
 * chooses the manifest chooses what verifies. Keys must come only from a file the user names with --manifest, or
 * from the per-user cache that only `keys pull --url` writes; never from the current directory,
 * where a downloaded folder could ship a manifest holding its own key next to a forged
 * certificate. Every run that reaches the key reports the manifest's location and the signing
 * key's fingerprint.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { checkManifestUrl, ManifestUrlError, publicKeyFingerprint, userCacheDir } from '../lib/manifest.js';
import { runCli, runCliAsync } from './helpers/cli.js';
import {
  KEY_CREATED_AT,
  makeKey,
  manifestFor,
  seal,
  tempDir,
  v1Cert,
  writeJson,
  type TestKey,
} from './helpers/fixtures.js';

/** Fingerprint computed here, independently of the code under test. */
function fingerprintOf(key: TestKey): string {
  return 'sha256:' + createHash('sha256').update(Buffer.from(key.publicKeyBase64, 'base64')).digest('hex');
}

describe('userCacheDir()', () => {
  it('uses XDG_CACHE_HOME when it is an absolute path', () => {
    expect(userCacheDir({ XDG_CACHE_HOME: '/var/cache-home' })).toBe(join('/var/cache-home', 'discepta-verifier'));
  });

  it('ignores a relative XDG_CACHE_HOME, which would resolve against the current directory', () => {
    expect(userCacheDir({ XDG_CACHE_HOME: '.cache' })).toBe(join(homedir(), '.cache', 'discepta-verifier'));
  });

  it('falls back to ~/.cache when XDG_CACHE_HOME is unset or empty', () => {
    const expected = join(homedir(), '.cache', 'discepta-verifier');
    expect(userCacheDir({})).toBe(expected);
    expect(userCacheDir({ XDG_CACHE_HOME: '' })).toBe(expected);
  });
});

describe('publicKeyFingerprint()', () => {
  it('is sha256 over the raw key bytes (known answer: 32 zero bytes, from shasum -a 256)', () => {
    expect(publicKeyFingerprint('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')).toBe(
      'sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925'
    );
  });
});

describe('checkManifestUrl()', () => {
  it('accepts https anywhere and plain http only on this machine', () => {
    for (const url of [
      'https://keys.example.com/manifest.json',
      'http://127.0.0.1:8080/keys.json',
      'http://localhost/keys.json',
      'http://[::1]:9000/keys.json',
    ]) {
      expect(checkManifestUrl(url).href).toBe(new URL(url).href);
    }
  });

  it('refuses plain http to another host, other schemes, and non-URLs', () => {
    for (const url of ['http://keys.example.com/manifest.json', 'file:///etc/hosts', 'ftp://example.com/k', 'not a url']) {
      expect(() => checkManifestUrl(url)).toThrow(ManifestUrlError);
    }
  });
});

describe('built CLI: where keys come from', () => {
  let dir: string;
  let genuine: TestKey;
  let attacker: TestKey;
  let genuineCert: string;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    dir = tempDir('key-sources');
    genuine = makeKey('genuine-key');
    attacker = makeKey('attacker-key');
    genuineCert = writeJson(dir, 'genuine.json', seal(v1Cert(), genuine));

    const served = JSON.stringify(manifestFor([{ key: genuine }]));
    server = createServer((req, res) => {
      if (req.url === '/keys.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(served);
      } else if (req.url === '/bad.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"manifestVersion":"not-a-manifest"}');
      } else if (req.url === '/redirect') {
        res.writeHead(302, { location: '/keys.json' });
        res.end();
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

  /** A folder holding a certificate forged with the attacker's key and the attacker's manifest in every likely spot. */
  function plantedFolder(): string {
    const folder = tempDir('planted');
    const attackerManifest = JSON.stringify(manifestFor([{ key: attacker }]));
    for (const relative of ['.cache/keys', '.cache/discepta-verifier', '.']) {
      mkdirSync(join(folder, relative), { recursive: true });
      writeFileSync(join(folder, relative, 'manifest.json'), attackerManifest);
    }
    writeFileSync(join(folder, 'keys.json'), attackerManifest);
    writeJson(folder, 'forged.json', seal(v1Cert(), attacker));
    return folder;
  }

  it('ignores key manifests planted in the current directory (exit 9, nothing verified)', () => {
    const folder = plantedFolder();
    const emptyCache = tempDir('empty-cache');
    const human = runCli(['verify', 'forged.json'], { cwd: folder, env: { XDG_CACHE_HOME: emptyCache } });
    expect(human.status).toBe(9);
    expect(human.stderr).toContain('No key manifest');
    const json = runCli(['verify', 'forged.json', '--json'], { cwd: folder, env: { XDG_CACHE_HOME: emptyCache } });
    expect(json.status).toBe(9);
    expect(JSON.parse(json.stdout).exitCode).toBe(9);
    expect(JSON.parse(json.stdout).error).toContain('No key manifest');
  });

  it('ignores a relative XDG_CACHE_HOME that points into the current directory (exit 9)', () => {
    const folder = plantedFolder();
    const emptyHome = tempDir('empty-home');
    const { status, stderr } = runCli(['verify', 'forged.json'], {
      cwd: folder,
      env: { XDG_CACHE_HOME: '.cache', HOME: emptyHome },
    });
    expect(status).toBe(9);
    expect(stderr).toContain(join(emptyHome, '.cache', 'discepta-verifier', 'manifest.json'));
  });

  it('verify --manifest reports where the keys came from and the signing key fingerprint', () => {
    const manifestPath = writeJson(dir, 'genuine-keys.json', manifestFor([{ key: genuine }]));
    const human = runCli(['verify', genuineCert, '--manifest', manifestPath]);
    expect(human.status).toBe(0);
    expect(human.stdout).toContain(`Keys from:   ${manifestPath} (--manifest)`);
    expect(human.stdout).toContain(`Fingerprint: ${fingerprintOf(genuine)}`);
    expect(human.stdout).toContain('compare it with one the issuer publishes');

    const json = JSON.parse(runCli(['verify', genuineCert, '--manifest', manifestPath, '--json']).stdout);
    expect(json.key).toEqual({
      source: 'manifest',
      path: manifestPath,
      keyId: 'genuine-key',
      fingerprint: fingerprintOf(genuine),
      status: 'active',
      createdAt: KEY_CREATED_AT,
    });
  });

  it('a signature failure still reports the key that was tried and its fingerprint (exit 3)', () => {
    const attackerManifest = writeJson(dir, 'attacker-keys.json', manifestFor([{ key: { ...attacker, keyId: 'genuine-key' } }]));
    const { status, stdout } = runCli(['verify', genuineCert, '--manifest', attackerManifest, '--json']);
    expect(status).toBe(3);
    const json = JSON.parse(stdout);
    expect(json.error).toBe('Signature verification failed');
    expect(json.details.key.fingerprint).toBe(fingerprintOf(attacker));
  });

  it('keys pull --url writes the per-user cache, and verify then uses it from any directory', async () => {
    const cacheHome = tempDir('cache-home');
    const pull = await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(pull.status).toBe(0);
    const cached = join(cacheHome, 'discepta-verifier', 'manifest.json');
    expect(existsSync(cached)).toBe(true);
    expect(pull.stdout).toContain(fingerprintOf(genuine));

    const verify = runCli(['verify', genuineCert], { cwd: tempDir('elsewhere'), env: { XDG_CACHE_HOME: cacheHome } });
    expect(verify.status).toBe(0);
    expect(verify.stdout).toContain(`Keys from:   ${cached} (per-user cache, pulled from ${base}/keys.json at `);
    expect(verify.stdout).toContain(`Fingerprint: ${fingerprintOf(genuine)}`);

    const json = runCli(['verify', genuineCert, '--json'], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(JSON.parse(json.stdout).key.pulledFrom.url).toBe(`${base}/keys.json`);
    const listed = runCli(['keys', 'list'], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(listed.stdout).toContain(`pulled from ${base}/keys.json at `);
  });

  it('the cache credits a URL only for the manifest keys pull wrote: a manifest put there by hand has no recorded source', async () => {
    const cacheHome = tempDir('hand-placed');
    expect((await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], { env: { XDG_CACHE_HOME: cacheHome } })).status).toBe(0);
    // Replace the pulled manifest with another valid one; the record of the pull no longer matches it.
    writeJson(join(cacheHome, 'discepta-verifier'), 'manifest.json', manifestFor([{ key: genuine }, { key: attacker }]));
    const verify = runCli(['verify', genuineCert], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(verify.status).toBe(0);
    expect(verify.stdout).toContain('(per-user cache; the URL it came from is not recorded)');
    expect(verify.stdout).not.toContain('pulled from');
  });

  it('without XDG_CACHE_HOME, keys pull writes ~/.cache/discepta-verifier/manifest.json', async () => {
    const home = tempDir('home');
    const pull = await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], {
      env: { XDG_CACHE_HOME: undefined, HOME: home },
    });
    expect(pull.status).toBe(0);
    expect(existsSync(join(home, '.cache', 'discepta-verifier', 'manifest.json'))).toBe(true);
  });

  it('a corrupt cached manifest is an error (exit 7), never skipped', () => {
    const cacheHome = tempDir('corrupt-cache');
    mkdirSync(join(cacheHome, 'discepta-verifier'));
    writeFileSync(join(cacheHome, 'discepta-verifier', 'manifest.json'), '{ not json');
    const { status, stderr } = runCli(['verify', genuineCert], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(status).toBe(7);
    expect(stderr).toContain('cached key manifest');
  });

  it('keys pull has no default URL: --url is required (exit 1)', () => {
    const { status, stderr } = runCli(['keys', 'pull']);
    expect(status).toBe(1);
    expect(stderr).toBe("✗ Required option '--url <url>' not specified\n");
  });

  it('keys pull refuses plain http to another host, before any network access and before saying it is fetching (exit 1)', () => {
    const { status, stdout, stderr } = runCli(['keys', 'pull', '--url', 'http://keys.example.invalid/manifest.json']);
    expect(status).toBe(1);
    expect(stderr).toContain('use https://');
    expect(stdout).not.toContain('Fetching');
  });

  it('keys pull: an unreachable server exits 9', async () => {
    const closed = createServer();
    await new Promise<void>((done, fail) => {
      closed.once('error', fail);
      closed.listen(0, '127.0.0.1', () => done());
    });
    const port = (closed.address() as AddressInfo).port;
    await new Promise<void>((done) => closed.close(() => done()));
    const { status } = await runCliAsync(['keys', 'pull', '--url', `http://127.0.0.1:${port}/keys.json`]);
    expect(status).toBe(9);
  });

  it('keys pull: an invalid manifest exits 7 and caches nothing', async () => {
    const cacheHome = tempDir('invalid-pull');
    const { status } = await runCliAsync(['keys', 'pull', '--url', `${base}/bad.json`], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(status).toBe(7);
    expect(existsSync(join(cacheHome, 'discepta-verifier', 'manifest.json'))).toBe(false);
  });

  it('keys pull: a redirect is refused (exit 9)', async () => {
    const { status } = await runCliAsync(['keys', 'pull', '--url', `${base}/redirect`]);
    expect(status).toBe(9);
  });

  it('--no-network refuses keys pull and keys list --url (exit 9), without saying it is fetching', () => {
    const pull = runCli(['--no-network', 'keys', 'pull', '--url', `${base}/keys.json`]);
    expect(pull.status).toBe(9);
    expect(pull.stdout).not.toContain('Fetching');
    expect(runCli(['keys', 'list', '--url', `${base}/keys.json`, '--no-network']).status).toBe(9);
  });

  it('keys list: reads the per-user cache, a --manifest file or a --url, and shows fingerprints', async () => {
    const cacheHome = tempDir('list-cache');
    const env = { XDG_CACHE_HOME: cacheHome };

    // Nothing cached: exit 9, as the README's table says for "no key manifest".
    const empty = runCli(['keys', 'list'], { env });
    expect(empty.status).toBe(9);
    expect(empty.stderr).toContain('keys pull --url');

    const fromUrl = await runCliAsync(['keys', 'list', '--url', `${base}/keys.json`, '--json'], { env });
    expect(fromUrl.status).toBe(0);
    expect(JSON.parse(fromUrl.stdout).keys[0].fingerprint).toBe(fingerprintOf(genuine));
    expect(existsSync(join(cacheHome, 'discepta-verifier', 'manifest.json'))).toBe(false);

    const manifestPath = writeJson(dir, 'list-keys.json', manifestFor([{ key: genuine }]));
    const fromFile = runCli(['keys', 'list', '--manifest', manifestPath], { env });
    expect(fromFile.status).toBe(0);
    expect(fromFile.stdout).toContain(`Fingerprint: ${fingerprintOf(genuine)}`);

    expect((await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], { env })).status).toBe(0);
    const fromCache = runCli(['keys', 'list'], { env });
    expect(fromCache.status).toBe(0);
    expect(fromCache.stdout).toContain(join(cacheHome, 'discepta-verifier', 'manifest.json'));
    expect(fromCache.stdout).toContain(fingerprintOf(genuine));
  });

  it('keys list refuses --manifest and --url together (exit 1)', () => {
    const { status } = runCli(['keys', 'list', '--manifest', 'a.json', '--url', `${base}/keys.json`]);
    expect(status).toBe(1);
  });

  it('the pulled cache file holds the manifest that was served', async () => {
    const cacheHome = tempDir('pulled-content');
    await runCliAsync(['keys', 'pull', '--url', `${base}/keys.json`], { env: { XDG_CACHE_HOME: cacheHome } });
    const cached = JSON.parse(readFileSync(join(cacheHome, 'discepta-verifier', 'manifest.json'), 'utf-8'));
    expect(cached).toEqual(manifestFor([{ key: genuine }]));
  });
});
