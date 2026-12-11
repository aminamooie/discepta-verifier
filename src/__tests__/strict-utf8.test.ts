/**
 * Certificates and key manifests are read as strict UTF-8.
 *
 * Reading a file as 'utf-8' with Node's decoder replaces each byte sequence that is not UTF-8
 * with U+FFFD. Then a byte FF can stand where the signed text had U+FFFD, and the file still
 * verifies: two different files read as the same text. A certificate (exit 2) or a manifest
 * (exit 7) that is not UTF-8 must fail, with the byte offset of the first bad sequence, from
 * every place it is read. The original document for --check-coherence keeps the issuer's
 * decoding, which replaces such bytes (see document-decoding.test.ts).
 *
 * The functions under test are read from the module namespace inside each test, so a missing
 * one fails that test alone.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import * as strictJson from '../lib/strict-json.js';
import { runCli, runCliAsync } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v3Cert, type TestKey } from './helpers/fixtures.js';

const REPLACEMENT = String.fromCodePoint(0xfffd);
const REPLACEMENT_BYTES = Buffer.from(REPLACEMENT, 'utf8');

/** `text` as UTF-8, with the bytes of its one U+FFFD replaced by `bad`; and where they start. */
function withBadBytes(text: string, bad: number[]): { bytes: Buffer; offset: number } {
  const good = Buffer.from(text, 'utf8');
  const offset = good.indexOf(REPLACEMENT_BYTES);
  if (offset < 0 || good.indexOf(REPLACEMENT_BYTES, offset + 1) >= 0) throw new Error('need exactly one U+FFFD');
  const bytes = Buffer.concat([good.subarray(0, offset), Buffer.from(bad), good.subarray(offset + REPLACEMENT_BYTES.length)]);
  return { bytes, offset };
}

const fatal = (bytes: Uint8Array) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
const decodes = (bytes: Uint8Array) => {
  try {
    fatal(bytes);
    return true;
  } catch {
    return false;
  }
};

/** A small seeded generator (mulberry32), so every run checks the same byte strings. */
function generator(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Bytes at the edges of the UTF-8 ranges, where a decoder is most likely to be wrong. */
const EDGES = [
  0x00, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef,
  0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xfe, 0xff,
];

describe('firstInvalidUtf8() and decodeUtf8Strict()', () => {
  it('agree with a fatal TextDecoder on 20,000 seeded byte strings, and give the exact offset', () => {
    const { firstInvalidUtf8, decodeUtf8Strict, JsonScanError } = strictJson;
    const next = generator(20261210);
    let invalid = 0;
    for (let n = 0; n < 20000; n += 1) {
      const length = Math.floor(next() * 11);
      const bytes = Uint8Array.from({ length }, () =>
        next() < 0.75 ? EDGES[Math.floor(next() * EDGES.length)] : Math.floor(next() * 256)
      );
      const offset = firstInvalidUtf8(bytes);
      expect(offset === -1, Buffer.from(bytes).toString('hex')).toBe(decodes(bytes));
      if (offset === -1) {
        expect(decodeUtf8Strict(bytes)).toBe(fatal(bytes));
        continue;
      }
      invalid += 1;
      // Everything before the offset is UTF-8, and the sequence at the offset is not.
      expect(decodes(bytes.subarray(0, offset))).toBe(true);
      expect(decodes(bytes.subarray(0, Math.min(bytes.length, offset + 4)))).toBe(false);
      let thrown: unknown;
      try {
        decodeUtf8Strict(bytes);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(JsonScanError);
      expect((thrown as InstanceType<typeof JsonScanError>).reason).toBe('invalid_utf8');
      expect((thrown as InstanceType<typeof JsonScanError>).offset).toBe(offset);
    }
    expect(invalid).toBeGreaterThan(5000);
  });

  it('refuses each kind of bad sequence: stray, overlong, surrogate, above U+10FFFF, cut short', () => {
    const { firstInvalidUtf8 } = strictJson;
    const cases: Array<[string, number[]]> = [
      ['stray continuation byte', [0x41, 0x80]],
      ['byte that never appears in UTF-8', [0x41, 0xff]],
      ['overlong form of "/"', [0x41, 0xc0, 0xaf]],
      ['overlong three-byte form', [0x41, 0xe0, 0x80, 0xaf]],
      ['surrogate U+D800', [0x41, 0xed, 0xa0, 0x80]],
      ['above U+10FFFF', [0x41, 0xf4, 0x90, 0x80, 0x80]],
      ['cut short at the end', [0x41, 0xe2, 0x82]],
      ['cut short before ASCII', [0x41, 0xe2, 0x82, 0x41]],
    ];
    for (const [name, bytes] of cases) expect(firstInvalidUtf8(Uint8Array.from(bytes)), name).toBe(1);
    // A byte-order mark, U+FFFD itself, and the largest code point are UTF-8.
    expect(firstInvalidUtf8(Uint8Array.from([0xef, 0xbb, 0xbf, 0xef, 0xbf, 0xbd, 0xf4, 0x8f, 0xbf, 0xbf]))).toBe(-1);
  });

  it('keeps a leading byte-order mark, for the JSON reader to allow one', () => {
    const { decodeUtf8Strict } = strictJson;
    expect(decodeUtf8Strict(Uint8Array.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d])).charCodeAt(0)).toBe(0xfeff);
  });
});

describe('built CLI: a certificate or manifest that is not UTF-8', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;
  let certText: string;
  let goodCert: string;
  let badCert: string;
  let badOffset: number;
  let manifestText: string;
  let badManifest: Buffer;
  let badManifestOffset: number;
  let badManifestPath: string;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    dir = tempDir('strict-utf8');
    key = makeKey('utf8-key');
    manifestPath = join(dir, 'keys.json');
    writeFileSync(manifestPath, JSON.stringify(manifestFor([{ key }]), null, 2));

    // A signed analysisId holding U+FFFD, then the same file with that character's three
    // bytes replaced by the one byte FF, which a replacing decoder reads back as U+FFFD.
    const cert = v3Cert();
    cert.analysisId = `signed-${REPLACEMENT}-id`;
    certText = JSON.stringify(seal(cert, key), null, 2);
    goodCert = join(dir, 'signed-replacement.json');
    writeFileSync(goodCert, certText);
    const bad = withBadBytes(certText, [0xff]);
    badCert = join(dir, 'invalid-utf8.json');
    writeFileSync(badCert, bad.bytes);
    badOffset = bad.offset;

    const manifest = manifestFor([{ key }]);
    manifest.publishedAt = `2026-01-01 ${REPLACEMENT}`;
    manifestText = JSON.stringify(manifest, null, 2);
    const badM = withBadBytes(manifestText, [0xff]);
    badManifest = badM.bytes;
    badManifestOffset = badM.offset;
    badManifestPath = join(dir, 'invalid-utf8-manifest.json');
    writeFileSync(badManifestPath, badManifest);

    server = createServer((req, res) => {
      res.writeHead(req.url === '/invalid-utf8-manifest.json' ? 200 : 404, { 'content-type': 'application/json' });
      res.end(req.url === '/invalid-utf8-manifest.json' ? badManifest : '');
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

  it('the certificate with the real U+FFFD verifies (exit 0): only the bytes differ', () => {
    expect(runCli(['verify', goodCert, '--manifest', manifestPath]).status).toBe(0);
    const goodManifest = join(dir, 'good-manifest.json');
    writeFileSync(goodManifest, manifestText);
    expect(runCli(['verify', goodCert, '--manifest', goodManifest]).status).toBe(0);
  });

  it('verify: the certificate with FF in its place fails (exit 2), giving the byte offset', () => {
    const human = runCli(['verify', badCert, '--manifest', manifestPath]);
    expect(human.status).toBe(2);
    expect(human.stdout).toBe('');
    expect(human.stderr).toContain('Failed to parse certificate JSON');
    expect(human.stderr).toContain(`The file is not valid UTF-8: the bytes from byte offset ${badOffset} (ff `);
    const json = runCli(['verify', badCert, '--manifest', manifestPath, '--json']);
    expect(json.status).toBe(2);
    const out = JSON.parse(json.stdout);
    expect(out.exitCode).toBe(2);
    expect(out.details).toContain(`byte offset ${badOffset} (ff `);
  });

  it('verify: other bad sequences in the same place fail too (exit 2)', () => {
    for (const bad of [[0xc0, 0xaf], [0xed, 0xa0, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xef, 0xbf], [0x80]]) {
      const { bytes, offset } = withBadBytes(certText, bad);
      const path = join(dir, `bad-${Buffer.from(bad).toString('hex')}.json`);
      writeFileSync(path, bytes);
      const result = runCli(['verify', path, '--manifest', manifestPath]);
      expect(result.status, path).toBe(2);
      expect(result.stderr).toContain(`byte offset ${offset} (`);
    }
  });

  it('diff: a certificate that is not UTF-8 fails (exit 2)', () => {
    const result = runCli(['diff', goodCert, badCert]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Failed to parse target certificate JSON');
    expect(result.stderr).toContain(`byte offset ${badOffset} (ff `);
  });

  it('a manifest file that is not UTF-8 fails (exit 7), for verify and keys list, giving the byte offset', () => {
    const verify = runCli(['verify', goodCert, '--manifest', badManifestPath]);
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain(`The file is not valid UTF-8: the bytes from byte offset ${badManifestOffset} (ff `);
    const list = runCli(['keys', 'list', '--manifest', badManifestPath, '--json']);
    expect(list.status).toBe(7);
    expect(JSON.parse(list.stdout).details).toContain(`byte offset ${badManifestOffset} (ff `);
  });

  it('a cached manifest that is not UTF-8 fails (exit 7), for verify and keys list', () => {
    const cacheHome = tempDir('utf8-cache');
    mkdirSync(join(cacheHome, 'discepta-verifier'), { recursive: true });
    writeFileSync(join(cacheHome, 'discepta-verifier', 'manifest.json'), badManifest);
    const verify = runCli(['verify', goodCert], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain(`byte offset ${badManifestOffset} (ff `);
    const list = runCli(['keys', 'list'], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(list.status).toBe(7);
  });

  it('a fetched manifest that is not UTF-8 fails (exit 7) for keys pull and keys list --url; nothing is cached', async () => {
    const cacheHome = tempDir('utf8-pull');
    const pull = await runCliAsync(['keys', 'pull', '--url', `${base}/invalid-utf8-manifest.json`], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(pull.status).toBe(7);
    expect(pull.stderr).toContain(`byte offset ${badManifestOffset} (ff `);
    expect(existsSync(join(cacheHome, 'discepta-verifier', 'manifest.json'))).toBe(false);
    const list = await runCliAsync(['keys', 'list', '--url', `${base}/invalid-utf8-manifest.json`], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(list.status).toBe(7);
  });
});
