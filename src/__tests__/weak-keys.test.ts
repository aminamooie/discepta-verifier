/**
 * Weak public keys: a key under which a signature can be made without any private key.
 *
 * tweetnacl checks the signature equation [S]B = R + [k]A. With A the identity point, R the
 * identity and S = 0, both sides are the identity for every message, so a manifest holding
 * that key lets anyone "sign" any root. The same holds for a share of all roots under the
 * other seven points of small order, and for the six non-canonical spellings of those points,
 * which tweetnacl reads as the points they spell. The verifier must refuse all of them, in
 * every place a key enters, and must never refuse a key a signer generates.
 *
 * The weak encodings are written out here, not taken from the code under test, and the first
 * test shows that tweetnacl alone accepts the forgery under each one.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import nacl from 'tweetnacl';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { verifySignature } from '../lib/crypto.js';
import { validateManifestStructure } from '../lib/manifest.js';
import { ROOT, runCli, runCliAsync } from './helpers/cli.js';
import { KEY_CREATED_AT, makeKey, seal, tempDir, v1Cert, v3Cert, writeJson } from './helpers/fixtures.js';

/** The eight points of small order, canonically encoded, with their orders. */
const SMALL_ORDER: Array<[string, number]> = [
  ['0100000000000000000000000000000000000000000000000000000000000000', 1],
  ['ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', 2],
  ['0000000000000000000000000000000000000000000000000000000000000000', 4],
  ['0000000000000000000000000000000000000000000000000000000000000080', 4],
  ['26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', 8],
  ['26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85', 8],
  ['c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 8],
  ['c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa', 8],
];

/** The six non-canonical spellings of small-order points: y + p (for y = 0 and 1), and x = 0 with the sign bit set. */
const NON_CANONICAL_SMALL_ORDER: string[] = [
  '0100000000000000000000000000000000000000000000000000000000000080', // identity, sign bit set
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', // order 2, sign bit set
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p, read as y = 0
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', // the same, sign bit set
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p + 1, read as the identity
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', // the same, sign bit set
];

const WEAK = [...SMALL_ORDER.map(([hex]) => hex), ...NON_CANONICAL_SMALL_ORDER];

const P = (1n << 255n) - 19n;

/** The 32-byte encoding of y with the given sign bit. */
function encoding(y: bigint, sign: 0 | 1): Buffer {
  const out = Buffer.alloc(32);
  let v = y | (BigInt(sign) << 255n);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const b64 = (hex: string) => Buffer.from(hex, 'hex').toString('base64');

/** R = the identity, S = 0: a "signature" made with no key at all. */
const FORGED = Buffer.concat([Buffer.from(SMALL_ORDER[0][0], 'hex'), Buffer.alloc(32)]).toString('base64');

/** Root-shaped strings, the same on every run. */
const roots = Array.from({ length: 200 }, (_, i) => 'sha256:' + createHash('sha256').update(`weak-key-root-${i}`).digest('hex'));

/** The first root tweetnacl accepts FORGED for under `hex`, or null. */
function forgeableRoot(hex: string): string | null {
  const key = new Uint8Array(Buffer.from(hex, 'hex'));
  const signature = new Uint8Array(Buffer.from(FORGED, 'base64'));
  return roots.find((root) => nacl.sign.detached.verify(new TextEncoder().encode(root), signature, key)) ?? null;
}

function manifestWith(keys: Array<{ keyId: string; publicKeyBase64: string }>): Record<string, unknown> {
  return {
    manifestVersion: 'keys.v1',
    publishedAt: '2026-01-01T00:00:00.000Z',
    keys: keys.map(({ keyId, publicKeyBase64 }) => ({
      keyId,
      algo: 'eddsa_ed25519',
      publicKeyBase64,
      createdAt: KEY_CREATED_AT,
      status: 'active',
    })),
  };
}

describe('weak public keys', () => {
  it('tweetnacl alone accepts R = identity, S = 0 under each of the 14 weak encodings (the premise)', () => {
    for (const hex of WEAK) expect(forgeableRoot(hex), hex).not.toBeNull();
  });

  it('verifySignature refuses every one of them, for the same forged signature and root', () => {
    for (const hex of WEAK) {
      const root = forgeableRoot(hex) as string;
      expect(verifySignature(root, FORGED, b64(hex)), hex).toBe(false);
    }
  });

  it('a manifest holding any of them is invalid, and the error names the entry and its keyId', () => {
    SMALL_ORDER.forEach(([hex, order], i) => {
      const result = validateManifestStructure(manifestWith([{ keyId: `weak-${i}`, publicKeyBase64: b64(hex) }]));
      expect(result.valid, hex).toBe(false);
      const point = order === 1 ? 'the identity point' : `a point of order ${order}`;
      expect(result.errors, hex).toEqual([
        `keys[0].publicKeyBase64 (keyId "weak-${i}") is refused: it is ${point}, one of the eight points of ` +
          'small order, under which a signature can be made without any private key',
      ]);
    });
    for (const hex of NON_CANONICAL_SMALL_ORDER) {
      const result = validateManifestStructure(manifestWith([{ keyId: 'spelled-another-way', publicKeyBase64: b64(hex) }]));
      expect(result.valid, hex).toBe(false);
      expect(result.errors.join('\n'), hex).toMatch(
        /^keys\[0\]\.publicKeyBase64 \(keyId "spelled-another-way"\) is refused: it is not a canonical encoding/
      );
    }
  });

  it('refuses every encoding whose y coordinate is not below p, with either sign bit (38 encodings)', () => {
    let count = 0;
    for (let y = P; y < 1n << 255n; y += 1n) {
      for (const sign of [0, 1] as const) {
        const key = encoding(y, sign).toString('base64');
        const result = validateManifestStructure(manifestWith([{ keyId: 'k', publicKeyBase64: key }]));
        expect(result.errors, `y = p + ${y - P}, sign ${sign}`).toEqual([
          'keys[0].publicKeyBase64 (keyId "k") is refused: it is not a canonical encoding: its y coordinate is ' +
            'not below p = 2^255 - 19 (RFC 8032, section 5.1.3)',
        ]);
        count += 1;
      }
    }
    expect(count).toBe(38);
  });

  it('refuses x = 0 with the sign bit set, for both points with x = 0', () => {
    for (const y of [1n, P - 1n]) {
      const result = validateManifestStructure(manifestWith([{ keyId: 'k', publicKeyBase64: encoding(y, 1).toString('base64') }]));
      expect(result.errors).toEqual([
        'keys[0].publicKeyBase64 (keyId "k") is refused: it is not a canonical encoding: x is 0 but the sign bit ' +
          'is set (RFC 8032, section 5.1.3)',
      ]);
    }
  });

  it('never refuses a key a signer generates: 2,000 from node:crypto, tweetnacl keys, and the example key', () => {
    const generated = Array.from({ length: 2000 }, (_, i) => {
      const jwk = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
      return { keyId: `generated-${i}`, publicKeyBase64: Buffer.from(jwk.x as string, 'base64url').toString('base64') };
    });
    expect(validateManifestStructure(manifestWith(generated))).toEqual({ valid: true, errors: [] });

    for (let i = 0; i < 20; i += 1) {
      const key = makeKey(`nacl-${i}`);
      const root = roots[i];
      const signature = Buffer.from(nacl.sign.detached(new TextEncoder().encode(root), key.secretKey)).toString('base64');
      expect(verifySignature(root, signature, key.publicKeyBase64)).toBe(true);
    }

    const example = JSON.parse(readFileSync(join(ROOT, 'examples', 'keys.json'), 'utf-8')) as unknown;
    expect(validateManifestStructure(example)).toEqual({ valid: true, errors: [] });
  });
});

describe('built CLI: certificates "signed" under the identity key fail at the manifest (exit 7)', () => {
  const IDENTITY_B64 = b64(SMALL_ORDER[0][0]);
  let dir: string;
  let weakManifest: string;
  let certs: string[];
  let server: Server;
  let base: string;

  /** The certificate with its hashes and root as the issuer computes them, and the forged signature. */
  function forged<T extends ReturnType<typeof v3Cert> | ReturnType<typeof v1Cert>>(cert: T): T {
    const sealed = seal(cert, makeKey('identity'));
    sealed.verification.signature = { algorithm: 'eddsa_ed25519', publicKeyId: 'identity', signatureB64: FORGED };
    return sealed;
  }

  beforeAll(async () => {
    dir = tempDir('weak-keys');
    const manifest = manifestWith([{ keyId: 'identity', publicKeyBase64: IDENTITY_B64 }]);
    weakManifest = writeJson(dir, 'identity-keys.json', manifest);
    const second = v3Cert();
    second.analysisId = 'analysis-v3-002';
    certs = [
      writeJson(dir, 'identity-key.json', forged(v3Cert())),
      writeJson(dir, 'identity-key-second.json', forged(second)),
      writeJson(dir, 'identity-key-v1.json', forged(v1Cert())),
    ];
    const certRoots = certs.map((path) => JSON.parse(readFileSync(path, 'utf-8')).hashes.certificateRootHash as string);
    expect(new Set(certRoots).size).toBe(3);

    const served = JSON.stringify(manifest);
    server = createServer((req, res) => {
      res.writeHead(req.url === '/identity-keys.json' ? 200 : 404, { 'content-type': 'application/json' });
      res.end(req.url === '/identity-keys.json' ? served : '');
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

  const named = 'keys[0].publicKeyBase64 (keyId "identity") is refused: it is the identity point';

  it('verify --manifest: exit 7 for each certificate, naming the keyId, in human and JSON output', () => {
    for (const cert of certs) {
      const human = runCli(['verify', cert, '--manifest', weakManifest]);
      expect(human.status, cert).toBe(7);
      expect(human.stdout).toBe('');
      expect(human.stderr).toContain('Failed to load key manifest');
      expect(human.stderr).toContain(named);
      const json = runCli(['verify', cert, '--manifest', weakManifest, '--json']);
      expect(json.status).toBe(7);
      const out = JSON.parse(json.stdout);
      expect(out.exitCode).toBe(7);
      expect(out.details).toContain(named);
    }
  });

  it('keys list --manifest: exit 7', () => {
    const result = runCli(['keys', 'list', '--manifest', weakManifest]);
    expect(result.status).toBe(7);
    expect(result.stderr).toContain(named);
  });

  it('the per-user cache: verify and keys list exit 7 for a cached manifest holding the key', () => {
    const cacheHome = tempDir('weak-cache');
    mkdirSync(join(cacheHome, 'discepta-verifier'), { recursive: true });
    writeFileSync(join(cacheHome, 'discepta-verifier', 'manifest.json'), readFileSync(weakManifest));
    const verify = runCli(['verify', certs[0]], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain('Failed to load the cached key manifest');
    expect(verify.stderr).toContain(named);
    const list = runCli(['keys', 'list'], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(list.status).toBe(7);
    expect(list.stderr).toContain(named);
  });

  it('keys pull and keys list --url: exit 7, and nothing is cached', async () => {
    const cacheHome = tempDir('weak-pull');
    const pull = await runCliAsync(['keys', 'pull', '--url', `${base}/identity-keys.json`], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(pull.status).toBe(7);
    expect(pull.stderr).toContain(named);
    expect(existsSync(join(cacheHome, 'discepta-verifier', 'manifest.json'))).toBe(false);
    const list = await runCliAsync(['keys', 'list', '--url', `${base}/identity-keys.json`, '--json'], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(list.status).toBe(7);
    expect(JSON.parse(list.stdout).details).toContain(named);
  });
});
