/**
 * An array or object nested deeper than 64 levels is refused while the file is read, before
 * anything that walks the value recursively can run out of stack: a certificate with exit 2
 * (verify, and either of diff's inputs), a key manifest with exit 7 (a file, the per-user
 * cache, keys pull and keys list --url).
 *
 * The reported case: 5,000 nested arrays inside findingsCore made the structure checks and
 * canonical JSON overflow the stack, and verify exited 1, "Maximum call stack size exceeded".
 * The issuer nests 5 levels at most, so its certificates are far from the limit.
 *
 * The functions under test are read from the module namespace inside each test, so a missing
 * one fails that test alone.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import * as strictJson from '../lib/strict-json.js';
import { ROOT, runCli, runCliAsync } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v2Cert, v3Cert, type TestKey } from './helpers/fixtures.js';

const LIMIT = 64;
const TOO_DEEP = `JSON nested deeper than ${LIMIT} levels`;

/** `depth` arrays, each holding the next; the innermost holds `inner`. */
function nestedArrays(depth: number, inner = '0'): string {
  return '['.repeat(depth) + inner + ']'.repeat(depth);
}

/** JSON text with one more member, `name`, holding the JSON text `value`, at the top level. */
function withMember(text: string, name: string, value: string): string {
  const end = text.lastIndexOf('}');
  return `${text.slice(0, end)}, ${JSON.stringify(name)}: ${value}${text.slice(end)}`;
}

/** The deepest an array or object is nested in `value`, the top level being 1. No recursion. */
function depthOf(value: unknown): number {
  let deepest = 0;
  const stack: Array<{ value: unknown; depth: number }> = [{ value, depth: 1 }];
  for (let item = stack.pop(); item !== undefined; item = stack.pop()) {
    if (item.value === null || typeof item.value !== 'object') continue;
    deepest = Math.max(deepest, item.depth);
    for (const child of Object.values(item.value)) stack.push({ value: child, depth: item.depth + 1 });
  }
  return deepest;
}

/** The JsonScanError that parsing `text` throws (the test fails if it throws nothing). */
function scanErrorOf(text: string): InstanceType<typeof strictJson.JsonScanError> {
  try {
    strictJson.parseStrictJson(text);
  } catch (error) {
    expect(error).toBeInstanceOf(strictJson.JsonScanError);
    return error as InstanceType<typeof strictJson.JsonScanError>;
  }
  throw new Error('expected the text to be refused');
}

describe('strict JSON reading: the depth limit', () => {
  it('is 64 levels', () => {
    expect(strictJson.MAX_JSON_DEPTH).toBe(LIMIT);
  });

  it('reads arrays nested exactly 64 levels, and refuses 65, giving the limit and the path to the first value past it', () => {
    expect(depthOf(strictJson.parseStrictJson(nestedArrays(LIMIT)).value)).toBe(LIMIT);
    const error = scanErrorOf(nestedArrays(LIMIT + 1));
    expect(error.reason).toBe('too_deep');
    expect(error.message).toBe(`${TOO_DEEP} (at $${'[0]'.repeat(LIMIT)}, character ${LIMIT})`);
    expect(error.path).toEqual(Array(LIMIT).fill(0));
    expect(error.offset).toBe(LIMIT);
  });

  it('does the same for objects, and names the members on the path', () => {
    const objects = (depth: number) => '{"a":'.repeat(depth) + '0' + '}'.repeat(depth);
    expect(depthOf(strictJson.parseStrictJson(objects(LIMIT)).value)).toBe(LIMIT);
    const error = scanErrorOf(objects(LIMIT + 1));
    expect(error.reason).toBe('too_deep');
    expect(error.message).toBe(`${TOO_DEEP} (at $${'.a'.repeat(LIMIT)}, character ${5 * LIMIT})`);
  });

  it('counts an empty array or object at the deepest level', () => {
    for (const empty of ['[]', '{}']) {
      expect(depthOf(strictJson.parseStrictJson(nestedArrays(LIMIT - 1, empty)).value), empty).toBe(LIMIT);
      expect(scanErrorOf(nestedArrays(LIMIT, empty)).reason, empty).toBe('too_deep');
    }
  });

  it('stops at level 65 however deep the text goes: a million levels fail the same way, without recursion', () => {
    const error = scanErrorOf(nestedArrays(1_000_000));
    expect(error.reason).toBe('too_deep');
    expect(error.offset).toBe(LIMIT);
  });
});

describe('built CLI: JSON nested too deep', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;
  let manifestText: string;
  let goodCert: string;
  let examplePath: string;
  let exampleText: string;
  let exampleKeys: string;
  let probePath: string;
  let deepManifest: string;
  let server: Server;
  let base: string;

  beforeAll(async () => {
    dir = tempDir('depth');
    key = makeKey('depth-key');
    manifestText = JSON.stringify(manifestFor([{ key }]), null, 2);
    manifestPath = join(dir, 'keys.json');
    writeFileSync(manifestPath, manifestText);
    goodCert = join(dir, 'good.json');
    writeFileSync(goodCert, JSON.stringify(seal(v3Cert(), key), null, 2));

    examplePath = join(ROOT, 'examples', 'certificate.json');
    exampleText = readFileSync(examplePath, 'utf-8');
    exampleKeys = join(ROOT, 'examples', 'keys.json');

    // The reported case, built the same way: 5,000 nested arrays put in front of the risk score.
    probePath = join(dir, 'deep-hashed.json');
    writeFileSync(probePath, exampleText.replace('"riskScore":', `"deep":${'[ '.repeat(5000)}0${']'.repeat(5000)},"riskScore":`));

    deepManifest = withMember(manifestText, 'deep', nestedArrays(LIMIT));
    server = createServer((req, res) => {
      res.writeHead(req.url === '/deep-manifest.json' ? 200 : 404, { 'content-type': 'application/json' });
      res.end(req.url === '/deep-manifest.json' ? deepManifest : '');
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

  it('the reported case: 5,000 nested arrays in findingsCore fail as too deep (exit 2), in human and --json modes', () => {
    const path = `$.findingsCore.metrics.deep${'[0]'.repeat(LIMIT - 3)}`;
    const human = runCli(['verify', probePath, '--manifest', exampleKeys]);
    expect(human.status).toBe(2);
    expect(human.stdout).toBe('');
    expect(human.stderr.startsWith('✗ Failed to parse certificate JSON\n')).toBe(true);
    expect(human.stderr).toContain(`${TOO_DEEP} (at ${path}, character `);
    expect(human.stderr).not.toContain('call stack');

    const json = runCli(['verify', probePath, '--manifest', exampleKeys, '--json']);
    expect(json.status).toBe(2);
    expect(json.stderr).toBe('');
    const out = JSON.parse(json.stdout);
    expect(out.error).toBe('Failed to parse certificate JSON');
    expect(out.exitCode).toBe(2);
    expect(out.details).toContain(`${TOO_DEEP} (at ${path}, character `);
  });

  it('a certificate nested exactly 64 levels verifies, and 65 levels fails (exit 2): in a member the signature does not cover', () => {
    const atLimit = join(dir, 'unsigned-64.json');
    writeFileSync(atLimit, withMember(exampleText, 'deep', nestedArrays(LIMIT - 1)));
    expect(runCli(['verify', atLimit, '--manifest', exampleKeys]).status).toBe(0);

    const past = join(dir, 'unsigned-65.json');
    writeFileSync(past, withMember(exampleText, 'deep', nestedArrays(LIMIT)));
    const result = runCli(['verify', past, '--manifest', exampleKeys]);
    expect(result.status).toBe(2);
    // "deep" is level 2, so the first array past the limit sits 63 indices below it.
    expect(result.stderr).toContain(`${TOO_DEEP} (at $.deep${'[0]'.repeat(LIMIT - 1)}, character `);
  });

  it('and in the hashed findings, sealed: 64 levels verify, so canonical JSON and the checks handle the limit; 65 fail (exit 2)', () => {
    const sealedWith = (arrays: number) => {
      const cert = v3Cert() as unknown as { findingsCore: { metrics: Record<string, unknown> } };
      // The certificate, findingsCore and metrics are levels 1 to 3; the arrays start at 4.
      cert.findingsCore.metrics.deep = JSON.parse(nestedArrays(arrays));
      const path = join(dir, `hashed-${3 + arrays}.json`);
      writeFileSync(path, JSON.stringify(seal(cert as never, key)));
      return path;
    };
    expect(runCli(['verify', sealedWith(LIMIT - 3), '--manifest', manifestPath]).status).toBe(0);
    const result = runCli(['verify', sealedWith(LIMIT - 2), '--manifest', manifestPath, '--json']);
    expect(result.status).toBe(2);
    expect(JSON.parse(result.stdout).details).toContain(`${TOO_DEEP} (at $.findingsCore.metrics.deep${'[0]'.repeat(LIMIT - 3)}, character `);
  });

  it('the example and every sealed fixture still verify; none nests deeper than the issuer, 5 levels', () => {
    expect(depthOf(JSON.parse(exampleText))).toBe(5);
    expect(runCli(['verify', examplePath, '--manifest', exampleKeys]).status).toBe(0);
    for (const [name, make] of [
      ['v1', v1Cert],
      ['v2', v2Cert],
      ['v3', v3Cert],
    ] as const) {
      const cert = seal(make() as never, key);
      expect(depthOf(cert), name).toBeLessThanOrEqual(5);
      const path = join(dir, `fixture-${name}.json`);
      writeFileSync(path, JSON.stringify(cert, null, 2));
      expect(runCli(['verify', path, '--manifest', manifestPath]).status, name).toBe(0);
    }
  });

  it('diff: a certificate nested too deep fails (exit 2), as either input', () => {
    const asSource = runCli(['diff', probePath, examplePath]);
    expect(asSource.status).toBe(2);
    expect(asSource.stderr).toContain('Failed to parse source certificate JSON');
    expect(asSource.stderr).toContain(TOO_DEEP);
    const asTarget = runCli(['diff', examplePath, probePath, '--json']);
    expect(asTarget.status).toBe(2);
    const out = JSON.parse(asTarget.stdout);
    expect(out.error).toBe('Failed to parse target certificate JSON');
    expect(out.details).toContain(TOO_DEEP);
  });

  it('a key manifest nested 65 levels fails (exit 7) from a file, for verify and keys list; 64 levels load', () => {
    const atLimit = join(dir, 'manifest-64.json');
    writeFileSync(atLimit, withMember(manifestText, 'deep', nestedArrays(LIMIT - 1)));
    expect(runCli(['verify', goodCert, '--manifest', atLimit]).status).toBe(0);

    const past = join(dir, 'manifest-65.json');
    writeFileSync(past, deepManifest);
    const verify = runCli(['verify', goodCert, '--manifest', past]);
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain('Failed to load key manifest');
    expect(verify.stderr).toContain(`${TOO_DEEP} (at $.deep${'[0]'.repeat(LIMIT - 1)}, character `);
    const list = runCli(['keys', 'list', '--manifest', past, '--json']);
    expect(list.status).toBe(7);
    expect(JSON.parse(list.stdout).details).toContain(TOO_DEEP);
  });

  it('a cached manifest nested too deep fails (exit 7), for verify and keys list', () => {
    const cacheHome = tempDir('depth-cache');
    mkdirSync(join(cacheHome, 'discepta-verifier'), { recursive: true });
    writeFileSync(join(cacheHome, 'discepta-verifier', 'manifest.json'), deepManifest);
    const verify = runCli(['verify', goodCert], { env: { XDG_CACHE_HOME: cacheHome } });
    expect(verify.status).toBe(7);
    expect(verify.stderr).toContain(TOO_DEEP);
    expect(runCli(['keys', 'list'], { env: { XDG_CACHE_HOME: cacheHome } }).status).toBe(7);
  });

  it('a fetched manifest nested too deep fails (exit 7) for keys pull and keys list --url; nothing is cached', async () => {
    const cacheHome = tempDir('depth-pull');
    const pull = await runCliAsync(['keys', 'pull', '--url', `${base}/deep-manifest.json`], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(pull.status).toBe(7);
    expect(pull.stderr).toContain(TOO_DEEP);
    expect(existsSync(join(cacheHome, 'discepta-verifier', 'manifest.json'))).toBe(false);
    const list = await runCliAsync(['keys', 'list', '--url', `${base}/deep-manifest.json`], {
      env: { XDG_CACHE_HOME: cacheHome },
    });
    expect(list.status).toBe(7);
  });
});
