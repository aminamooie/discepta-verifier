/**
 * Canonical JSON parity with the issuer, whose algorithm is `stableJSONStringify` in
 * src/lib/hash/util.ts at commit 5e295dc4: JSON.stringify of a copy in which every object is
 * rebuilt with its keys inserted in sorted order. This file:
 *
 * - pins five of the issuer's outputs, computed by running that algorithm in Node 22;
 * - compares this verifier's stableJSONStringify with the issuer's algorithm, re-typed below
 *   from that file, on seeded random nested data whose keys mix array indices, near-misses
 *   ("01", "-1", "1.5", "4294967295") and ordinary strings;
 * - checks a key named "__proto__": the issuer's algorithm drops it (the prototype setter
 *   runs), stableJSONStringify refuses it without running the setter, and the built CLI's
 *   verify and diff refuse a certificate with one in its hashed data (exit 2), whether its
 *   value is an object, a string or null, while outside the hashed data the key is kept and
 *   listed as not covered (exit 0).
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { rmSync } from 'node:fs';
import { runCli } from './helpers/cli.js';
import { makeKey, manifestFor, seal, tempDir, v1Cert, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';
import { stableJSONStringify } from '../lib/hash.js';

// ---------------------------------------------------------------------------------------------
// The issuer's algorithm, re-typed from src/lib/hash/util.ts at commit 5e295dc4
// (sortRecursively and stableJSONStringify), changed only in layout and names.
// ---------------------------------------------------------------------------------------------

function issuerSortRecursively(obj: unknown): unknown {
  if (obj === null || obj === undefined) {
    return obj;
  }
  if (Array.isArray(obj)) {
    return obj.map(issuerSortRecursively);
  }
  if (obj instanceof Date) {
    return obj.toISOString();
  }
  if (typeof obj === 'object') {
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(obj as Record<string, unknown>).sort();
    for (const key of keys) {
      sorted[key] = issuerSortRecursively((obj as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return obj;
}

function issuerStableJSONStringify(value: unknown): string {
  return JSON.stringify(issuerSortRecursively(value));
}

// ---------------------------------------------------------------------------------------------

/** The issuer's outputs at 5e295dc4, from running its algorithm in Node 22. */
const ISSUER_OUTPUTS: Array<[string, string]> = [
  ['{"2":0,"10":1}', '{"2":0,"10":1}'],
  ['{"b":1,"10":2,"a":3,"2":4}', '{"2":4,"10":2,"a":3,"b":1}'],
  ['{"01":1,"1":2,"-1":3,"1.5":4}', '{"1":2,"-1":3,"01":1,"1.5":4}'],
  ['{"4294967294":1,"4294967295":2,"5":3}', '{"5":3,"4294967294":1,"4294967295":2}'],
  ['{"x":{"20":1,"3":2}}', '{"x":{"3":2,"20":1}}'],
];

describe("the issuer's outputs", () => {
  it.each(ISSUER_OUTPUTS)('%s is written %s', (input, output) => {
    expect(stableJSONStringify(JSON.parse(input))).toBe(output);
  });

  it('the re-typed algorithm gives the same outputs, so it is a faithful copy', () => {
    for (const [input, output] of ISSUER_OUTPUTS) expect(issuerStableJSONStringify(JSON.parse(input))).toBe(output);
  });
});

// ---------------------------------------------------------------------------------------------
// Seeded random data
// ---------------------------------------------------------------------------------------------

/** mulberry32: a small seeded generator, so every run tests the same cases. */
function seeded(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ARRAY_INDICES = ['0', '1', '2', '3', '9', '10', '11', '42', '100', '4294967294'];
const NEAR_MISSES = ['01', '-1', '1.5', '4294967295', '-0', '00', '1e3', '+1', ' 1', '1 ', '0x1', '18446744073709551616'];
const ORDINARY = [
  'a',
  'b',
  'B',
  'Z',
  '_',
  '',
  'aa',
  'id',
  'title',
  '10a',
  'a10',
  String.fromCodePoint(0xe9),
  String.fromCodePoint(0xffff),
  String.fromCodePoint(0x1f600),
];
const KEYS = [...ARRAY_INDICES, ...NEAR_MISSES, ...ORDINARY];
const STRINGS = ['', 'x', 'Revenue doubles', String.fromCodePoint(0x1f600), 'line\nbreak', '"quoted"'];

function pick<T>(rand: () => number, items: readonly T[]): T {
  return items[Math.floor(rand() * items.length)];
}

function randomScalar(rand: () => number): unknown {
  const r = rand();
  if (r < 0.25) return Math.floor(rand() * 2001) - 1000;
  if (r < 0.4) return Math.round(rand() * 1e6) / 1e3;
  if (r < 0.65) return pick(rand, STRINGS);
  if (r < 0.8) return rand() < 0.5;
  return null;
}

function randomValue(rand: () => number, depth: number): unknown {
  const r = rand();
  if (depth === 0 || r < 0.3) return randomScalar(rand);
  if (r < 0.5) return Array.from({ length: Math.floor(rand() * 4) }, () => randomValue(rand, depth - 1));
  const object: Record<string, unknown> = {};
  const size = Math.floor(rand() * 7);
  for (let i = 0; i < size; i += 1) object[pick(rand, KEYS)] = randomValue(rand, depth - 1);
  return object;
}

/** Every object in `value`, at any depth. */
function objectsIn(value: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(value)) return value.flatMap(objectsIn);
  if (value === null || typeof value !== 'object') return [];
  const object = value as Record<string, unknown>;
  return [object, ...Object.values(object).flatMap(objectsIn)];
}

describe("seeded random data: this verifier's canonical JSON equals the issuer's", () => {
  const CASES = 2000;
  const rand = seeded(20261210);
  const values = Array.from({ length: CASES }, () => randomValue(rand, 4));

  it(`agrees on all ${CASES} values`, () => {
    const differing = values
      .map((value) => ({ value, ours: stableJSONStringify(value), issuer: issuerStableJSONStringify(value) }))
      .filter((c) => c.ours !== c.issuer);
    expect(differing.slice(0, 3)).toEqual([]);
  });

  it('the values mix array-index keys, near-misses and ordinary keys in the same objects', () => {
    const objects = values.flatMap(objectsIn);
    const mixed = objects.filter((o) => {
      const keys = Object.keys(o);
      return (
        keys.some((k) => ARRAY_INDICES.includes(k)) &&
        keys.some((k) => NEAR_MISSES.includes(k)) &&
        keys.some((k) => ORDINARY.includes(k))
      );
    });
    expect(mixed.length).toBeGreaterThan(100);
    expect(objects.filter((o) => Object.keys(o).includes('4294967294')).length).toBeGreaterThan(10);
    expect(objects.filter((o) => Object.keys(o).includes('4294967295')).length).toBeGreaterThan(10);
  });
});

// ---------------------------------------------------------------------------------------------
// A key named "__proto__"
// ---------------------------------------------------------------------------------------------

const PROTO_CASES: Array<[string, string]> = [
  ['an object', '{"a":1,"__proto__":{"evil":true}}'],
  ['a string', '{"a":1,"__proto__":"evil"}'],
  ['null', '{"a":1,"__proto__":null}'],
];

/** How many times Object.prototype's __proto__ setter runs while `run` does. */
function protoSetterCalls(run: () => void): number {
  const original = Object.getOwnPropertyDescriptor(Object.prototype, '__proto__');
  if (!original?.set) throw new Error('no __proto__ setter to watch');
  const set = original.set;
  let calls = 0;
  Object.defineProperty(Object.prototype, '__proto__', {
    ...original,
    set(this: unknown, value: unknown) {
      calls += 1;
      set.call(this, value);
    },
  });
  try {
    run();
  } catch {
    // Counted either way.
  } finally {
    Object.defineProperty(Object.prototype, '__proto__', original);
  }
  return calls;
}

describe('a key named "__proto__" in canonical JSON', () => {
  const REFUSED = /^A key named "__proto__" cannot be written as canonical JSON: the issuer's hash skips it$/;

  it.each(PROTO_CASES)(
    'with %s as its value: the issuer drops it; stableJSONStringify refuses it and never runs the setter',
    (_, text) => {
      const value = JSON.parse(text);
      expect(issuerStableJSONStringify(value)).toBe('{"a":1}');
      expect(protoSetterCalls(() => issuerStableJSONStringify(value))).toBe(1);
      expect(() => stableJSONStringify(value)).toThrow(REFUSED);
      expect(() => stableJSONStringify({ deep: [{ inner: value }] })).toThrow(REFUSED);
      expect(protoSetterCalls(() => stableJSONStringify({ deep: [{ inner: value }] }))).toBe(0);
    }
  );
});

/** Give `target` an own, enumerable "__proto__" member, as JSON.parse would. */
function addProtoKey(target: object, value: unknown): void {
  Object.defineProperty(target, '__proto__', { value, enumerable: true, writable: true, configurable: true });
}

describe('built CLI: a key named "__proto__"', () => {
  let dir: string;
  let key: TestKey;
  let manifest: string;

  beforeAll(() => {
    dir = tempDir('proto-key');
    key = makeKey('proto-key');
    manifest = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const SKIPPED = 'has a key named "__proto__": the issuer\'s hash skips that key, so the data under it would not be covered by the signature';

  // Each certificate is sealed first and the key added after. The issuer's hash skips the key,
  // so the sealed hashes are exactly what the issuer would have signed for the edited file.
  describe.each(PROTO_CASES)('with %s as its value', (label, text) => {
    const protoValue = () => (JSON.parse(text) as Record<string, unknown>)['__proto__'];
    const name = label.replace(/ /g, '-');

    it('in a finding: exit 2, naming where the key is, without its data', () => {
      const cert = seal(v1Cert(), key);
      addProtoKey(cert.findingsCore.claims[0], protoValue());
      const path = writeJson(dir, `finding-${name}.json`, cert);
      const { status, stdout, stderr } = runCli(['verify', path, '--manifest', manifest]);
      expect(status).toBe(2);
      expect(stderr).toContain('Certificate schema validation failed');
      expect(stderr).toContain(`findingsCore.claims[0] ${SKIPPED}`);
      expect(stdout + stderr).not.toContain('evil');
      const json = JSON.parse(runCli(['verify', path, '--manifest', manifest, '--json']).stdout);
      expect(json.exitCode).toBe(2);
      expect(json.details).toContain(`findingsCore.claims[0] ${SKIPPED}`);
    });

    it('deep in a v3 ledger row: exit 2', () => {
      const cert = v3Cert();
      (cert.candidateLedger[0].raw_candidate_json as Record<string, unknown>).nested = [{ kept: true }];
      const sealed = seal(cert, key);
      addProtoKey((sealed.candidateLedger[0].raw_candidate_json as { nested: object[] }).nested[0], protoValue());
      const path = writeJson(dir, `ledger-${name}.json`, sealed);
      const { status, stderr } = runCli(['verify', path, '--manifest', manifest]);
      expect(status).toBe(2);
      expect(stderr).toContain(`candidateLedger[0].raw_candidate_json.nested[0] ${SKIPPED}`);
    });
  });

  it('diff refuses it too (exit 2), as part of its structure check', () => {
    const cert = seal(v1Cert(), key);
    const from = writeJson(dir, 'diff-from.json', cert);
    addProtoKey(cert.findingsCore.claims[0], { evil: true });
    const to = writeJson(dir, 'diff-to.json', cert);
    const { status, stdout, stderr } = runCli(['diff', from, to]);
    expect(status).toBe(2);
    expect(stderr).toContain('target certificate schema validation failed');
    expect(stderr).toContain(`findingsCore.claims[0] ${SKIPPED}`);
    expect(stdout + stderr).not.toContain('evil');
  });

  it('outside the hashed data the key is kept, and listed as not covered (exit 0)', () => {
    const top = seal(v3Cert(), key);
    addProtoKey(top, { approvedBy: 'Board' });
    const { status, stdout } = runCli(['verify', writeJson(dir, 'top.json', top), '--manifest', manifest]);
    expect(status).toBe(0);
    expect(stdout.split('Not covered by the signature')[1]).toMatch(/__proto__\.approvedBy\s+Board/);

    // In v1 and v2 a candidateLedger member is not part of the format, so it is not hashed.
    const legacy = seal(v1Cert(), key) as unknown as Record<string, unknown>;
    const extra = { rows: [{}] };
    addProtoKey(extra.rows[0], 'kept');
    legacy.candidateLedger = extra;
    const run = runCli(['verify', writeJson(dir, 'legacy.json', legacy), '--manifest', manifest]);
    expect(run.status).toBe(0);
    expect(run.stdout.split('Not covered by the signature')[1]).toMatch(/candidateLedger\.rows\[0\]\.__proto__\s+kept/);
  });
});
