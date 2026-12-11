/**
 * Strict JSON reading (strict-json.ts, certificate-json.ts), called directly.
 *
 * Every certificate and key manifest is read this way. The CLI-level tests that show what
 * these rules change for verify, diff and keys list are in strict-input-cli.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { JsonScanError, parseStrictJson, renderJsonPath, scanJson } from '../lib/strict-json.js';
import { parseCertificateJson } from '../lib/certificate-json.js';

/** A backslash, so that escapes can be built without writing them literally. */
const BS = '\\';
const reasonOf = (text: string, parse: (t: string) => unknown = scanJson): string | null => {
  try {
    parse(text);
    return null;
  } catch (error) {
    expect(error).toBeInstanceOf(JsonScanError);
    return (error as JsonScanError).reason;
  }
};

describe('scanJson()', () => {
  it('accepts every kind of JSON value, and lists each number with its path and text', () => {
    const text = '{"a":[1,-2.5e3,{"b":null}],"c":true,"d":false,"e":"x","f":{"":0}}';
    const { numbers } = scanJson(text);
    expect(numbers.map((n) => [renderJsonPath(n.path), n.text, n.value])).toEqual([
      ['$.a[0]', '1', 1],
      ['$.a[1]', '-2.5e3', -2500],
      ['$.f[""]', '0', 0],
    ]);
    expect(scanJson('  "only a string"  ').numbers).toEqual([]);
  });

  it('rejects a member name given twice in one object', () => {
    expect(reasonOf('{"a":1,"a":2}')).toBe('duplicate_member');
    expect(reasonOf('{"x":{"title":"forged","title":"real"}}')).toBe('duplicate_member');
  });

  it('compares names after decoding escapes, so an escaped spelling is the same name', () => {
    expect(reasonOf(`{"a":1,"${BS}u0061":2}`)).toBe('duplicate_member');
    expect(reasonOf(`{"t${BS}u0069tle":1,"title":2}`)).toBe('duplicate_member');
    // A character above U+FFFF, raw and as an escaped surrogate pair.
    expect(reasonOf(`{"\u{1F600}":1,"${BS}ud83d${BS}ude00":2}`)).toBe('duplicate_member');
    expect(reasonOf(`{"a${BS}/b":1,"a/b":2}`)).toBe('duplicate_member');
  });

  it('allows the same name in different objects and at different depths', () => {
    expect(reasonOf('{"a":{"a":1},"b":[{"a":1},{"a":2}]}')).toBeNull();
  });

  it('rejects a number too large to read as a finite number, anywhere', () => {
    expect(reasonOf('{"x":1e400}')).toBe('non_finite_number');
    expect(reasonOf('[-1e400]')).toBe('non_finite_number');
    expect(reasonOf('1.8e308')).toBe('non_finite_number');
    expect(reasonOf('1.7e308')).toBeNull();
  });

  it('rejects text that is not JSON', () => {
    const bad = [
      '',
      '{',
      '{"a":1,}',
      '[1,]',
      '{a:1}',
      "{'a':1}",
      '01',
      '1.',
      '.5',
      '+1',
      '-',
      'NaN',
      'Infinity',
      'tru',
      '"unterminated',
      '"tab\there"',
      `"bad escape ${BS}x"`,
      `"short ${BS}u12"`,
      '{"a" 1}',
      '[1 2]',
      '{} {}',
      '"a"x',
    ];
    for (const text of bad) {
      expect(reasonOf(text), JSON.stringify(text)).toBe('syntax');
      expect(() => JSON.parse(text), JSON.stringify(text)).toThrow();
    }
  });

  it('agrees with JSON.parse on what it accepts', () => {
    const good = ['0', '-0', '1E+2', '[]', '{}', `"${BS}"${BS}${BS}${BS}/${BS}b${BS}f${BS}n${BS}r${BS}t${BS}u00e9"`, '[[[]]]', ' {"a" : [ 1 , 2 ] } '];
    for (const text of good) {
      expect(reasonOf(text), text).toBeNull();
      expect(parseStrictJson(text).value).toEqual(JSON.parse(text));
    }
  });

  it('reads nesting up to the limit, and stops deeper input at the limit without exhausting the call stack', () => {
    expect(reasonOf('['.repeat(64) + ']'.repeat(64))).toBeNull();
    expect(reasonOf('['.repeat(64) + ']'.repeat(63))).toBe('syntax');
    const depth = 100_000;
    expect(reasonOf('['.repeat(depth) + ']'.repeat(depth))).toBe('too_deep');
  });
});

describe('parseStrictJson()', () => {
  it('ignores one byte-order mark at the start, as RFC 8259 allows, and only one', () => {
    expect(parseStrictJson('\u{FEFF}{"a":1}').value).toEqual({ a: 1 });
    expect(reasonOf('\u{FEFF}\u{FEFF}{"a":1}', parseStrictJson)).toBe('syntax');
    expect(reasonOf('{"a":1}\u{FEFF}', parseStrictJson)).toBe('syntax');
  });
});

describe('parseCertificateJson()', () => {
  it('rejects an integer beyond 2^53 - 1 in a hashed structure when it would read back as another number', () => {
    // 9007199254740993 reads back as 9007199254740992, so the hash would cover another number.
    expect(reasonOf('{"findingsCore":{"metrics":{"riskScore":9007199254740993}}}', parseCertificateJson)).toBe(
      'number_changes_when_read'
    );
    expect(
      reasonOf('{"candidateLedger":[{"raw_candidate_json":{"n":12345678901234567891}}]}', parseCertificateJson)
    ).toBe('number_changes_when_read');
    // Same value, but not written the way JavaScript writes it.
    expect(reasonOf('{"findingsCore":{"n":1e16}}', parseCertificateJson)).toBe('number_changes_when_read');
  });

  it('accepts such an integer written exactly as JavaScript writes it, which is how the issuer writes it', () => {
    expect(parseCertificateJson('{"findingsCore":{"n":9007199254740992}}')).toEqual({
      findingsCore: { n: 9007199254740992 },
    });
    expect(
      parseCertificateJson('{"candidateLedger":[{"raw_candidate_json":{"n":12345678901234567000}}]}')
    ).toEqual({ candidateLedger: [{ raw_candidate_json: { n: 12345678901234567000 } }] });
  });

  it('does not judge numbers outside the hashed structures, or safe integers and fractions inside them', () => {
    expect(parseCertificateJson('{"extra":9007199254740993}')).toEqual({ extra: 9007199254740992 });
    expect(parseCertificateJson('{"findingsCore":{"a":1.50,"b":-0,"c":1E2}}')).toEqual({
      findingsCore: { a: 1.5, b: -0, c: 100 },
    });
  });

  it('applies the strict rules: repeated names and non-finite numbers', () => {
    expect(reasonOf('{"findingsCore":{},"findingsCore":{}}', parseCertificateJson)).toBe('duplicate_member');
    expect(reasonOf('{"note":1e999}', parseCertificateJson)).toBe('non_finite_number');
  });
});
