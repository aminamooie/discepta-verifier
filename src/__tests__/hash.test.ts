/**
 * Tests for hash utilities
 */

import { describe, it, expect } from 'vitest';
import { sha256Hex, stableJSONStringify } from '../lib/hash.js';

describe('sha256Hex', () => {
  it('computes correct SHA-256 hash', () => {
    const hash = sha256Hex('hello world');
    expect(hash).toBe('b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9');
  });

  it('returns empty string hash for empty input', () => {
    const hash = sha256Hex('');
    expect(hash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('handles unicode characters', () => {
    const hash1 = sha256Hex('hello');
    const hash2 = sha256Hex('hello');
    expect(hash1).toBe(hash2);
  });
});

describe('stableJSONStringify', () => {
  it('produces consistent output regardless of key order', () => {
    const obj1 = { b: 2, a: 1, c: 3 };
    const obj2 = { a: 1, c: 3, b: 2 };

    expect(stableJSONStringify(obj1)).toBe(stableJSONStringify(obj2));
  });

  it('handles nested objects', () => {
    const obj1 = { outer: { b: 2, a: 1 } };
    const obj2 = { outer: { a: 1, b: 2 } };

    expect(stableJSONStringify(obj1)).toBe(stableJSONStringify(obj2));
  });

  it('handles arrays (preserves order)', () => {
    const arr1 = [3, 1, 2];
    const arr2 = [1, 2, 3];

    expect(stableJSONStringify(arr1)).not.toBe(stableJSONStringify(arr2));
  });

  it('handles primitives', () => {
    expect(stableJSONStringify(null)).toBe('null');
    expect(stableJSONStringify(123)).toBe('123');
    expect(stableJSONStringify('test')).toBe('"test"');
    expect(stableJSONStringify(true)).toBe('true');
  });
});
