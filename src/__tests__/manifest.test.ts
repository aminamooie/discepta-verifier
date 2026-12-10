/**
 * Tests for key manifest utilities
 */

import { describe, it, expect } from 'vitest';
import {
  loadManifest,
  validateManifestStructure,
  getKeyById,
  getActiveSigningKey,
  MANIFEST_SCHEMA_VERSION,
  type KeyManifest,
  type PublicKeyEntry,
} from '../lib/manifest.js';

/** A well-formed public key: canonical base64 of 32 bytes. */
const PUBLIC_KEY = Buffer.alloc(32, 1).toString('base64');

// Helper to create a valid manifest
function createValidManifest(overrides: Partial<KeyManifest> = {}): KeyManifest {
  return {
    manifestVersion: MANIFEST_SCHEMA_VERSION,
    publishedAt: '2025-01-01T00:00:00Z',
    keys: [
      {
        keyId: 'key-001',
        algo: 'eddsa_ed25519',
        publicKeyBase64: PUBLIC_KEY,
        createdAt: '2025-01-01T00:00:00Z',
        status: 'active',
      },
    ],
    ...overrides,
  };
}

describe('validateManifestStructure', () => {
  it('validates a complete valid manifest', () => {
    const manifest = createValidManifest();
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('rejects non-object input', () => {
    const result = validateManifestStructure(null as unknown as KeyManifest);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('manifest must be an object');
  });

  it('requires manifestVersion', () => {
    const manifest = createValidManifest();
    delete (manifest as unknown as Record<string, unknown>).manifestVersion;
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('manifestVersion is required');
  });

  it('validates manifestVersion value', () => {
    const manifest = createValidManifest();
    (manifest as unknown as Record<string, unknown>).manifestVersion = 'wrong-version';
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('manifestVersion must be'))).toBe(true);
  });

  it('requires publishedAt', () => {
    const manifest = createValidManifest();
    delete (manifest as unknown as Record<string, unknown>).publishedAt;
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('publishedAt is required');
  });

  it('requires keys array', () => {
    const manifest = createValidManifest();
    delete (manifest as unknown as Record<string, unknown>).keys;
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('keys must be an array');
  });

  it('validates key entry fields', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: '',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2025-01-01T00:00:00Z',
          status: 'active',
        },
      ],
    });
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('keys[0].keyId must be a non-empty string');
    expect(result.errors.some((e) => e.startsWith('keys[0].publicKeyBase64 must be canonical base64'))).toBe(true);
  });

  it('validates key algo', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'key-001',
          algo: 'rsa' as 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2025-01-01T00:00:00Z',
          status: 'active',
        },
      ],
    });
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('algo must be'))).toBe(true);
  });

  it('validates key status', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'key-001',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2025-01-01T00:00:00Z',
          status: 'invalid' as 'active',
        },
      ],
    });
    const result = validateManifestStructure(manifest);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('status must be one of'))).toBe(true);
  });
});

describe('loadManifest', () => {
  it('parses valid JSON manifest', () => {
    const manifest = createValidManifest();
    const json = JSON.stringify(manifest);
    const result = loadManifest(json);
    expect(result.manifestVersion).toBe(MANIFEST_SCHEMA_VERSION);
  });

  it('throws on invalid JSON', () => {
    expect(() => loadManifest('not-json')).toThrow('Failed to parse manifest JSON');
  });

  it('throws on invalid manifest structure', () => {
    expect(() => loadManifest('{}')).toThrow('Invalid manifest structure');
  });
});

describe('getKeyById', () => {
  it('finds key by ID', () => {
    const manifest = createValidManifest();
    const key = getKeyById(manifest, 'key-001');
    expect(key).not.toBeNull();
    expect(key?.keyId).toBe('key-001');
  });

  it('returns null for unknown key', () => {
    const manifest = createValidManifest();
    const key = getKeyById(manifest, 'unknown-key');
    expect(key).toBeNull();
  });

  it('returns revoked keys (for verifying old certs)', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'revoked-key',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2024-01-01T00:00:00Z',
          status: 'revoked',
        },
      ],
    });
    const key = getKeyById(manifest, 'revoked-key');
    expect(key).not.toBeNull();
    expect(key?.status).toBe('revoked');
  });
});

describe('getActiveSigningKey', () => {
  it('returns active key', () => {
    const manifest = createValidManifest();
    const key = getActiveSigningKey(manifest);
    expect(key).not.toBeNull();
    expect(key?.status).toBe('active');
  });

  it('returns null when no active keys', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'revoked-key',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2024-01-01T00:00:00Z',
          status: 'revoked',
        },
      ],
    });
    const key = getActiveSigningKey(manifest);
    expect(key).toBeNull();
  });

  it('excludes expired keys', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'expired-key',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'test',
          createdAt: '2024-01-01T00:00:00Z',
          expiresAt: '2024-06-01T00:00:00Z', // Past date
          status: 'active',
        },
      ],
    });
    const key = getActiveSigningKey(manifest);
    expect(key).toBeNull();
  });

  it('returns newest active key when multiple exist', () => {
    const manifest = createValidManifest({
      keys: [
        {
          keyId: 'old-key',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'old',
          createdAt: '2024-01-01T00:00:00Z',
          status: 'active',
        },
        {
          keyId: 'new-key',
          algo: 'eddsa_ed25519',
          publicKeyBase64: 'new',
          createdAt: '2025-01-01T00:00:00Z',
          status: 'active',
        },
      ],
    });
    const key = getActiveSigningKey(manifest);
    expect(key?.keyId).toBe('new-key');
  });
});
