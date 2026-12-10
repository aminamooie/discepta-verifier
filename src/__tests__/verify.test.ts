/**
 * The library functions behind the verify command, called directly: structure validation,
 * root-hash reconstruction, signature checks, key lookup by ID (revoked keys are still found;
 * the command decides what to do with them) and tampering regressions.
 *
 * These tests do not run the CLI and assert no exit codes. The built command's exit codes
 * are tested in runtime-smoke.test.ts, v3-runtime-smoke.test.ts and the other files that
 * use runCli.
 */

import { describe, it, expect, vi, beforeEach, afterEach, type MockInstance } from 'vitest';
import { writeFile, mkdir, rm } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';
import * as nacl from 'tweetnacl';
import { sha256Hex, stableJSONStringify } from '../lib/hash.js';
import type { AnalysisCertificate } from '../lib/schema.js';
import type { KeyManifest } from '../lib/manifest.js';

// ============================================================================
// Test Fixtures
// ============================================================================

const TEST_DIR = join(tmpdir(), 'discepta-verifier-test-verify');

function createTestKeyPair() {
  const keyPair = nacl.sign.keyPair();
  return {
    publicKeyBase64: Buffer.from(keyPair.publicKey).toString('base64'),
    secretKey: keyPair.secretKey,
    keyId: 'test-key-2025-q1',
  };
}

function signData(data: string, secretKey: Uint8Array): string {
  const message = new TextEncoder().encode(data);
  const signature = nacl.sign.detached(message, secretKey);
  return Buffer.from(signature).toString('base64');
}

function createValidCertificate(
  keyPair: ReturnType<typeof createTestKeyPair>,
  overrides?: Partial<AnalysisCertificate>
): AnalysisCertificate {
  const base: Omit<AnalysisCertificate, 'verification'> = {
    schemaVersion: 'analysis.cert.v1',
    issuedAt: '2025-01-15T10:30:00Z',
    analysisId: 'test-analysis-123',
    document: {
      documentId: 'doc-456',
      filename: 'test.pdf',
      documentHash: 'sha256:' + 'a'.repeat(64),
      byteSize: 1024,
      ingestedAt: '2025-01-15T10:00:00Z',
    },
    lineage: {
      engineVersion: '1.0.0',
      promptSetVersion: 'v1',
      promptSetHash: 'sha256:' + 'b'.repeat(64),
      coreSchemaVersion: 'v1',
    },
    hashes: {
      coreHash: 'sha256:' + 'c'.repeat(64),
      findingsDataHash: 'sha256:' + 'd'.repeat(64),
      certificateRootHash: '', // Will be computed
    },
    findingsCore: {
      claims: [{ id: 'C-001', type: 'claim', title: 'Test', description: 'Test desc' }],
      assumptions: [],
      contradictions: [],
      questions: [],
      metrics: { totalFindings: 1, riskScore: 50, criticalCount: 0 },
    },
    ...overrides,
  };

  // Compute root hash using CLI's method (newline-joined components)
  const components = [
    base.schemaVersion,
    base.hashes.coreHash,
    base.lineage.engineVersion,
    base.lineage.promptSetVersion,
    base.lineage.coreSchemaVersion,
  ];
  const rootHash = 'sha256:' + sha256Hex(components.join('\n'));
  base.hashes.certificateRootHash = rootHash;

  // Sign
  const signature = signData(rootHash, keyPair.secretKey);

  return {
    ...base,
    verification: {
      signature: {
        algorithm: 'eddsa_ed25519',
        publicKeyId: keyPair.keyId,
        signatureB64: signature,
      },
    },
  } as AnalysisCertificate;
}

function createManifest(
  keyPair: ReturnType<typeof createTestKeyPair>,
  status: 'active' | 'retiring' | 'revoked' = 'active'
): KeyManifest {
  return {
    manifestVersion: 'keys.v1',
    publishedAt: '2025-01-01T00:00:00Z',
    keys: [
      {
        keyId: keyPair.keyId,
        algo: 'eddsa_ed25519',
        publicKeyBase64: keyPair.publicKeyBase64,
        createdAt: '2025-01-01T00:00:00Z',
        status,
      },
    ],
  };
}

// ============================================================================
// Test Setup
// ============================================================================

describe('verifyCommand', () => {
  let keyPair: ReturnType<typeof createTestKeyPair>;
  let processExitSpy: MockInstance<typeof process.exit>;
  let consoleLogSpy: MockInstance<typeof console.log>;
  let consoleErrorSpy: MockInstance<typeof console.error>;

  beforeEach(async () => {
    keyPair = createTestKeyPair();
    await mkdir(TEST_DIR, { recursive: true });

    // Spy on process.exit to prevent actual exit
    processExitSpy = vi.spyOn(process, 'exit').mockImplementation((code) => {
      throw new Error(`EXIT_${code}`);
    });
    consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    try {
      await rm(TEST_DIR, { recursive: true });
    } catch {
      // Ignore cleanup errors
    }
  });

  // Note: Full command tests would require mocking the entire command flow.
  // For now, we test the key scenarios through the library functions.

  describe('certificate validation', () => {
    it('should create valid certificate with correct root hash', () => {
      const cert = createValidCertificate(keyPair);
      expect(cert.hashes.certificateRootHash).toMatch(/^sha256:[0-9a-f]{64}$/);
    });

    it('should create certificate with valid signature', async () => {
      const cert = createValidCertificate(keyPair);
      const { verifySignature } = await import('../lib/crypto.js');

      const isValid = verifySignature(
        cert.hashes.certificateRootHash,
        cert.verification.signature.signatureB64,
        keyPair.publicKeyBase64
      );
      expect(isValid).toBe(true);
    });
  });

  describe('root hash reconstruction', () => {
    it('should reconstruct identical root hash for valid certificate', async () => {
      const cert = createValidCertificate(keyPair);
      const { reconstructRootHash } = await import('../lib/schema.js');

      const reconstructed = reconstructRootHash(cert);
      expect(reconstructed).toBe(cert.hashes.certificateRootHash);
    });

    it('should detect tampering in coreHash', async () => {
      const cert = createValidCertificate(keyPair);
      const { reconstructRootHash } = await import('../lib/schema.js');

      // Tamper with coreHash
      cert.hashes.coreHash = 'sha256:' + 'x'.repeat(64);

      const reconstructed = reconstructRootHash(cert);
      expect(reconstructed).not.toBe(cert.hashes.certificateRootHash);
    });

    it('should detect tampering in engineVersion (regression)', async () => {
      const cert = createValidCertificate(keyPair);
      const { reconstructRootHash } = await import('../lib/schema.js');

      // Tamper with lineage
      cert.lineage.engineVersion = '2.0.0';

      const reconstructed = reconstructRootHash(cert);
      expect(reconstructed).not.toBe(cert.hashes.certificateRootHash);
    });
  });

  describe('manifest schema errors', () => {
    it('should throw ManifestSchemaError for invalid JSON', async () => {
      const { loadManifest, ManifestSchemaError } = await import('../lib/manifest.js');

      expect(() => loadManifest('not valid json')).toThrow(ManifestSchemaError);
    });

    it('should throw ManifestSchemaError for wrong manifestVersion', async () => {
      const { loadManifest, ManifestSchemaError } = await import('../lib/manifest.js');

      const badManifest = JSON.stringify({
        manifestVersion: 'keys.v2', // Wrong version
        publishedAt: '2025-01-01T00:00:00Z',
        keys: [],
      });

      expect(() => loadManifest(badManifest)).toThrow(ManifestSchemaError);
    });
  });

  describe('key status handling', () => {
    it('should return key regardless of revoked status', async () => {
      const { getKeyById } = await import('../lib/manifest.js');
      const manifest = createManifest(keyPair, 'revoked');

      const key = getKeyById(manifest, keyPair.keyId);
      expect(key).not.toBeNull();
      expect(key?.status).toBe('revoked');
    });

    it('should return null for unknown key', async () => {
      const { getKeyById } = await import('../lib/manifest.js');
      const manifest = createManifest(keyPair);

      const key = getKeyById(manifest, 'unknown-key');
      expect(key).toBeNull();
    });
  });
});

// ============================================================================
// Tampering Regression Tests
// ============================================================================

describe('tampering regression', () => {
  let keyPair: ReturnType<typeof createTestKeyPair>;

  beforeEach(() => {
    keyPair = createTestKeyPair();
  });

  it('root hash alone does not cover findingsCore; the findingsDataHash recompute does', async () => {
    const cert = createValidCertificate(keyPair);
    const { reconstructRootHash } = await import('../lib/schema.js');
    const { computeFindingsDataHash } = await import('../lib/hash.js');

    const originalRootHash = cert.hashes.certificateRootHash;
    const findingsDataHashBefore = computeFindingsDataHash(cert.findingsCore);

    // Tamper with findings but keep old hashes
    cert.findingsCore.claims.push({
      id: 'C-002',
      type: 'claim',
      title: 'Injected claim',
      description: 'Malicious',
    });

    // Root hash is computed from hashes.coreHash, not directly from findingsCore,
    // so reconstruction still matches the stored root.
    const reconstructed = reconstructRootHash(cert);
    expect(reconstructed).toBe(originalRootHash);

    // The verify command recomputes findingsDataHash from findingsCore (step 3a),
    // which is what catches this edit.
    expect(computeFindingsDataHash(cert.findingsCore)).not.toBe(findingsDataHashBefore);
  });

  it('should detect coreHash tampering via root hash mismatch', async () => {
    const cert = createValidCertificate(keyPair);
    const { reconstructRootHash } = await import('../lib/schema.js');

    // Store original
    const originalRootHash = cert.hashes.certificateRootHash;

    // Tamper with coreHash (simulating an attacker trying to cover tracks)
    cert.hashes.coreHash = 'sha256:' + 'f'.repeat(64);

    const reconstructed = reconstructRootHash(cert);

    // This SHOULD fail because coreHash is part of root hash computation
    expect(reconstructed).not.toBe(originalRootHash);
  });

  it('should detect promptSetVersion tampering via root hash mismatch', async () => {
    const cert = createValidCertificate(keyPair);
    const { reconstructRootHash } = await import('../lib/schema.js');

    const originalRootHash = cert.hashes.certificateRootHash;

    // Tamper with prompt version
    cert.lineage.promptSetVersion = 'v999';

    const reconstructed = reconstructRootHash(cert);
    expect(reconstructed).not.toBe(originalRootHash);
  });

  it('should detect coreSchemaVersion tampering via root hash mismatch', async () => {
    const cert = createValidCertificate(keyPair);
    const { reconstructRootHash } = await import('../lib/schema.js');

    const originalRootHash = cert.hashes.certificateRootHash;

    // Tamper with schema version
    cert.lineage.coreSchemaVersion = 'v999';

    const reconstructed = reconstructRootHash(cert);
    expect(reconstructed).not.toBe(originalRootHash);
  });
});
