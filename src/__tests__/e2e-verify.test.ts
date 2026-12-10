/**
 * E2E tests for CLI verification with real file I/O
 *
 * These tests exercise the verification flow
 * with actual file operations, complementing the library-level tests.
 *
 * Note: We test at the library function level (loadManifestFromFile,
 * validateCertificateStructure, etc.) rather than verifyCommand directly,
 * because verifyCommand's outer try/catch catches all thrown exits.
 *
 * Tests cover:
 * - Loading and validating certificate from disk
 * - Loading key manifest from disk
 * - Full verification flow with real files
 * - Tampering detection with files
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { writeFile, mkdir, rm, readFile } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';
import * as nacl from 'tweetnacl';
import { sha256Hex } from '../lib/hash.js';
import {
  validateCertificateStructure,
  reconstructRootHash,
  type AnalysisCertificate,
} from '../lib/schema.js';
import { verifySignature } from '../lib/crypto.js';
import { loadManifestFromFile, getKeyById, type KeyManifest } from '../lib/manifest.js';

// ============================================================================
// Test Fixtures
// ============================================================================

const TEST_DIR = join(tmpdir(), 'discepta-e2e-verify-' + Date.now());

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
    analysisId: 'test-analysis-e2e-' + Date.now(),
    document: {
      documentId: 'doc-e2e-456',
      filename: 'test-e2e.pdf',
      documentHash: 'sha256:' + 'a'.repeat(64),
      byteSize: 2048,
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
      claims: [{ id: 'C-001', type: 'claim', title: 'E2E Test Claim', description: 'Test description' }],
      assumptions: [{ id: 'A-001', type: 'assumption', title: 'E2E Test Assumption', description: 'Assumption desc' }],
      contradictions: [],
      questions: [],
      metrics: { totalFindings: 2, riskScore: 45, criticalCount: 0 },
    },
    ...overrides,
  };

  // Compute root hash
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
// E2E Tests - Real File I/O
// ============================================================================

describe('CLI E2E Verification (Real File I/O)', () => {
  let keyPair: ReturnType<typeof createTestKeyPair>;

  beforeEach(async () => {
    keyPair = createTestKeyPair();
    await mkdir(TEST_DIR, { recursive: true });
  });

  afterEach(async () => {
    try {
      await rm(TEST_DIR, { recursive: true });
    } catch {
      // Ignore cleanup errors
    }
  });

  it('loads and validates certificate from disk file', async () => {
    // 1. Write certificate to file
    const cert = createValidCertificate(keyPair);
    const certPath = join(TEST_DIR, 'valid-cert.json');
    await writeFile(certPath, JSON.stringify(cert, null, 2));

    // 2. Read certificate from file (like CLI does)
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent) as AnalysisCertificate;

    // 3. Validate schema
    const validation = validateCertificateStructure(loadedCert);
    expect(validation.valid).toBe(true);
    expect(validation.errors).toHaveLength(0);
  });

  it('loads key manifest from disk file', async () => {
    // 1. Write manifest to file
    const manifest = createManifest(keyPair);
    const keyPath = join(TEST_DIR, 'keys.json');
    await writeFile(keyPath, JSON.stringify(manifest, null, 2));

    // 2. Load manifest using CLI's function
    const loadedManifest = await loadManifestFromFile(keyPath);

    // 3. Verify key can be found
    const key = getKeyById(loadedManifest, keyPair.keyId);
    expect(key).not.toBeNull();
    expect(key?.status).toBe('active');
    expect(key?.publicKeyBase64).toBe(keyPair.publicKeyBase64);
  });

  it('verifies complete certificate loaded from disk', async () => {
    // 1. Write certificate to file
    const cert = createValidCertificate(keyPair);
    const certPath = join(TEST_DIR, 'complete-cert.json');
    await writeFile(certPath, JSON.stringify(cert, null, 2));

    // 2. Write manifest to file
    const manifest = createManifest(keyPair);
    const keyPath = join(TEST_DIR, 'keys.json');
    await writeFile(keyPath, JSON.stringify(manifest, null, 2));

    // 3. Load both from disk
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent) as AnalysisCertificate;
    const loadedManifest = await loadManifestFromFile(keyPath);

    // 4. Full verification flow
    // a) Schema validation
    const validation = validateCertificateStructure(loadedCert);
    expect(validation.valid).toBe(true);

    // b) Root hash reconstruction
    const reconstructed = reconstructRootHash(loadedCert);
    expect(reconstructed).toBe(loadedCert.hashes.certificateRootHash);

    // c) Get signing key
    const key = getKeyById(loadedManifest, loadedCert.verification.signature.publicKeyId);
    expect(key).not.toBeNull();

    // d) Verify signature
    const isValid = verifySignature(
      loadedCert.hashes.certificateRootHash,
      loadedCert.verification.signature.signatureB64,
      key!.publicKeyBase64
    );
    expect(isValid).toBe(true);
  });

  it('detects tampering in certificate loaded from disk', async () => {
    // 1. Create valid cert, tamper, then write
    const cert = createValidCertificate(keyPair);
    cert.hashes.coreHash = 'sha256:' + 'x'.repeat(64); // Tamper!

    const certPath = join(TEST_DIR, 'tampered-cert.json');
    await writeFile(certPath, JSON.stringify(cert, null, 2));

    // 2. Load and verify
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent) as AnalysisCertificate;

    // 3. Root hash reconstruction should NOT match
    const reconstructed = reconstructRootHash(loadedCert);
    expect(reconstructed).not.toBe(loadedCert.hashes.certificateRootHash);
  });

  it('rejects malformed certificate schema from file', async () => {
    // 1. Write invalid certificate
    const certPath = join(TEST_DIR, 'malformed-cert.json');
    await writeFile(certPath, JSON.stringify({ not: 'a certificate', missing: 'required fields' }));

    // 2. Load and validate
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent);

    // 3. Schema validation should fail
    const validation = validateCertificateStructure(loadedCert);
    expect(validation.valid).toBe(false);
    expect(validation.errors.length).toBeGreaterThan(0);
  });
});
