/**
 * Library-level verification with a key manifest read from a local file: the manifest loader,
 * structure validation, root-hash reconstruction and signature check, called directly, and a
 * manifest that does not hold the signing key.
 *
 * Despite the file name, these tests do not run the CLI. The built command is run in
 * runtime-smoke.test.ts, v3-runtime-smoke.test.ts and the other files that use runCli.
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

const TEST_DIR = join(tmpdir(), 'discepta-e2e-offline-' + Date.now());

function createTestKeyPair() {
  const keyPair = nacl.sign.keyPair();
  return {
    publicKeyBase64: Buffer.from(keyPair.publicKey).toString('base64'),
    secretKey: keyPair.secretKey,
    keyId: 'offline-test-key-2025-q1',
  };
}

function signData(data: string, secretKey: Uint8Array): string {
  const message = new TextEncoder().encode(data);
  const signature = nacl.sign.detached(message, secretKey);
  return Buffer.from(signature).toString('base64');
}

function createValidCertificate(
  keyPair: ReturnType<typeof createTestKeyPair>
): AnalysisCertificate {
  const base: Omit<AnalysisCertificate, 'verification'> = {
    schemaVersion: 'analysis.cert.v1',
    issuedAt: '2025-01-15T10:30:00Z',
    analysisId: 'offline-test-analysis-' + Date.now(),
    document: {
      documentId: 'doc-offline-789',
      filename: 'offline-test.pdf',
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
      certificateRootHash: '',
    },
    findingsCore: {
      claims: [{ id: 'C-001', type: 'claim', title: 'Offline Test', description: 'Test' }],
      assumptions: [],
      contradictions: [],
      questions: [],
      metrics: { totalFindings: 1, riskScore: 30, criticalCount: 0 },
    },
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
  keyPair: ReturnType<typeof createTestKeyPair>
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
        status: 'active',
      },
    ],
  };
}

// ============================================================================
// E2E Offline Verification Tests
// ============================================================================

describe('CLI Offline Verification (Real File I/O)', () => {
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

  it('performs complete offline verification with local key file', async () => {
    // 1. Write certificate to file
    const cert = createValidCertificate(keyPair);
    const certPath = join(TEST_DIR, 'offline-cert.json');
    await writeFile(certPath, JSON.stringify(cert, null, 2));

    // 2. Write manifest to local file (simulating --manifest)
    const manifest = createManifest(keyPair);
    const keyPath = join(TEST_DIR, 'offline-keys.json');
    await writeFile(keyPath, JSON.stringify(manifest, null, 2));

    // 3. Simulate offline verification flow
    // a) Load certificate from disk
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent) as AnalysisCertificate;

    // b) Load manifest from local file (offline mode uses this)
    const loadedManifest = await loadManifestFromFile(keyPath);

    // c) Validate schema
    const validation = validateCertificateStructure(loadedCert);
    expect(validation.valid).toBe(true);

    // d) Reconstruct root hash
    const reconstructed = reconstructRootHash(loadedCert);
    expect(reconstructed).toBe(loadedCert.hashes.certificateRootHash);

    // e) Get key from manifest
    const key = getKeyById(loadedManifest, loadedCert.verification.signature.publicKeyId);
    expect(key).not.toBeNull();
    expect(key?.status).toBe('active');

    // f) Verify signature
    const isValid = verifySignature(
      loadedCert.hashes.certificateRootHash,
      loadedCert.verification.signature.signatureB64,
      key!.publicKeyBase64
    );
    expect(isValid).toBe(true);
  });

  it('fails when key file does not contain signing key', async () => {
    // 1. Create certificate signed with one key
    const cert = createValidCertificate(keyPair);
    const certPath = join(TEST_DIR, 'cert-wrong-key.json');
    await writeFile(certPath, JSON.stringify(cert, null, 2));

    // 2. Create manifest with DIFFERENT key
    const differentKeyPair = createTestKeyPair();
    differentKeyPair.keyId = 'different-key-2025-q1'; // Different ID
    const manifest = createManifest(differentKeyPair);
    const keyPath = join(TEST_DIR, 'wrong-keys.json');
    await writeFile(keyPath, JSON.stringify(manifest, null, 2));

    // 3. Load both
    const certContent = await readFile(certPath, 'utf-8');
    const loadedCert = JSON.parse(certContent) as AnalysisCertificate;
    const loadedManifest = await loadManifestFromFile(keyPath);

    // 4. Key lookup should return null (signing key not in manifest)
    const key = getKeyById(loadedManifest, loadedCert.verification.signature.publicKeyId);
    expect(key).toBeNull();
  });
});
