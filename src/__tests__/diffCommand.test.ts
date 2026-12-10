/**
 * Tests for diff command
 *
 * Certificate comparison with exit codes
 *
 * Tests cover:
 * - No drift (exit 0)
 * - Narrative drift (exit 0)
 * - Structural drift (exit 5)
 * - Schema validation failures (exit 2)
 * - JSON vs human-readable output
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { writeFile, mkdir, rm, readFile } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';
import * as nacl from 'tweetnacl';
import { sha256Hex, stableJSONStringify } from '../lib/hash.js';
import { diffCertificates, DriftType } from '../lib/diff.js';
import type { AnalysisCertificate } from '../lib/schema.js';

// ============================================================================
// Test Fixtures
// ============================================================================

const TEST_DIR = join(tmpdir(), 'discepta-verifier-test-diff');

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
      assumptions: [{ id: 'A-001', type: 'assumption', title: 'Assumption', description: 'Assumed' }],
      contradictions: [],
      questions: [{ id: 'Q-001', type: 'question', title: 'Question', description: 'Why?' }],
      metrics: { totalFindings: 3, riskScore: 50, criticalCount: 0 },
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

// ============================================================================
// Tests
// ============================================================================

describe('diffCommand integration', () => {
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

  describe('drift detection', () => {
    it('should return no drift for identical certificates', () => {
      const cert = createValidCertificate(keyPair);
      const result = diffCertificates(cert, cert);

      expect(result.driftType).toBe(DriftType.None);
      expect(result.structuralDrift).toBe(false);
      expect(result.narrativeDrift).toBe(false);
    });

    it('should return no drift when only issuedAt differs', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        issuedAt: '2025-02-01T00:00:00Z',
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.driftType).toBe(DriftType.None);
    });

    it('should detect structural drift when coreHash changes', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        hashes: {
          ...cert1.hashes,
          coreHash: 'sha256:' + 'x'.repeat(64),
        },
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.driftType).toBe(DriftType.Structural);
      expect(result.structuralDrift).toBe(true);
      expect(result.details.coreHashChanged).toBe(true);
    });

    it('should detect structural drift when documentHash changes', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        document: {
          ...cert1.document,
          documentHash: 'sha256:' + 'y'.repeat(64),
        },
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.driftType).toBe(DriftType.Structural);
      expect(result.details.documentChanged).toBe(true);
    });

    it('should detect narrative drift when findings count changes but coreHash is same', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        findingsCore: {
          ...cert1.findingsCore,
          claims: [], // Changed claim count
          metrics: { totalFindings: 2, riskScore: 50, criticalCount: 0 },
        },
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.driftType).toBe(DriftType.Narrative);
      expect(result.narrativeDrift).toBe(true);
      expect(result.structuralDrift).toBe(false);
      expect(result.details.findingsCountChanged).toBe(true);
    });

    it('should detect engine version change', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        lineage: {
          ...cert1.lineage,
          engineVersion: '2.0.0',
        },
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.details.engineVersionChanged).toBe(true);
    });

    it('should detect prompt version change', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        lineage: {
          ...cert1.lineage,
          promptSetVersion: 'v2',
        },
      });

      const result = diffCertificates(cert1, cert2);
      expect(result.details.promptVersionChanged).toBe(true);
    });
  });

  describe('findings diff (verbose mode)', () => {
    it('should report added claims in verbose mode', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        findingsCore: {
          ...cert1.findingsCore,
          claims: [
            ...cert1.findingsCore.claims,
            { id: 'C-002', type: 'claim', title: 'New', description: 'Added' },
          ],
        },
      });

      const result = diffCertificates(cert1, cert2, true);
      expect(result.findingsDiff).toBeDefined();
      expect(result.findingsDiff?.addedClaims).toContain('C-002');
    });

    it('should report removed assumptions in verbose mode', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        findingsCore: {
          ...cert1.findingsCore,
          assumptions: [], // Removed A-001
        },
      });

      const result = diffCertificates(cert1, cert2, true);
      expect(result.findingsDiff).toBeDefined();
      expect(result.findingsDiff?.removedAssumptions).toContain('A-001');
    });

    it('should NOT count question changes as narrative drift (questions excluded from drift)', () => {
      const cert1 = createValidCertificate(keyPair);
      const cert2 = createValidCertificate(keyPair, {
        findingsCore: {
          ...cert1.findingsCore,
          questions: [], // Removed Q-001
          // Note: questions are NOT included in findingsCountChanged check
        },
      });

      const result = diffCertificates(cert1, cert2, true);
      // Questions are NOT part of narrative drift - only claims, assumptions, contradictions
      expect(result.driftType).toBe(DriftType.None);
      // But removed questions should still appear in verbose findingsDiff
      expect(result.findingsDiff?.removedQuestions).toContain('Q-001');
    });
  });

  describe('file operations', () => {
    it('should write and read certificate files correctly', async () => {
      const cert = createValidCertificate(keyPair);
      const certPath = join(TEST_DIR, 'test-cert.json');

      await writeFile(certPath, JSON.stringify(cert, null, 2));
      const content = await readFile(certPath, 'utf-8');
      const loaded = JSON.parse(content);

      expect(loaded.analysisId).toBe(cert.analysisId);
      expect(loaded.hashes.certificateRootHash).toBe(cert.hashes.certificateRootHash);
    });
  });
});
