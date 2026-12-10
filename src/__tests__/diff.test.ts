/**
 * Tests for certificate diff utilities
 */

import { describe, it, expect } from 'vitest';
import { diffCertificates, DriftType } from '../lib/diff.js';
import type { AnalysisCertificate } from '../lib/schema.js';

// Helper to create a valid certificate for testing
function createValidCertificate(overrides: Partial<AnalysisCertificate> = {}): AnalysisCertificate {
  return {
    schemaVersion: 'analysis.cert.v1',
    issuedAt: '2025-01-01T00:00:00Z',
    analysisId: 'test-analysis-id',
    document: {
      documentId: 'doc-123',
      filename: 'test.pdf',
      documentHash: 'sha256:' + 'a'.repeat(64),
      byteSize: 1024,
      contentType: 'application/pdf',
      ingestedAt: '2025-01-01T00:00:00Z',
    },
    lineage: {
      engineVersion: '1.0.0',
      promptSetVersion: 'v1',
      promptSetHash: 'sha256:' + 'b'.repeat(64),
      coreSchemaVersion: '1.0',
    },
    hashes: {
      coreHash: 'sha256:' + 'c'.repeat(64),
      findingsDataHash: 'sha256:' + 'd'.repeat(64),
      certificateRootHash: 'sha256:' + 'e'.repeat(64),
    },
    findingsCore: {
      claims: [
        { id: 'C-001', type: 'claim', title: 'Test claim' },
      ],
      assumptions: [
        { id: 'A-001', type: 'assumption', title: 'Test assumption' },
      ],
      contradictions: [],
      questions: [],
      metrics: {
        totalFindings: 2,
        riskScore: 50,
        criticalCount: 0,
      },
    },
    verification: {
      signature: {
        algorithm: 'eddsa_ed25519',
        publicKeyId: 'key-001',
        signatureB64: 'test-signature',
      },
    },
    ...overrides,
  } as AnalysisCertificate;
}

describe('diffCertificates', () => {
  describe('DriftType.None', () => {
    it('returns None when certificates are identical', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate();

      const result = diffCertificates(cert1, cert2);

      expect(result.driftType).toBe(DriftType.None);
      expect(result.structuralDrift).toBe(false);
      expect(result.narrativeDrift).toBe(false);
    });

    it('returns None when only non-tracked fields differ', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({ issuedAt: '2025-02-01T00:00:00Z' });

      const result = diffCertificates(cert1, cert2);

      expect(result.driftType).toBe(DriftType.None);
    });
  });

  describe('DriftType.Structural', () => {
    it('detects structural drift when coreHash changes', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        hashes: {
          ...cert1.hashes,
          coreHash: 'sha256:' + 'f'.repeat(64),
        },
      });

      const result = diffCertificates(cert1, cert2);

      expect(result.driftType).toBe(DriftType.Structural);
      expect(result.structuralDrift).toBe(true);
      expect(result.details.coreHashChanged).toBe(true);
    });

    it('detects structural drift when documentHash changes', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        document: {
          ...cert1.document,
          documentHash: 'sha256:' + 'f'.repeat(64),
        },
      });

      const result = diffCertificates(cert1, cert2);

      expect(result.driftType).toBe(DriftType.Structural);
      expect(result.structuralDrift).toBe(true);
      expect(result.details.documentChanged).toBe(true);
    });
  });

  describe('DriftType.Narrative', () => {
    it('detects narrative drift when only findings counts change', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        findingsCore: {
          ...cert1.findingsCore,
          claims: [
            { id: 'C-001', type: 'claim', title: 'Test claim' },
            { id: 'C-002', type: 'claim', title: 'Another claim' },
          ],
        },
      });

      const result = diffCertificates(cert1, cert2);

      expect(result.driftType).toBe(DriftType.Narrative);
      expect(result.narrativeDrift).toBe(true);
      expect(result.structuralDrift).toBe(false);
      expect(result.details.findingsCountChanged).toBe(true);
    });
  });

  describe('details', () => {
    it('tracks engineVersion changes', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        lineage: {
          ...cert1.lineage,
          engineVersion: '2.0.0',
        },
      });

      const result = diffCertificates(cert1, cert2);

      expect(result.details.engineVersionChanged).toBe(true);
    });

    it('tracks promptSetVersion changes', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        lineage: {
          ...cert1.lineage,
          promptSetVersion: 'v2',
        },
      });

      const result = diffCertificates(cert1, cert2);

      expect(result.details.promptVersionChanged).toBe(true);
    });
  });

  describe('verbose mode', () => {
    it('includes findingsDiff when verbose=true', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate();

      const result = diffCertificates(cert1, cert2, true);

      expect(result.findingsDiff).toBeDefined();
      expect(result.findingsDiff?.addedClaims).toEqual([]);
      expect(result.findingsDiff?.removedClaims).toEqual([]);
    });

    it('does not include findingsDiff when verbose=false', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate();

      const result = diffCertificates(cert1, cert2, false);

      expect(result.findingsDiff).toBeUndefined();
    });

    it('tracks added and removed findings', () => {
      const cert1 = createValidCertificate();
      const cert2 = createValidCertificate({
        findingsCore: {
          ...cert1.findingsCore,
          claims: [
            { id: 'C-002', type: 'claim', title: 'New claim' },
          ],
          assumptions: [
            { id: 'A-001', type: 'assumption', title: 'Test assumption' },
            { id: 'A-002', type: 'assumption', title: 'New assumption' },
          ],
        },
      });

      const result = diffCertificates(cert1, cert2, true);

      expect(result.findingsDiff?.addedClaims).toContain('C-002');
      expect(result.findingsDiff?.removedClaims).toContain('C-001');
      expect(result.findingsDiff?.addedAssumptions).toContain('A-002');
      expect(result.findingsDiff?.removedAssumptions).toEqual([]);
    });
  });
});
