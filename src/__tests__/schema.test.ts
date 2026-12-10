/**
 * Tests for certificate schema validation
 */

import { describe, it, expect } from 'vitest';
import {
  validateCertificateStructure,
  reconstructRootHash,
  CERTIFICATE_SCHEMA_VERSION,
  CERTIFICATE_ALGORITHM,
  type AnalysisCertificate,
} from '../lib/schema.js';

// Helper to create a valid certificate for testing
function createValidCertificate(): AnalysisCertificate {
  return {
    schemaVersion: CERTIFICATE_SCHEMA_VERSION,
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
      contradictions: [
        { id: 'X-001', type: 'contradiction', title: 'Test contradiction' },
      ],
      questions: [
        { id: 'Q-001', type: 'question', title: 'Test question' },
      ],
      metrics: {
        totalFindings: 4,
        riskScore: 50,
        criticalCount: 0,
      },
    },
    verification: {
      signature: {
        algorithm: CERTIFICATE_ALGORITHM,
        publicKeyId: 'key-001',
        signatureB64: 'test-signature',
      },
    },
  };
}

describe('validateCertificateStructure', () => {
  it('validates a complete valid certificate', () => {
    const cert = createValidCertificate();
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it('rejects non-object input', () => {
    const result = validateCertificateStructure(null);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('certificate must be an object');
  });

  it('requires schemaVersion', () => {
    const cert = createValidCertificate();
    delete (cert as unknown as Record<string, unknown>).schemaVersion;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('schemaVersion is required');
  });

  it('validates schemaVersion value', () => {
    const cert = createValidCertificate();
    (cert as unknown as Record<string, unknown>).schemaVersion = 'wrong-version';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('schemaVersion must be'))).toBe(true);
  });

  it('validates hash format - coreHash', () => {
    const cert = createValidCertificate();
    cert.hashes.coreHash = 'invalid-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('coreHash'))).toBe(true);
  });

  it('rejects missing findingsDataHash', () => {
    const cert = createValidCertificate();
    delete (cert.hashes as Record<string, unknown>).findingsDataHash;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('findingsDataHash'))).toBe(true);
  });

  it('rejects malformed findingsDataHash', () => {
    const cert = createValidCertificate();
    cert.hashes.findingsDataHash = 'not-a-valid-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('findingsDataHash'))).toBe(true);
  });

  it('rejects malformed promptSetHash', () => {
    const cert = createValidCertificate();
    cert.lineage.promptSetHash = 'invalid';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('promptSetHash'))).toBe(true);
  });

  it('rejects malformed manifestHash when present', () => {
    const cert = createValidCertificate();
    cert.lineage.manifestHash = 'bad-manifest-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('manifestHash'))).toBe(true);
  });

  it('accepts valid manifestHash when present', () => {
    const cert = createValidCertificate();
    cert.lineage.manifestHash = 'sha256:' + 'f'.repeat(64);
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(true);
  });

  it('validates finding ID format - claims', () => {
    const cert = createValidCertificate();
    cert.findingsCore.claims[0].id = 'invalid-id';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - assumptions', () => {
    const cert = createValidCertificate();
    cert.findingsCore.assumptions[0].id = 'B-001'; // Wrong prefix
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - contradictions', () => {
    const cert = createValidCertificate();
    cert.findingsCore.contradictions[0].id = 'X-1'; // Wrong format
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - questions', () => {
    const cert = createValidCertificate();
    cert.findingsCore.questions[0].id = 'Q-1234'; // Too many digits
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('requires verification.signature', () => {
    const cert = createValidCertificate();
    delete (cert.verification as Record<string, unknown>).signature;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('verification.signature is required');
  });

  it('validates signature algorithm', () => {
    const cert = createValidCertificate();
    (cert.verification.signature as Record<string, unknown>).algorithm = 'rsa';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('algorithm must be'))).toBe(true);
  });

  it('requires metrics in findingsCore', () => {
    const cert = createValidCertificate();
    delete (cert.findingsCore as unknown as Record<string, unknown>).metrics;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('findingsCore.metrics is required');
  });
});

describe('reconstructRootHash', () => {
  it('produces deterministic hash', () => {
    const cert = createValidCertificate();
    const hash1 = reconstructRootHash(cert);
    const hash2 = reconstructRootHash(cert);
    expect(hash1).toBe(hash2);
  });

  it('returns sha256-prefixed hash', () => {
    const cert = createValidCertificate();
    const hash = reconstructRootHash(cert);
    expect(hash).toMatch(/^sha256:[a-f0-9]{64}$/);
  });

  it('includes all required components', () => {
    const cert1 = createValidCertificate();
    const cert2 = createValidCertificate();

    // Different coreHash should produce different root hash
    cert2.hashes.coreHash = 'sha256:' + 'f'.repeat(64);
    expect(reconstructRootHash(cert1)).not.toBe(reconstructRootHash(cert2));

    // Different engineVersion should produce different root hash
    const cert3 = createValidCertificate();
    cert3.lineage.engineVersion = '2.0.0';
    expect(reconstructRootHash(cert1)).not.toBe(reconstructRootHash(cert3));
  });
});
