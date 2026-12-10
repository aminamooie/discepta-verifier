/**
 * Certificate structure validation and the root rebuild, on a sealed v1 certificate changed
 * one field at a time.
 */

import { describe, it, expect } from 'vitest';
import { verifySignature } from '../lib/crypto.js';
import { computeCoreHash, computeFindingsDataHash } from '../lib/hash.js';
import { validateCertificateStructure, reconstructRootHash, type AnalysisCertificate } from '../lib/schema.js';
import { makeKey, seal, v1Cert } from './helpers/fixtures.js';

const KEY = makeKey('schema-key');

/** A sealed v1 certificate with one finding of each kind: it passes verify as it is. */
function sealedCertificate(): AnalysisCertificate {
  const cert = v1Cert();
  cert.findingsCore.contradictions = [{ id: 'X-001', type: 'contradiction', title: 'A contradiction' }];
  cert.findingsCore.questions = [{ id: 'Q-001', type: 'question', title: 'A question' }];
  cert.findingsCore.metrics.totalFindings = 4;
  return seal(cert, KEY);
}

describe('the fixture', () => {
  it('is sealed: its hashes are its own and its signature holds', () => {
    const cert = sealedCertificate();
    expect(cert.hashes.findingsDataHash).toBe(computeFindingsDataHash(cert.findingsCore));
    expect(cert.hashes.coreHash).toBe(
      computeCoreHash(cert.findingsCore, cert.lineage.engineVersion, cert.lineage.promptSetVersion, cert.hashes.findingsDataHash)
    );
    expect(reconstructRootHash(cert)).toBe(cert.hashes.certificateRootHash);
    expect(
      verifySignature(cert.hashes.certificateRootHash, cert.verification.signature.signatureB64, KEY.publicKeyBase64)
    ).toBe(true);
  });
});

describe('validateCertificateStructure', () => {
  it('accepts a sealed certificate', () => {
    const cert = sealedCertificate();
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
    const cert = sealedCertificate();
    delete (cert as unknown as Record<string, unknown>).schemaVersion;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('schemaVersion is required');
  });

  it('validates schemaVersion value', () => {
    const cert = sealedCertificate();
    (cert as unknown as Record<string, unknown>).schemaVersion = 'wrong-version';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('schemaVersion must be'))).toBe(true);
  });

  it('validates hash format - coreHash', () => {
    const cert = sealedCertificate();
    cert.hashes.coreHash = 'invalid-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('coreHash'))).toBe(true);
  });

  it('rejects missing findingsDataHash', () => {
    const cert = sealedCertificate();
    delete (cert.hashes as Record<string, unknown>).findingsDataHash;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('findingsDataHash'))).toBe(true);
  });

  it('rejects malformed findingsDataHash', () => {
    const cert = sealedCertificate();
    cert.hashes.findingsDataHash = 'not-a-valid-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('findingsDataHash'))).toBe(true);
  });

  it('rejects malformed promptSetHash', () => {
    const cert = sealedCertificate();
    cert.lineage.promptSetHash = 'invalid';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('promptSetHash'))).toBe(true);
  });

  it('rejects malformed manifestHash when present', () => {
    const cert = sealedCertificate();
    cert.lineage.manifestHash = 'bad-manifest-hash';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('manifestHash'))).toBe(true);
  });

  it('accepts valid manifestHash when present', () => {
    const cert = sealedCertificate();
    cert.lineage.manifestHash = 'sha256:' + 'f'.repeat(64);
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(true);
  });

  it('validates finding ID format - claims', () => {
    const cert = sealedCertificate();
    cert.findingsCore.claims[0].id = 'invalid-id';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - assumptions', () => {
    const cert = sealedCertificate();
    cert.findingsCore.assumptions[0].id = 'B-001'; // Wrong prefix
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - contradictions', () => {
    const cert = sealedCertificate();
    cert.findingsCore.contradictions[0].id = 'X-1'; // Wrong format
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('validates finding ID format - questions', () => {
    const cert = sealedCertificate();
    cert.findingsCore.questions[0].id = 'Q-1234'; // Too many digits
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('Invalid finding ID'))).toBe(true);
  });

  it('requires verification.signature', () => {
    const cert = sealedCertificate();
    delete (cert.verification as Record<string, unknown>).signature;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('verification.signature is required');
  });

  it('validates signature algorithm', () => {
    const cert = sealedCertificate();
    (cert.verification.signature as Record<string, unknown>).algorithm = 'rsa';
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('algorithm must be'))).toBe(true);
  });

  it('requires metrics in findingsCore', () => {
    const cert = sealedCertificate();
    delete (cert.findingsCore as unknown as Record<string, unknown>).metrics;
    const result = validateCertificateStructure(cert);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain('findingsCore.metrics is required');
  });
});

describe('reconstructRootHash', () => {
  it('produces deterministic hash', () => {
    const cert = sealedCertificate();
    const hash1 = reconstructRootHash(cert);
    const hash2 = reconstructRootHash(cert);
    expect(hash1).toBe(hash2);
  });

  it('returns sha256-prefixed hash', () => {
    const cert = sealedCertificate();
    const hash = reconstructRootHash(cert);
    expect(hash).toMatch(/^sha256:[a-f0-9]{64}$/);
  });

  it('includes all required components', () => {
    const cert1 = sealedCertificate();
    const cert2 = sealedCertificate();

    // Different coreHash should produce different root hash
    cert2.hashes.coreHash = 'sha256:' + 'f'.repeat(64);
    expect(reconstructRootHash(cert1)).not.toBe(reconstructRootHash(cert2));

    // Different engineVersion should produce different root hash
    const cert3 = sealedCertificate();
    cert3.lineage.engineVersion = '2.0.0';
    expect(reconstructRootHash(cert1)).not.toBe(reconstructRootHash(cert3));
  });
});
