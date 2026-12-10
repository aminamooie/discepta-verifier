/**
 * analysis.cert.v3 root parity contract (known-answer test).
 *
 * The verifier carries its OWN v3 root recipe (reconstructRootHashV3 in schema.ts: the
 * 24 components joined by newlines, then sha256). It must agree byte for byte with the
 * recipe the issuer signs with, or an issuer-signed v3 certificate would fail
 * verification here.
 *
 * This pins reconstructRootHashV3 to a hardcoded expected root over a hardcoded fixture.
 * The fixture and the expected root are the ones the issuer's own v3 test asserts for its
 * signing recipe. It also exercises the v3 validation, the version dispatch, and the
 * embedded-ledger recompute.
 */

import { describe, it, expect } from 'vitest';
import {
  reconstructRootHash,
  reconstructRootHashV3,
  validateCertificateStructure,
  CERTIFICATE_SCHEMA_VERSION_V3,
  CERTIFICATE_ALGORITHM,
  CLAIM_LEVEL_REVIEW_RECORD,
  type AnalysisCertificateV3,
  type AnyAnalysisCertificate,
  type CertificateCandidateLedgerRow,
} from '../lib/schema.js';
import { computeCandidateLedgerHash } from '../lib/candidate-ledger.js';

// The embedded ledger, identical to the issuer's v3 fixture.
const LEDGER_EMBED: CertificateCandidateLedgerRow[] = [
  {
    step_id: 'P1',
    ordinal_in_step: 0,
    local_id: 'c1',
    raw_candidate_json: { localId: 'c1', type: 'claim', taxonomyCode: 'UNSUPPORTED_ASSERTION' },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'UNSUPPORTED_ASSERTION',
    evidence_quote_hash: 'sha256:' + '1'.repeat(64),
    resolved_span: { start: 0, end: 10 },
    accepted_finding_id: 'C-001',
    repair_attempted: false,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  },
  {
    step_id: 'P2',
    ordinal_in_step: 0,
    local_id: 'x1',
    raw_candidate_json: { localId: 'x1', type: 'contradiction' },
    contract_status: 'rejected_unanchored',
    rejection_reason: 'quote_not_found',
    taxonomy_code: 'INTERNAL_INCONSISTENCY',
    evidence_quote_hash: null,
    resolved_span: null,
    accepted_finding_id: null,
    repair_attempted: true,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  },
];

// The ledger hash the root binds, as a literal. These rows are the minimal ledger fixture of
// candidate-ledger-parity.test.ts, so this equals its MINIMAL golden.
const LEDGER_HASH = 'sha256:4ac5c985f1198de80dcab57b804a2331440cfa2c07333deb851cd3392a0b1dcf';
const ISSUED_AT = '2026-06-20T12:00:00.000Z';

const FINDINGS_CORE = {
  claims: [{ id: 'C-001', type: 'claim', title: 'A claim', description: 'd', severity: 'high' as const }],
  assumptions: [],
  contradictions: [],
  questions: [],
  metrics: { totalFindings: 1, riskScore: 10, criticalCount: 0 },
};

// The expected root, the same one the issuer's v3 test pins for its signing recipe.
const SHARED_V3_ROOT_GOLDEN =
  'sha256:8d422a0254a87f8bcb5a6bb40f415151a436eed95096297ffcc9471477440c5d';

function makeCert(): AnalysisCertificateV3 {
  return {
    schemaVersion: CERTIFICATE_SCHEMA_VERSION_V3,
    claimLevel: CLAIM_LEVEL_REVIEW_RECORD,
    issuedAt: ISSUED_AT,
    analysisId: 'analysis-v3-001',
    document: {
      documentId: 'doc-1',
      filename: 'memo.md',
      documentHash: 'sha256:' + 'a'.repeat(64),
      byteSize: 4096,
      ingestedAt: ISSUED_AT,
      canonicalTextHash: 'sha256:' + 'b'.repeat(64),
      textExtractorVersion: 'text-passthrough-v1',
    },
    lineage: {
      engineVersion: '1.0.0',
      promptSetVersion: '1.0.0',
      promptSetHash: 'sha256:' + 'e'.repeat(64),
      contractVersion: 'v1',
      compilerVersion: 'v1',
      normalizerVersion: 'v1',
      coreSchemaVersion: 'v2',
    },
    hashes: {
      coreHash: 'sha256:' + 'c'.repeat(64),
      findingsDataHash: 'sha256:' + 'd'.repeat(64),
      candidateLedgerHash: LEDGER_HASH,
      certificateRootHash: SHARED_V3_ROOT_GOLDEN,
    },
    findingsCore: FINDINGS_CORE,
    candidateLedger: structuredClone(LEDGER_EMBED),
    verification: {
      signature: { algorithm: CERTIFICATE_ALGORITHM, publicKeyId: 'key_test', signatureB64: 'sig' },
    },
  };
}

describe('cert.v3 root parity (known answer)', () => {
  it('reconstructRootHashV3 reproduces the expected root byte for byte', () => {
    expect(reconstructRootHashV3(makeCert())).toBe(SHARED_V3_ROOT_GOLDEN);
  });

  it('the shared reconstructRootHash dispatches v3 to the v3 recipe (no v1/v2 fall-through)', () => {
    const cert = makeCert();
    expect(reconstructRootHash(cert as AnyAnalysisCertificate)).toBe(reconstructRootHashV3(cert));
    expect(reconstructRootHash(cert as AnyAnalysisCertificate)).toBe(SHARED_V3_ROOT_GOLDEN);
  });

  it('tampering a bound field (claimLevel) changes the reconstructed root', () => {
    const cert = makeCert();
    cert.claimLevel = 'pipeline_reproducible';
    expect(reconstructRootHashV3(cert)).not.toBe(SHARED_V3_ROOT_GOLDEN);
  });
});

describe('v3 structure validation', () => {
  it('accepts a well-formed v3 certificate', () => {
    expect(validateCertificateStructure(makeCert()).valid).toBe(true);
  });

  it('rejects a v3 cert with an invalid claimLevel', () => {
    const cert = makeCert();
    (cert as { claimLevel: string }).claimLevel = 'nope';
    expect(validateCertificateStructure(cert).valid).toBe(false);
  });

  it('rejects a v3 cert missing the canonicalTextHash document binding', () => {
    const cert = makeCert() as { document: Partial<AnalysisCertificateV3['document']> };
    delete cert.document.canonicalTextHash;
    expect(validateCertificateStructure(cert as AnalysisCertificateV3).valid).toBe(false);
  });

  it('rejects a v3 cert whose candidateLedger has a null row (malformed-embed guard)', () => {
    const cert = makeCert();
    (cert.candidateLedger as unknown[])[0] = null;
    expect(validateCertificateStructure(cert).valid).toBe(false);
  });
});

describe('v3 embedded-ledger recompute', () => {
  it('the embed hashes to the bound candidateLedgerHash', () => {
    const cert = makeCert();
    expect(computeCandidateLedgerHash(cert.candidateLedger)).toBe(cert.hashes.candidateLedgerHash);
  });

  it('tampering an embedded ledger row breaks the recompute (would be caught at verify step 3c)', () => {
    const cert = makeCert();
    cert.candidateLedger[0].contract_status = 'rejected_schema';
    expect(computeCandidateLedgerHash(cert.candidateLedger)).not.toBe(cert.hashes.candidateLedgerHash);
  });
});
