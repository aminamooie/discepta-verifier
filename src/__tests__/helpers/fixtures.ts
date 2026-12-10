/**
 * Test fixtures: throwaway Ed25519 keys, key manifests, and signed v1/v2/v3 certificates.
 *
 * Certificates are sealed with this package's own hash and root functions, which the parity
 * tests pin to known answers. Every key is generated per test run and never written to disk
 * except as a public-key manifest.
 */

import nacl from 'tweetnacl';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { computeCoreHash, computeFindingsDataHash, contentHash } from '../../lib/hash.js';
import { computeCandidateLedgerHash } from '../../lib/candidate-ledger.js';
import {
  CERTIFICATE_ALGORITHM,
  CERTIFICATE_SCHEMA_VERSION,
  CERTIFICATE_SCHEMA_VERSION_V2,
  CERTIFICATE_SCHEMA_VERSION_V3,
  CLAIM_LEVEL_REVIEW_RECORD,
  reconstructRootHash,
  type AnalysisCertificate,
  type AnalysisCertificateV3,
  type AnyAnalysisCertificate,
  type CertificateCandidateLedgerRow,
  type CertificateFindingsCore,
} from '../../lib/schema.js';

export interface TestKey {
  keyId: string;
  publicKeyBase64: string;
  secretKey: Uint8Array;
}

export interface ManifestKeyOptions {
  status?: 'active' | 'retiring' | 'revoked';
  createdAt?: string;
  expiresAt?: string;
  revokedAt?: string;
}

export const ISSUED_AT = '2026-06-20T12:00:00.000Z';
export const KEY_CREATED_AT = '2026-01-01T00:00:00.000Z';

export function makeKey(keyId = 'test-key-1'): TestKey {
  const pair = nacl.sign.keyPair();
  return {
    keyId,
    publicKeyBase64: Buffer.from(pair.publicKey).toString('base64'),
    secretKey: pair.secretKey,
  };
}

/** A keys.v1 manifest holding the given public keys (active, created KEY_CREATED_AT, by default). */
export function manifestFor(entries: Array<{ key: TestKey } & ManifestKeyOptions>): Record<string, unknown> {
  return {
    manifestVersion: 'keys.v1',
    publishedAt: '2026-01-01T00:00:00.000Z',
    keys: entries.map(({ key, status, createdAt, expiresAt, revokedAt }) => ({
      keyId: key.keyId,
      algo: 'eddsa_ed25519',
      publicKeyBase64: key.publicKeyBase64,
      createdAt: createdAt ?? KEY_CREATED_AT,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      ...(revokedAt !== undefined ? { revokedAt } : {}),
      status: status ?? 'active',
    })),
  };
}

export const DOCUMENT_TEXT = 'Revenue will triple within two years. Our model assumes zero churn.';
export const QUOTE = 'Revenue will triple within two years.';

function findingsCore(): CertificateFindingsCore {
  return {
    claims: [{ id: 'C-001', type: 'claim', title: 'A claim', description: 'd', severity: 'high' }],
    assumptions: [{ id: 'A-001', type: 'assumption', title: 'An assumption', severity: 'medium' }],
    contradictions: [],
    questions: [],
    metrics: { totalFindings: 2, riskScore: 40, criticalCount: 0 },
  };
}

function legacyBase(schemaVersion: AnalysisCertificate['schemaVersion']): AnalysisCertificate {
  return {
    schemaVersion,
    issuedAt: ISSUED_AT,
    analysisId: 'analysis-legacy-001',
    document: {
      documentId: 'doc-1',
      filename: 'memo.md',
      documentHash: 'sha256:' + 'a'.repeat(64),
      byteSize: 4096,
      ingestedAt: ISSUED_AT,
    },
    lineage: {
      engineVersion: '1.0.0',
      promptSetVersion: '1.0.0',
      promptSetHash: 'sha256:' + 'e'.repeat(64),
      coreSchemaVersion: 'v2',
    },
    hashes: { coreHash: '', findingsDataHash: '', certificateRootHash: '' },
    findingsCore: findingsCore(),
    verification: {
      signature: { algorithm: CERTIFICATE_ALGORITHM, publicKeyId: '', signatureB64: '' },
    },
  };
}

/** An unsealed analysis.cert.v1 certificate. */
export function v1Cert(): AnalysisCertificate {
  return legacyBase(CERTIFICATE_SCHEMA_VERSION);
}

/** An unsealed analysis.cert.v2 certificate (v1 plus a source lineage). */
export function v2Cert(): AnalysisCertificate {
  const cert = legacyBase(CERTIFICATE_SCHEMA_VERSION_V2);
  cert.lineage.sourceLineage = {
    sourceAnalysisId: 'analysis-source-001',
    sourceCoreHash: 'sha256:' + '9'.repeat(64),
  };
  return cert;
}

/** sha256 of raw bytes, independent of the code under test. */
export function bytesHash(text: string): string {
  return 'sha256:' + createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex');
}

/**
 * An unsealed analysis.cert.v3 certificate for `text`: its document hashes are computed over
 * the text's real bytes and its one accepted ledger row anchors QUOTE in it.
 */
export function v3Cert(text: string = DOCUMENT_TEXT): AnalysisCertificateV3 {
  const start = text.indexOf(QUOTE);
  const row: CertificateCandidateLedgerRow = {
    step_id: 'P1',
    ordinal_in_step: 0,
    local_id: 'c1',
    raw_candidate_json: { localId: 'c1', type: 'claim' },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'UNSUPPORTED_ASSERTION',
    evidence_quote_hash: contentHash(QUOTE),
    resolved_span: { start, end: start + QUOTE.length },
    accepted_finding_id: 'C-001',
    repair_attempted: false,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  };
  return {
    schemaVersion: CERTIFICATE_SCHEMA_VERSION_V3,
    claimLevel: CLAIM_LEVEL_REVIEW_RECORD,
    issuedAt: ISSUED_AT,
    analysisId: 'analysis-v3-001',
    document: {
      documentId: 'doc-1',
      filename: 'memo.md',
      documentHash: bytesHash(text),
      byteSize: Buffer.byteLength(text, 'utf8'),
      ingestedAt: ISSUED_AT,
      canonicalTextHash: contentHash(text),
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
    hashes: { coreHash: '', findingsDataHash: '', candidateLedgerHash: '', certificateRootHash: '' },
    findingsCore: findingsCore(),
    candidateLedger: [row],
    verification: {
      signature: { algorithm: CERTIFICATE_ALGORITHM, publicKeyId: '', signatureB64: '' },
    },
  };
}

/** Recompute every hash and the root from the certificate's data, then sign the root with `key`. */
export function seal<T extends AnyAnalysisCertificate>(cert: T, key: TestKey): T {
  cert.hashes.findingsDataHash = computeFindingsDataHash(cert.findingsCore);
  cert.hashes.coreHash = computeCoreHash(
    cert.findingsCore,
    cert.lineage.engineVersion,
    cert.lineage.promptSetVersion,
    cert.hashes.findingsDataHash
  );
  if (cert.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3) {
    const v3 = cert as AnalysisCertificateV3;
    v3.hashes.candidateLedgerHash = computeCandidateLedgerHash(v3.candidateLedger);
  }
  cert.hashes.certificateRootHash = reconstructRootHash(cert);
  const signature = nacl.sign.detached(
    new TextEncoder().encode(cert.hashes.certificateRootHash),
    key.secretKey
  );
  cert.verification.signature = {
    algorithm: CERTIFICATE_ALGORITHM,
    publicKeyId: key.keyId,
    signatureB64: Buffer.from(signature).toString('base64'),
  };
  return cert;
}

export function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), `discepta-verifier-${prefix}-`));
}

export function writeJson(dir: string, name: string, value: unknown): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value, null, 2));
  return path;
}
