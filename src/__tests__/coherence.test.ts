/**
 * --check-coherence core.
 *
 * `checkCoherence(documentBytes, v3cert)` re-derives review-record coherence against the
 * ORIGINAL DOCUMENT BYTES (the review-record level in docs/certificates.md): byteSize,
 * documentHash, canonicalTextHash, and per-anchored-row evidence spans. Pure + deterministic.
 *
 * These tests are deliberately NON-circular: the positive documentHash is locked to a
 * KNOWN-ANSWER (sha256 of "hello") computed independently of the implementation, and each
 * binding has a red negative test that fails ONLY because the check exists. (A prior version
 * took decoded text and never checked documentHash/byteSize — its test "passed" while
 * certifying a doc whose signed documentHash was fake.)
 */

import { describe, it, expect } from 'vitest';
import { createHash } from 'crypto';
import { checkCoherence } from '../lib/coherence.js';
import { contentHash } from '../lib/hash.js';
import { computeCandidateLedgerHash } from '../lib/candidate-ledger.js';
import {
  CERTIFICATE_SCHEMA_VERSION_V3,
  CERTIFICATE_ALGORITHM,
  CLAIM_LEVEL_REVIEW_RECORD,
  type AnalysisCertificateV3,
  type CertificateCandidateLedgerRow,
} from '../lib/schema.js';

// Independent (non-impl) document-bytes hash, so the fixture isn't built by the code-under-test.
function docHashOf(bytes: Uint8Array): string {
  return 'sha256:' + createHash('sha256').update(bytes).digest('hex');
}
const enc = (s: string) => new TextEncoder().encode(s);

const DOC = 'Revenue will triple within two years. Our model assumes zero churn.';
const QUOTE_A = 'Revenue will triple within two years.';
const QUOTE_B = 'Our model assumes zero churn.';

function row(localId: string, quote: string, text: string, overrides: Partial<CertificateCandidateLedgerRow> = {}): CertificateCandidateLedgerRow {
  const start = text.indexOf(quote);
  return {
    step_id: 'P1',
    ordinal_in_step: 0,
    local_id: localId,
    raw_candidate_json: { localId },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'UNSUPPORTED_ASSERTION',
    evidence_quote_hash: contentHash(quote),
    resolved_span: { start, end: start + quote.length },
    accepted_finding_id: 'C-001',
    repair_attempted: false,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
    ...overrides,
  };
}

/** Build a v3 cert whose document bindings are derived from `text`'s real bytes. */
function makeV3(text: string, rows: CertificateCandidateLedgerRow[]): AnalysisCertificateV3 {
  const bytes = enc(text);
  return {
    schemaVersion: CERTIFICATE_SCHEMA_VERSION_V3,
    claimLevel: CLAIM_LEVEL_REVIEW_RECORD,
    issuedAt: '2026-06-20T12:00:00.000Z',
    analysisId: 'a1',
    document: {
      documentId: 'd1',
      filename: 'memo.md',
      documentHash: docHashOf(bytes),
      byteSize: bytes.length,
      ingestedAt: '2026-06-20T12:00:00.000Z',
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
    hashes: {
      coreHash: 'sha256:' + 'c'.repeat(64),
      findingsDataHash: 'sha256:' + 'd'.repeat(64),
      candidateLedgerHash: computeCandidateLedgerHash(rows),
      certificateRootHash: 'sha256:' + 'f'.repeat(64),
    },
    findingsCore: { claims: [], assumptions: [], contradictions: [], questions: [], metrics: { totalFindings: 0, riskScore: 0, criticalCount: 0 } },
    candidateLedger: rows,
    verification: { signature: { algorithm: CERTIFICATE_ALGORITHM, publicKeyId: 'k', signatureB64: 's' } },
  };
}

describe('checkCoherence — documentHash binding (KNOWN-ANSWER lock, non-circular)', () => {
  // sha256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
  // — a published constant, NOT produced by checkCoherence. The fixture below sets the cert's
  // documentHash to this; if checkCoherence didn't hash the bytes, the negative test couldn't fail.
  const HELLO = enc('hello');
  const HELLO_SHA = 'sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

  function helloCert(): AnalysisCertificateV3 {
    const c = makeV3('hello', []);
    c.document.documentHash = HELLO_SHA; // independently-known value
    return c;
  }

  it('the known sha256("hello") equals the impl-independent docHashOf (sanity)', () => {
    expect(docHashOf(HELLO)).toBe(HELLO_SHA);
  });

  it('coherent when the bytes hash to the certified documentHash', () => {
    expect(checkCoherence(HELLO, helloCert()).coherent).toBe(true);
  });

  it('FAILS when the supplied bytes do not hash to the certified documentHash', () => {
    const result = checkCoherence(enc('hellp'), helloCert()); // 1 byte off
    expect(result.coherent).toBe(false);
    // 'hellp' is also 5 bytes, so byteSize passes and the documentHash check is what fires.
    expect(result.error).toMatch(/documentHash/i);
  });
});

describe('checkCoherence — byteSize binding (multibyte-safe)', () => {
  it('uses BYTE length, not string length: a non-ASCII doc is coherent', () => {
    // "café — €5" has multibyte chars: byteSize (bytes) > string .length (code units).
    const text = 'café — €5 revenue claim';
    const cert = makeV3(text, []);
    expect(enc(text).length).toBeGreaterThan(text.length); // sanity: bytes ≠ code units
    expect(checkCoherence(enc(text), cert).coherent).toBe(true);
  });

  it('FAILS when byteSize is the string length instead of the byte length (the classic bug)', () => {
    const text = 'café — €5 revenue claim';
    const cert = makeV3(text, []);
    cert.document.byteSize = text.length; // WRONG: code-unit count, not byte count
    const result = checkCoherence(enc(text), cert);
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/byteSize/i);
  });

  it('FAILS when the supplied document has a different byte length', () => {
    const cert = makeV3(DOC, [row('c1', QUOTE_A, DOC)]);
    const result = checkCoherence(enc(DOC + ' EXTRA'), cert);
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/byteSize/i);
  });
});

describe('checkCoherence — canonicalTextHash + evidence spans', () => {
  it('is coherent when doc + every span match', () => {
    const cert = makeV3(DOC, [row('c1', QUOTE_A, DOC), { ...row('c2', QUOTE_B, DOC), step_id: 'P3', accepted_finding_id: 'A-001' }]);
    expect(checkCoherence(enc(DOC), cert).coherent).toBe(true);
  });

  it('FAILS canonicalTextHash when text differs but byteSize+documentHash were (impossibly) forced to match', () => {
    // Force a canonicalTextHash-only mismatch: keep byteSize + documentHash consistent with the
    // SUPPLIED bytes, but certify a different canonicalTextHash.
    const cert = makeV3(DOC, [row('c1', QUOTE_A, DOC)]);
    cert.document.canonicalTextHash = contentHash('completely different text');
    const result = checkCoherence(enc(DOC), cert);
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/canonicalTextHash/i);
  });

  it('FAILS when a row evidence hash does not match its span slice', () => {
    const bad = { ...row('c1', QUOTE_A, DOC), evidence_quote_hash: contentHash('not the real quote') };
    const cert = makeV3(DOC, [bad]);
    const result = checkCoherence(enc(DOC), cert);
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/evidence span mismatch/i);
  });

  it('FAILS when a span is out of document bounds', () => {
    const oob = { ...row('c1', QUOTE_A, DOC), resolved_span: { start: 0, end: DOC.length + 100 } };
    const cert = makeV3(DOC, [oob]);
    const result = checkCoherence(enc(DOC), cert);
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/out of bounds/i);
  });

  it('skips rows without a resolved span or evidence hash (rejected candidates)', () => {
    const rejected = { ...row('c1', QUOTE_A, DOC), contract_status: 'rejected_unanchored', resolved_span: null, evidence_quote_hash: null };
    const cert = makeV3(DOC, [rejected]);
    expect(checkCoherence(enc(DOC), cert).coherent).toBe(true);
  });
});

describe('checkCoherence — repaired rows (slice hash only)', () => {
  // A repaired row's quote (raw_candidate_json.evidenceQuote) did not match the document
  // verbatim; the issuer's pipeline picked a replacement span. This verifier checks the
  // span like any other anchored row and does NOT check how the span was chosen. These
  // tests pin that documented limit (docs/certificates.md).
  const text = 'Revenue will triple within two years. Unrelated material.';
  const repaired = row('c1', 'Revenue will triple within two years.', text, {
    raw_candidate_json: {
      localId: 'c1',
      canonicalStatement: 'Revenue will triple within two years.',
      evidenceQuote: 'Revenue triples within two years',
    },
    repair_attempted: true,
    repair_succeeded: true,
  });

  it('accepts a repaired row whose span slices to its quote hash, whatever span was chosen', () => {
    expect(checkCoherence(enc(text), makeV3(text, [repaired])).coherent).toBe(true);
    const start = text.indexOf('Unrelated');
    const otherSpan = {
      ...repaired,
      resolved_span: { start, end: text.length },
      evidence_quote_hash: contentHash(text.slice(start)),
    };
    expect(checkCoherence(enc(text), makeV3(text, [otherSpan])).coherent).toBe(true);
  });

  it('still rejects a repaired row whose span does not slice to its quote hash', () => {
    const start = text.indexOf('Unrelated');
    const wrong = { ...repaired, resolved_span: { start, end: text.length } };
    const result = checkCoherence(enc(text), makeV3(text, [wrong]));
    expect(result.coherent).toBe(false);
    expect(result.error).toMatch(/evidence span mismatch/i);
  });
});
