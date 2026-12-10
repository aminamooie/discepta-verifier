/**
 * Candidate-ledger hash parity contract (known-answer test).
 *
 * The verifier carries its OWN canonical JSON (`stableJSONStringify` in src/lib/hash.ts,
 * a hand-rolled string builder), a different implementation from the issuer's
 * `JSON.stringify` over recursively key-sorted values. The candidate-ledger hash feeds the
 * analysis.cert.v3 root, so the two must agree byte for byte, or a certificate the issuer
 * signs would fail verification here.
 *
 * This pins `computeCandidateLedgerHash` for two hardcoded fixtures to hardcoded expected
 * hashes. The fixtures and expected values are the ones the issuer's own ledger test
 * asserts, so if either canonical JSON drifts, one side's test fails.
 *
 * If the ledger-hash recipe ever changes on purpose, update both implementations and
 * recompute the expected values in both tests.
 */

import { describe, it, expect } from 'vitest';
import { computeCandidateLedgerHash, type CandidateLedgerRow } from '../lib/candidate-ledger.js';
import { contentHash } from '../lib/hash.js';

// sha256 of the rich fixture's unanchored quote, as a literal (computed independently with
// node:crypto). The issuer's fixture builds this value with its own contentHash.
const UNANCHORED_QUOTE = 'quote that does not anchor anywhere';
const UNANCHORED_QUOTE_HASH =
  'sha256:064515aae57fbdfca6d62e8652b23b99a103861f00a0bd1214c7896284fc25c7';

// ── Fixtures: identical to the issuer's minimal and rich ledger fixtures ──────

const GOLDEN_ROWS: CandidateLedgerRow[] = [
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

const RICH_GOLDEN_ROWS: CandidateLedgerRow[] = [
  {
    step_id: 'P2',
    ordinal_in_step: 0,
    local_id: 'x1',
    raw_candidate_json: {
      localId: 'x1',
      type: 'contradiction',
      taxonomyCode: 'INTERNAL_INCONSISTENCY',
      canonicalStatement: 'Plan promises both expansion and cost discipline.',
      evidenceQuote: 'expansion and strict cost discipline',
      severityInputs: { impact: 'high', supportLevel: 'partial', centrality: 'core' },
      confidence: 'high',
      linksTo: ['c1', 'c2'],
    },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'INTERNAL_INCONSISTENCY',
    evidence_quote_hash: 'sha256:' + 'b'.repeat(64),
    resolved_span: { start: 40, end: 75 },
    accepted_finding_id: 'X-001',
    repair_attempted: false,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  },
  {
    step_id: 'P1',
    ordinal_in_step: 1,
    local_id: 'c2',
    raw_candidate_json: {
      localId: 'c2',
      type: 'claim',
      taxonomyCode: 'UNSUPPORTED_ASSERTION',
      canonicalStatement: 'Competitors cannot replicate the moat.',
      evidenceQuote: 'paraphrase that was repaired',
      severityInputs: { impact: 'moderate', supportLevel: 'weak', centrality: 'supporting' },
      confidence: 'medium',
      linksTo: [],
    },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'UNSUPPORTED_ASSERTION',
    evidence_quote_hash: 'sha256:' + 'c'.repeat(64),
    resolved_span: { start: 100, end: 130 },
    accepted_finding_id: 'C-002',
    repair_attempted: true,
    repair_succeeded: true,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  },
  {
    step_id: 'P1',
    ordinal_in_step: 0,
    local_id: 'c1',
    raw_candidate_json: {
      localId: 'c1',
      type: 'claim',
      taxonomyCode: 'EVIDENCE_GAP',
      canonicalStatement: 'No evidence for the churn assumption.',
      evidenceQuote: UNANCHORED_QUOTE,
      severityInputs: { impact: 'severe', supportLevel: 'none', centrality: 'core' },
      confidence: 'low',
      linksTo: [],
    },
    contract_status: 'rejected_unanchored',
    rejection_reason: 'repair_failed',
    taxonomy_code: 'EVIDENCE_GAP',
    evidence_quote_hash: UNANCHORED_QUOTE_HASH,
    resolved_span: null,
    accepted_finding_id: null,
    repair_attempted: true,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  },
];

// Expected values, the same ones the issuer's ledger test pins.
const MINIMAL_GOLDEN = 'sha256:4ac5c985f1198de80dcab57b804a2331440cfa2c07333deb851cd3392a0b1dcf';
const RICH_GOLDEN = 'sha256:273bc424fa434ac54b73228ba5142149ef856c9f61bb7df98a77f43f6d715e91';

describe('candidate-ledger hash parity (known answers)', () => {
  it('contentHash of the unanchored quote matches its literal (the issuer computes it the same way)', () => {
    expect(contentHash(UNANCHORED_QUOTE)).toBe(UNANCHORED_QUOTE_HASH);
  });

  it('reproduces the MINIMAL ledger golden', () => {
    expect(computeCandidateLedgerHash(GOLDEN_ROWS)).toBe(MINIMAL_GOLDEN);
  });

  it('reproduces the RICH ledger golden (nested JSON, repaired/unanchored, out-of-order)', () => {
    expect(computeCandidateLedgerHash(RICH_GOLDEN_ROWS)).toBe(RICH_GOLDEN);
  });

  it('hash is independent of input order (sorts by step_id, ordinal_in_step)', () => {
    const shuffled = [RICH_GOLDEN_ROWS[2], RICH_GOLDEN_ROWS[0], RICH_GOLDEN_ROWS[1]];
    expect(computeCandidateLedgerHash(shuffled)).toBe(RICH_GOLDEN);
  });

  it('projection excludes id / created_at / analysis_id', () => {
    const withDbFields = GOLDEN_ROWS.map(
      (r) => ({ ...r, id: 'uuid', created_at: 't', analysis_id: 'a1' }) as unknown as CandidateLedgerRow
    );
    expect(computeCandidateLedgerHash(withDbFields)).toBe(MINIMAL_GOLDEN);
  });
});
