/**
 * Candidate-ledger hash.
 *
 * An analysis.cert.v3 certificate embeds the candidate ledger (every candidate finding
 * the issuer's pipeline considered, accepted or rejected) and binds its hash,
 * `candidateLedgerHash`, into the signed root. The root binds the hash STRING, not the
 * rows, so the verifier recomputes the hash from the embedded rows: an edited embed is
 * caught even though the root and signature still verify. The issuer computes the hash
 * with the same recipe; `src/__tests__/candidate-ledger-parity.test.ts` locks it to
 * known answers.
 *
 * Recipe: project ONLY the 15 stable fields (dropping id/created_at/analysis_id and any
 * other field), sort by (step_id, ordinal_in_step) using CODE-UNIT comparison (never
 * locale), then `contentHash(stableJSONStringify(rows))`.
 */

import { contentHash, stableJSONStringify } from './hash.js';

/** The 15-field projection (snake_case). */
export interface CandidateLedgerRow {
  step_id: string;
  ordinal_in_step: number;
  local_id: string;
  raw_candidate_json: Record<string, unknown>;
  contract_status: string;
  rejection_reason: string | null;
  taxonomy_code: string | null;
  evidence_quote_hash: string | null;
  resolved_span: { start: number; end: number } | null;
  accepted_finding_id: string | null;
  repair_attempted: boolean;
  repair_succeeded: boolean;
  contract_version: string;
  compiler_version: string;
  normalizer_version: string;
}

/**
 * The 15 fields the hash covers, for reporting which row fields the signature covers.
 * `src/__tests__/coverage.test.ts` checks this list against the hash itself: changing any
 * listed field changes the hash, and adding any other field does not.
 */
export const LEDGER_HASHED_FIELDS: readonly string[] = [
  'step_id',
  'ordinal_in_step',
  'local_id',
  'raw_candidate_json',
  'contract_status',
  'rejection_reason',
  'taxonomy_code',
  'evidence_quote_hash',
  'resolved_span',
  'accepted_finding_id',
  'repair_attempted',
  'repair_succeeded',
  'contract_version',
  'compiler_version',
  'normalizer_version',
];

/** Pick EXACTLY the 15 fields, dropping id/created_at/analysis_id and any extra. */
function projectLedgerRow(row: CandidateLedgerRow): CandidateLedgerRow {
  return {
    step_id: row.step_id,
    ordinal_in_step: row.ordinal_in_step,
    local_id: row.local_id,
    raw_candidate_json: row.raw_candidate_json,
    contract_status: row.contract_status,
    rejection_reason: row.rejection_reason,
    taxonomy_code: row.taxonomy_code,
    evidence_quote_hash: row.evidence_quote_hash,
    resolved_span: row.resolved_span,
    accepted_finding_id: row.accepted_finding_id,
    repair_attempted: row.repair_attempted,
    repair_succeeded: row.repair_succeeded,
    contract_version: row.contract_version,
    compiler_version: row.compiler_version,
    normalizer_version: row.normalizer_version,
  };
}

/**
 * Total order over the ledger: step_id (CODE-UNIT, NOT localeCompare) then
 * ordinal_in_step. The issuer sorts with the same comparator.
 */
function compareRows(a: CandidateLedgerRow, b: CandidateLedgerRow): number {
  if (a.step_id !== b.step_id) return a.step_id < b.step_id ? -1 : 1;
  return a.ordinal_in_step - b.ordinal_in_step;
}

/**
 * Recompute the deterministic candidate-ledger hash. Independent of input array
 * order; excludes id/created_at/analysis_id; stable under duplicate local_id.
 *
 * @returns `sha256:<64-hex>`
 */
export function computeCandidateLedgerHash(rows: ReadonlyArray<CandidateLedgerRow>): string {
  const projected = rows.map(projectLedgerRow);
  projected.sort(compareRows);
  return contentHash(stableJSONStringify(projected));
}
