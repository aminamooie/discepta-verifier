/**
 * Certificate Diff Utilities for CLI
 *
 * Compare two analysis certificates for drift detection.
 */

import type { AnalysisCertificate } from './schema.js';

// ============================================================================
// Types
// ============================================================================

/**
 * Drift type classification
 */
export enum DriftType {
  /** No drift detected - certificates are equivalent */
  None = 'none',
  /** Narrative drift - only phrasing changed, not structural findings */
  Narrative = 'narrative',
  /** Structural drift - core findings have changed */
  Structural = 'structural',
}

/**
 * Result of comparing two certificates
 */
export interface CertificateDiff {
  /** High-level drift type classification */
  driftType: DriftType;
  /** True if structural findings changed (coreHash or document changed) */
  structuralDrift: boolean;
  /** True if only narrative/counts changed (no structural drift) */
  narrativeDrift: boolean;
  /** Detailed breakdown of what changed */
  details: {
    /** Core hash values differ */
    coreHashChanged: boolean;
    /** Findings counts differ */
    findingsCountChanged: boolean;
    /** Engine version differs */
    engineVersionChanged: boolean;
    /** Prompt version differs */
    promptVersionChanged: boolean;
    /** Document hash differs */
    documentChanged: boolean;
  };
  /** Findings-level diff for verbose output */
  findingsDiff?: {
    addedClaims: string[];
    removedClaims: string[];
    addedAssumptions: string[];
    removedAssumptions: string[];
    addedContradictions: string[];
    removedContradictions: string[];
    addedQuestions: string[];
    removedQuestions: string[];
  };
}

// ============================================================================
// Core Function
// ============================================================================

/**
 * Compare two analysis certificates for drift.
 *
 * Drift Classification:
 * - Structural: coreHash or documentHash changed (findings or document changed)
 * - Narrative: Findings counts changed but no structural change
 * - None: No meaningful drift detected
 *
 * @param from - Original certificate
 * @param to - New certificate to compare
 * @param verbose - Include finding-level diff details
 * @returns Diff result with drift type and details
 */
export function diffCertificates(
  from: AnalysisCertificate,
  to: AnalysisCertificate,
  verbose = false
): CertificateDiff {
  // Compute all details
  const details = {
    coreHashChanged: from.hashes.coreHash !== to.hashes.coreHash,
    findingsCountChanged:
      from.findingsCore.claims.length !== to.findingsCore.claims.length ||
      from.findingsCore.assumptions.length !== to.findingsCore.assumptions.length ||
      from.findingsCore.contradictions.length !== to.findingsCore.contradictions.length,
    engineVersionChanged: from.lineage.engineVersion !== to.lineage.engineVersion,
    promptVersionChanged: from.lineage.promptSetVersion !== to.lineage.promptSetVersion,
    documentChanged: from.document.documentHash !== to.document.documentHash,
  };

  // Structural drift if core hash or document changed
  const structuralDrift = details.coreHashChanged || details.documentChanged;

  // Narrative drift only if no structural drift but counts changed
  const narrativeDrift = !structuralDrift && details.findingsCountChanged;

  // Determine drift type
  let driftType: DriftType;
  if (structuralDrift) {
    driftType = DriftType.Structural;
  } else if (narrativeDrift) {
    driftType = DriftType.Narrative;
  } else {
    driftType = DriftType.None;
  }

  const result: CertificateDiff = {
    driftType,
    structuralDrift,
    narrativeDrift,
    details,
  };

  // Add findings-level diff if verbose
  if (verbose) {
    result.findingsDiff = computeFindingsDiff(from, to);
  }

  return result;
}

/**
 * Compute detailed findings-level diff
 */
function computeFindingsDiff(
  from: AnalysisCertificate,
  to: AnalysisCertificate
): CertificateDiff['findingsDiff'] {
  const fromClaimIds = new Set(from.findingsCore.claims.map((c) => c.id));
  const toClaimIds = new Set(to.findingsCore.claims.map((c) => c.id));

  const fromAssumptionIds = new Set(from.findingsCore.assumptions.map((a) => a.id));
  const toAssumptionIds = new Set(to.findingsCore.assumptions.map((a) => a.id));

  const fromContradictionIds = new Set(from.findingsCore.contradictions.map((x) => x.id));
  const toContradictionIds = new Set(to.findingsCore.contradictions.map((x) => x.id));

  const fromQuestionIds = new Set(from.findingsCore.questions.map((q) => q.id));
  const toQuestionIds = new Set(to.findingsCore.questions.map((q) => q.id));

  return {
    addedClaims: [...toClaimIds].filter((id) => !fromClaimIds.has(id)),
    removedClaims: [...fromClaimIds].filter((id) => !toClaimIds.has(id)),
    addedAssumptions: [...toAssumptionIds].filter((id) => !fromAssumptionIds.has(id)),
    removedAssumptions: [...fromAssumptionIds].filter((id) => !toAssumptionIds.has(id)),
    addedContradictions: [...toContradictionIds].filter((id) => !fromContradictionIds.has(id)),
    removedContradictions: [...fromContradictionIds].filter((id) => !toContradictionIds.has(id)),
    addedQuestions: [...toQuestionIds].filter((id) => !fromQuestionIds.has(id)),
    removedQuestions: [...fromQuestionIds].filter((id) => !toQuestionIds.has(id)),
  };
}
