/**
 * Certificate Diff Utilities for CLI
 *
 * Compare two analysis certificates as written. Nothing here checks a signature or
 * recomputes a hash: run `verify` on both certificates first. Every statement the result
 * supports is about what was compared: the stored hashes and versions, the finding counts
 * (all four kinds), and each finding's content, matched by ID.
 */

import { stableJSONStringify } from './hash.js';
import type { CertificateFinding, CertificateFindingsCore } from './schema.js';

// ============================================================================
// Types
// ============================================================================

/** Drift type classification. */
export enum DriftType {
  /** The stored core hashes and document hashes are the same. */
  None = 'none',
  /** The stored core hash or document hash differs. */
  Structural = 'structural',
}

/** The parts of a certificate `diff` compares. Every version has them. */
export interface DiffableCertificate {
  document: { documentHash: string };
  lineage: { engineVersion: string; promptSetVersion: string };
  hashes: { coreHash: string };
  findingsCore: CertificateFindingsCore;
}

export interface FindingCounts {
  claims: number;
  assumptions: number;
  contradictions: number;
  questions: number;
}

const KINDS = ['claims', 'assumptions', 'contradictions', 'questions'] as const;
type FindingKind = (typeof KINDS)[number];

export interface FindingChanges {
  added: string[];
  removed: string[];
  /** IDs in both certificates whose findings differ in any field. */
  changed: string[];
}

/** Result of comparing two certificates. */
export interface CertificateDiff {
  driftType: DriftType;
  /** The stored core hash or document hash differs. */
  structuralDrift: boolean;
  details: {
    /** The stored core hashes differ. */
    coreHashChanged: boolean;
    /** The stored document hashes differ. */
    documentChanged: boolean;
    /** The number of claims, assumptions, contradictions or questions differs. */
    findingsCountChanged: boolean;
    /** findingsCore differs in any way: a finding added, removed or changed, or the metrics. */
    findingsContentChanged: boolean;
    engineVersionChanged: boolean;
    promptVersionChanged: boolean;
  };
  counts: { from: FindingCounts; to: FindingCounts };
  /**
   * The findings and the stored core hashes disagree: the findings differ while the core
   * hashes are the same, or the findings and versions are the same while the core hashes
   * differ. A core hash commits to the findings, so at least one file fails `verify`.
   */
  findingsDisagreeWithHashes: boolean;
  /** Finding by finding, matched by ID (with --verbose). */
  findingsDiff?: Record<FindingKind, FindingChanges>;
}

// ============================================================================
// Core Function
// ============================================================================

function counts(findings: CertificateFindingsCore): FindingCounts {
  return {
    claims: findings.claims.length,
    assumptions: findings.assumptions.length,
    contradictions: findings.contradictions.length,
    questions: findings.questions.length,
  };
}

/** Each ID's findings as canonical JSON, so equal content compares equal whatever its key order. */
function byId(findings: CertificateFinding[]): Map<string, string> {
  const grouped = new Map<string, string[]>();
  for (const finding of findings) {
    const list = grouped.get(finding.id) ?? [];
    list.push(stableJSONStringify(finding));
    grouped.set(finding.id, list);
  }
  return new Map([...grouped].map(([id, list]) => [id, JSON.stringify(list.sort())]));
}

function changes(from: CertificateFinding[], to: CertificateFinding[]): FindingChanges {
  const a = byId(from);
  const b = byId(to);
  return {
    added: [...b.keys()].filter((id) => !a.has(id)),
    removed: [...a.keys()].filter((id) => !b.has(id)),
    changed: [...a.keys()].filter((id) => b.has(id) && a.get(id) !== b.get(id)),
  };
}

/**
 * Compare two analysis certificates for drift.
 *
 * @param from - Original certificate
 * @param to - New certificate to compare
 * @param verbose - Include the finding-by-finding changes
 */
export function diffCertificates(
  from: DiffableCertificate,
  to: DiffableCertificate,
  verbose = false
): CertificateDiff {
  const fromCounts = counts(from.findingsCore);
  const toCounts = counts(to.findingsCore);
  const findingsEqual = stableJSONStringify(from.findingsCore) === stableJSONStringify(to.findingsCore);
  const details = {
    coreHashChanged: from.hashes.coreHash !== to.hashes.coreHash,
    documentChanged: from.document.documentHash !== to.document.documentHash,
    findingsCountChanged: KINDS.some((kind) => fromCounts[kind] !== toCounts[kind]),
    findingsContentChanged: !findingsEqual,
    engineVersionChanged: from.lineage.engineVersion !== to.lineage.engineVersion,
    promptVersionChanged: from.lineage.promptSetVersion !== to.lineage.promptSetVersion,
  };
  const versionsEqual = !details.engineVersionChanged && !details.promptVersionChanged;
  const structuralDrift = details.coreHashChanged || details.documentChanged;

  const result: CertificateDiff = {
    driftType: structuralDrift ? DriftType.Structural : DriftType.None,
    structuralDrift,
    details,
    counts: { from: fromCounts, to: toCounts },
    findingsDisagreeWithHashes:
      (!findingsEqual && !details.coreHashChanged) || (findingsEqual && versionsEqual && details.coreHashChanged),
  };

  if (verbose) {
    result.findingsDiff = {
      claims: changes(from.findingsCore.claims, to.findingsCore.claims),
      assumptions: changes(from.findingsCore.assumptions, to.findingsCore.assumptions),
      contradictions: changes(from.findingsCore.contradictions, to.findingsCore.contradictions),
      questions: changes(from.findingsCore.questions, to.findingsCore.questions),
    };
  }

  return result;
}
