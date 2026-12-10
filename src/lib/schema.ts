/**
 * Certificate Schema and Validation for CLI
 *
 * Validates the structure of Discepta analysis certificates.
 * Includes finding ID validation.
 */

import { sha256Hex } from './hash.js';

// ============================================================================
// Constants
// ============================================================================

export const CERTIFICATE_SCHEMA_VERSION = 'analysis.cert.v1' as const;
export const CERTIFICATE_SCHEMA_VERSION_V2 = 'analysis.cert.v2' as const;
export const CERTIFICATE_SCHEMA_VERSION_V3 = 'analysis.cert.v3' as const;
export const CERTIFICATE_ALGORITHM = 'eddsa_ed25519' as const;

/**
 * Valid certificate schema versions (any the verifier may receive).
 */
export type CertificateSchemaVersion =
  | typeof CERTIFICATE_SCHEMA_VERSION
  | typeof CERTIFICATE_SCHEMA_VERSION_V2
  | typeof CERTIFICATE_SCHEMA_VERSION_V3;

/** Legacy (v1/v2) versions — the legacy AnalysisCertificate is pinned to these. */
export type LegacyCertificateSchemaVersion =
  | typeof CERTIFICATE_SCHEMA_VERSION
  | typeof CERTIFICATE_SCHEMA_VERSION_V2;

/** v3 claim levels: what the certificate claims (see docs/certificates.md). */
export const CLAIM_LEVEL_REVIEW_RECORD = 'review_record' as const;
export const CLAIM_LEVEL_PIPELINE_REPRODUCIBLE = 'pipeline_reproducible' as const;
export type ClaimLevel =
  | typeof CLAIM_LEVEL_REVIEW_RECORD
  | typeof CLAIM_LEVEL_PIPELINE_REPRODUCIBLE;

// Hash pattern for validation
const HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

// Finding ID patterns: C-001, A-001, X-001, Q-001
const FINDING_ID_REGEX = /^[CAXQ]-\d{3}$/;

// ============================================================================
// Types
// ============================================================================

/**
 * Finding severity levels
 */
export type CertificateSeverity = 'low' | 'medium' | 'high' | 'critical';

/**
 * Individual finding in a certificate
 */
export interface CertificateFinding {
  id: string;
  type: string;
  title: string;
  description?: string;
  severity?: CertificateSeverity;
  confidence?: number;
  evidence?: string[];
  // Optional taxonomy code on v3 findings. Like every field in findingsCore, it is
  // covered by the findingsDataHash recompute.
  taxonomyCode?: string;
}

/**
 * FindingsCore structure included in certificate
 */
export interface CertificateFindingsCore {
  claims: CertificateFinding[];
  assumptions: CertificateFinding[];
  contradictions: CertificateFinding[];
  questions: CertificateFinding[];
  metrics: {
    totalFindings: number;
    riskScore: number;
    criticalCount: number;
  };
}

/**
 * Document information in certificate
 */
export interface CertificateDocument {
  documentId: string;
  filename: string;
  documentHash: string;
  byteSize: number;
  contentType?: string;
  ingestedAt: string;
}

/**
 * Source lineage for PRE_MORTEM certificates (v2 only).
 *
 * Links the PRE_MORTEM analysis to its source RED_TEAM analysis.
 */
export interface SourceLineage {
  /** ID of the source RED_TEAM analysis */
  sourceAnalysisId: string;
  /** Core hash of source analysis for cryptographic verification */
  sourceCoreHash: string;
}

/**
 * Complete analysis certificate structure
 *
 * Supports two schema versions:
 * - v1: Original 5-component root hash (RED_TEAM, ANALOGIST)
 * - v2: Extended 7-component root hash with sourceLineage (PRE_MORTEM)
 */
export interface AnalysisCertificate {
  // Narrowed to v1/v2: a v3 cert must not type-fit the legacy shape.
  schemaVersion: LegacyCertificateSchemaVersion;
  issuedAt: string;
  analysisId: string;
  document: CertificateDocument;
  lineage: {
    engineVersion: string;
    promptSetVersion: string;
    promptSetHash: string;
    coreSchemaVersion: string;
    manifestHash?: string;
    /** Source lineage for PRE_MORTEM certificates (v2 only) */
    sourceLineage?: SourceLineage;
  };
  hashes: {
    coreHash: string;
    findingsDataHash: string;
    certificateRootHash: string;
  };
  findingsCore: CertificateFindingsCore;
  verification: {
    signature: {
      algorithm: typeof CERTIFICATE_ALGORITHM;
      publicKeyId: string;
      signatureB64: string;
    };
  };
}

/**
 * One embedded candidate-ledger row: the 15 fields the ledger hash covers
 * (see candidate-ledger.ts).
 */
export interface CertificateCandidateLedgerRow {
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
 * analysis.cert.v3 — binds the document (documentHash/byteSize/canonicalTextHash), the
 * candidate ledger (candidateLedgerHash + embed), promptSetHash, and claimLevel into the
 * signed root.
 */
export interface AnalysisCertificateV3 {
  schemaVersion: typeof CERTIFICATE_SCHEMA_VERSION_V3;
  claimLevel: ClaimLevel;
  issuedAt: string;
  analysisId: string;
  document: CertificateDocument & { canonicalTextHash: string; textExtractorVersion: string };
  lineage: {
    engineVersion: string;
    promptSetVersion: string;
    promptSetHash: string;
    contractVersion: string;
    compilerVersion: string;
    normalizerVersion: string;
    coreSchemaVersion: string;
    manifestHash?: string;
    sourceLineage?: SourceLineage;
  };
  hashes: {
    coreHash: string;
    findingsDataHash: string;
    candidateLedgerHash: string;
    candidateLedgerFileHash?: string;
    candidateLedgerByteSize?: number;
    reproducibilityProfileHash?: string;
    reviewerAttestationHash?: string;
    certificateRootHash: string;
  };
  findingsCore: CertificateFindingsCore;
  candidateLedger: CertificateCandidateLedgerRow[];
  verification: {
    signature: {
      algorithm: typeof CERTIFICATE_ALGORITHM;
      publicKeyId: string;
      signatureB64: string;
    };
  };
}

/** Any certificate the verifier may receive — legacy (v1/v2) or v3. */
export type AnyAnalysisCertificate = AnalysisCertificate | AnalysisCertificateV3;

// ============================================================================
// Validation
// ============================================================================

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Validate certificate structure without cryptographic verification.
 *
 * Checks:
 * - Required fields present
 * - Schema version is correct
 * - Hash formats are valid (sha256:hex64)
 * - Finding IDs are in correct format (C-001, A-001, etc.)
 */
export function validateCertificateStructure(cert: unknown): ValidationResult {
  const errors: string[] = [];

  // Check input is an object
  if (cert === null || typeof cert !== 'object') {
    return { valid: false, errors: ['certificate must be an object'] };
  }

  const c = cert as Record<string, unknown>;

  // v3 has a distinct shape — delegate so the v1/v2 path below is unaffected by it.
  if (c.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3) {
    return validateCertificateV3Structure(c);
  }

  // Required top-level fields
  const requiredFields = [
    'schemaVersion',
    'issuedAt',
    'analysisId',
    'document',
    'lineage',
    'hashes',
    'findingsCore',
    'verification',
  ];

  for (const field of requiredFields) {
    if (c[field] === undefined || c[field] === null) {
      errors.push(`${field} is required`);
    }
  }

  // If missing critical fields, return early
  if (errors.length > 0) {
    return { valid: false, errors };
  }

  // Validate schemaVersion. v3 is handled by validateCertificateV3Structure above; this
  // path is v1/v2 only.
  const validSchemaVersions: CertificateSchemaVersion[] = [
    CERTIFICATE_SCHEMA_VERSION,
    CERTIFICATE_SCHEMA_VERSION_V2,
  ];
  if (!validSchemaVersions.includes(c.schemaVersion as CertificateSchemaVersion)) {
    errors.push(
      `schemaVersion must be one of [${validSchemaVersions.join(', ')}], got '${c.schemaVersion}'`
    );
  }

  // V2 certificates must have sourceLineage in lineage
  if (c.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V2) {
    const lineageForV2 = c.lineage as Record<string, unknown>;
    if (lineageForV2) {
      const sourceLineage = lineageForV2.sourceLineage as Record<string, unknown>;
      if (!sourceLineage) {
        errors.push('lineage.sourceLineage is required for v2 certificates');
      } else {
        if (typeof sourceLineage.sourceAnalysisId !== 'string') {
          errors.push('lineage.sourceLineage.sourceAnalysisId is required');
        }
        validateHashField(sourceLineage, 'sourceCoreHash', errors);
      }
    }
  }

  // Validate hashes
  const hashes = c.hashes as Record<string, unknown>;
  if (hashes) {
    validateHashField(hashes, 'coreHash', errors);
    validateHashField(hashes, 'findingsDataHash', errors);
    validateHashField(hashes, 'certificateRootHash', errors);
  }

  // Validate document hash
  const document = c.document as Record<string, unknown>;
  if (document) {
    validateHashField(document, 'documentHash', errors);
  }

  // Validate lineage hashes
  const lineage = c.lineage as Record<string, unknown>;
  if (lineage) {
    validateHashField(lineage, 'promptSetHash', errors);
    if (lineage.manifestHash !== undefined) {
      validateHashField(lineage, 'manifestHash', errors);
    }
  }

  // Validate findingsCore and finding IDs
  const findingsCore = c.findingsCore as Record<string, unknown>;
  if (findingsCore) {
    validateFindingsCore(findingsCore, errors);
  }

  // Validate verification structure
  const verification = c.verification as Record<string, unknown>;
  if (verification) {
    const signature = verification.signature as Record<string, unknown>;
    if (!signature) {
      errors.push('verification.signature is required');
    } else {
      if (signature.algorithm !== CERTIFICATE_ALGORITHM) {
        errors.push(
          `verification.signature.algorithm must be '${CERTIFICATE_ALGORITHM}'`
        );
      }
      if (!signature.publicKeyId) {
        errors.push('verification.signature.publicKeyId is required');
      }
      if (!signature.signatureB64) {
        errors.push('verification.signature.signatureB64 is required');
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate a hash field has correct format
 */
function validateHashField(
  obj: Record<string, unknown>,
  field: string,
  errors: string[]
): void {
  const value = obj[field];
  if (typeof value !== 'string' || !HASH_PATTERN.test(value)) {
    errors.push(`${field} must be in format 'sha256:<64 hex chars>'`);
  }
}

/**
 * Validate FindingsCore structure and finding IDs
 */
function validateFindingsCore(
  findingsCore: Record<string, unknown>,
  errors: string[]
): void {
  const findingArrays = ['claims', 'assumptions', 'contradictions', 'questions'];

  for (const arrayName of findingArrays) {
    const arr = findingsCore[arrayName];
    if (!Array.isArray(arr)) {
      errors.push(`findingsCore.${arrayName} must be an array`);
      continue;
    }

    // Validate each finding has a valid ID
    for (const finding of arr) {
      if (typeof finding !== 'object' || finding === null) {
        errors.push(`findingsCore.${arrayName} contains invalid finding`);
        continue;
      }

      const f = finding as Record<string, unknown>;
      if (typeof f.id !== 'string' || !FINDING_ID_REGEX.test(f.id)) {
        errors.push(
          `Invalid finding ID '${f.id}' in findingsCore.${arrayName} (expected format: C-001, A-001, X-001, Q-001)`
        );
      }
    }
  }

  // Validate metrics
  const metrics = findingsCore.metrics;
  if (!metrics || typeof metrics !== 'object') {
    errors.push('findingsCore.metrics is required');
  }
}

/**
 * Validate an analysis.cert.v3 certificate structure: the claimLevel enum, the
 * canonical-text document binding, the hash trio + bound root, the
 * contract/compiler/normalizer/engine/promptSet lineage, the candidate-ledger row shape,
 * and the signature block.
 */
function validateCertificateV3Structure(c: Record<string, unknown>): ValidationResult {
  const errors: string[] = [];

  const requiredFields = [
    'schemaVersion',
    'claimLevel',
    'issuedAt',
    'analysisId',
    'document',
    'lineage',
    'hashes',
    'findingsCore',
    'candidateLedger',
    'verification',
  ];
  for (const field of requiredFields) {
    if (c[field] === undefined || c[field] === null) errors.push(`${field} is required`);
  }
  if (errors.length > 0) return { valid: false, errors };

  const validClaimLevels = [CLAIM_LEVEL_REVIEW_RECORD, CLAIM_LEVEL_PIPELINE_REPRODUCIBLE];
  if (!validClaimLevels.includes(c.claimLevel as ClaimLevel)) {
    errors.push(`claimLevel must be one of [${validClaimLevels.join(', ')}], got '${c.claimLevel}'`);
  }

  const document = c.document as Record<string, unknown>;
  if (document) {
    validateHashField(document, 'documentHash', errors);
    validateHashField(document, 'canonicalTextHash', errors);
    if (typeof document.textExtractorVersion !== 'string' || document.textExtractorVersion.length === 0) {
      errors.push('document.textExtractorVersion is required');
    }
  }

  const hashes = c.hashes as Record<string, unknown>;
  if (hashes) {
    validateHashField(hashes, 'coreHash', errors);
    validateHashField(hashes, 'findingsDataHash', errors);
    validateHashField(hashes, 'candidateLedgerHash', errors);
    validateHashField(hashes, 'certificateRootHash', errors);
    for (const opt of ['candidateLedgerFileHash', 'reproducibilityProfileHash', 'reviewerAttestationHash']) {
      if (hashes[opt] !== undefined && hashes[opt] !== null) validateHashField(hashes, opt, errors);
    }
  }

  const lineage = c.lineage as Record<string, unknown>;
  if (lineage) {
    validateHashField(lineage, 'promptSetHash', errors);
    if (lineage.manifestHash !== undefined) validateHashField(lineage, 'manifestHash', errors);
    for (const v of [
      'engineVersion',
      'promptSetVersion',
      'contractVersion',
      'compilerVersion',
      'normalizerVersion',
      'coreSchemaVersion',
    ]) {
      if (typeof lineage[v] !== 'string' || (lineage[v] as string).length === 0) {
        errors.push(`lineage.${v} is required`);
      }
    }
  }

  const findingsCore = c.findingsCore as Record<string, unknown>;
  if (findingsCore) validateFindingsCore(findingsCore, errors);

  // candidateLedger must be an array of well-shaped rows — a malformed row would make the
  // verifier's computeCandidateLedgerHash throw, so reject it structurally here.
  if (!Array.isArray(c.candidateLedger)) {
    errors.push('candidateLedger must be an array');
  } else {
    validateCandidateLedgerRows(c.candidateLedger, errors);
  }

  const verification = c.verification as Record<string, unknown>;
  if (verification) {
    const signature = verification.signature as Record<string, unknown>;
    if (!signature) {
      errors.push('verification.signature is required');
    } else {
      if (signature.algorithm !== CERTIFICATE_ALGORITHM) {
        errors.push(`verification.signature.algorithm must be '${CERTIFICATE_ALGORITHM}'`);
      }
      if (!signature.publicKeyId) errors.push('verification.signature.publicKeyId is required');
      if (!signature.signatureB64) errors.push('verification.signature.signatureB64 is required');
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate each embedded candidate-ledger row has the 15-field shape (correct types).
 * Guards SHAPE only, so a malformed embed is rejected here instead of crashing the
 * verifier's hash recompute.
 */
function validateCandidateLedgerRows(rows: unknown[], errors: string[]): void {
  const STRING_FIELDS = [
    'step_id',
    'local_id',
    'contract_status',
    'contract_version',
    'compiler_version',
    'normalizer_version',
  ];
  const NULLABLE_STRING_FIELDS = [
    'rejection_reason',
    'taxonomy_code',
    'evidence_quote_hash',
    'accepted_finding_id',
  ];
  rows.forEach((row, i) => {
    if (row === null || typeof row !== 'object' || Array.isArray(row)) {
      errors.push(`candidateLedger[${i}] must be an object`);
      return;
    }
    const r = row as Record<string, unknown>;
    for (const f of STRING_FIELDS) {
      if (typeof r[f] !== 'string') errors.push(`candidateLedger[${i}].${f} must be a string`);
    }
    for (const f of NULLABLE_STRING_FIELDS) {
      if (r[f] !== null && typeof r[f] !== 'string') {
        errors.push(`candidateLedger[${i}].${f} must be a string or null`);
      }
    }
    if (typeof r.ordinal_in_step !== 'number') {
      errors.push(`candidateLedger[${i}].ordinal_in_step must be a number`);
    }
    if (r.raw_candidate_json === null || typeof r.raw_candidate_json !== 'object') {
      errors.push(`candidateLedger[${i}].raw_candidate_json must be an object`);
    }
    if (r.resolved_span !== null && typeof r.resolved_span !== 'object') {
      errors.push(`candidateLedger[${i}].resolved_span must be an object or null`);
    }
    if (typeof r.repair_attempted !== 'boolean') {
      errors.push(`candidateLedger[${i}].repair_attempted must be a boolean`);
    }
    if (typeof r.repair_succeeded !== 'boolean') {
      errors.push(`candidateLedger[${i}].repair_succeeded must be a boolean`);
    }
  });
}

// ============================================================================
// Root Hash Computation
// ============================================================================

/**
 * Reconstruct root hash from certificate (for verification).
 *
 * Dispatches to v1 or v2 reconstruction based on schemaVersion.
 *
 * @param cert - Certificate to reconstruct hash from
 * @returns SHA-256 hash prefixed with 'sha256:'
 */
export function reconstructRootHash(cert: AnyAnalysisCertificate): string {
  if (cert.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3) {
    return reconstructRootHashV3(cert);
  }
  if (cert.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V2) {
    return reconstructRootHashV2(cert);
  }
  return reconstructRootHashV1(cert);
}

/**
 * Coerce a v3 root-hash component to string: absent → '' ; number → String(n).
 * The issuer applies the same rule when it signs.
 */
function v3Component(value: string | number | null | undefined): string {
  return value === undefined || value === null ? '' : String(value);
}

/**
 * The ordered list of the 24 v3 root components. The issuer builds the same list when
 * it signs; `src/__tests__/cert-v3-parity.test.ts` locks the recipe to a known answer.
 */
function v3RootComponents(fields: {
  claimLevel: string;
  issuedAt: string;
  analysisId: string;
  documentHash: string;
  byteSize: number;
  canonicalTextHash: string;
  textExtractorVersion: string;
  coreHash: string;
  findingsDataHash: string;
  candidateLedgerHash: string;
  candidateLedgerFileHash?: string;
  candidateLedgerByteSize?: number;
  reproducibilityProfileHash?: string;
  reviewerAttestationHash?: string;
  engineVersion: string;
  promptSetVersion: string;
  promptSetHash: string;
  contractVersion: string;
  compilerVersion: string;
  normalizerVersion: string;
  coreSchemaVersion: string;
  sourceAnalysisId?: string;
  sourceCoreHash?: string;
}): string[] {
  return [
    CERTIFICATE_SCHEMA_VERSION_V3, // 1
    fields.claimLevel, // 2
    fields.issuedAt, // 3
    fields.analysisId, // 4
    fields.documentHash, // 5
    v3Component(fields.byteSize), // 6
    fields.canonicalTextHash, // 7
    fields.textExtractorVersion, // 8
    fields.coreHash, // 9
    fields.findingsDataHash, // 10
    fields.candidateLedgerHash, // 11
    v3Component(fields.candidateLedgerFileHash), // 12
    v3Component(fields.candidateLedgerByteSize), // 13
    v3Component(fields.reproducibilityProfileHash), // 14
    v3Component(fields.reviewerAttestationHash), // 15
    fields.engineVersion, // 16
    fields.promptSetVersion, // 17
    fields.promptSetHash, // 18
    fields.contractVersion, // 19
    fields.compilerVersion, // 20
    fields.normalizerVersion, // 21
    fields.coreSchemaVersion, // 22
    v3Component(fields.sourceAnalysisId), // 23
    v3Component(fields.sourceCoreHash), // 24
  ];
}

/**
 * Reconstruct the analysis.cert.v3 root hash from a v3 certificate. For an untampered
 * cert it equals the root the issuer signed (locked by the known-answer test in
 * `src/__tests__/cert-v3-parity.test.ts`).
 */
export function reconstructRootHashV3(cert: AnalysisCertificateV3): string {
  const rootString = v3RootComponents({
    claimLevel: cert.claimLevel,
    issuedAt: cert.issuedAt,
    analysisId: cert.analysisId,
    documentHash: cert.document.documentHash,
    byteSize: cert.document.byteSize,
    canonicalTextHash: cert.document.canonicalTextHash,
    textExtractorVersion: cert.document.textExtractorVersion,
    coreHash: cert.hashes.coreHash,
    findingsDataHash: cert.hashes.findingsDataHash,
    candidateLedgerHash: cert.hashes.candidateLedgerHash,
    candidateLedgerFileHash: cert.hashes.candidateLedgerFileHash,
    candidateLedgerByteSize: cert.hashes.candidateLedgerByteSize,
    reproducibilityProfileHash: cert.hashes.reproducibilityProfileHash,
    reviewerAttestationHash: cert.hashes.reviewerAttestationHash,
    engineVersion: cert.lineage.engineVersion,
    promptSetVersion: cert.lineage.promptSetVersion,
    promptSetHash: cert.lineage.promptSetHash,
    contractVersion: cert.lineage.contractVersion,
    compilerVersion: cert.lineage.compilerVersion,
    normalizerVersion: cert.lineage.normalizerVersion,
    coreSchemaVersion: cert.lineage.coreSchemaVersion,
    sourceAnalysisId: cert.lineage.sourceLineage?.sourceAnalysisId,
    sourceCoreHash: cert.lineage.sourceLineage?.sourceCoreHash,
  }).join('\n');
  return 'sha256:' + sha256Hex(rootString);
}

/**
 * Reconstruct root hash from v1 certificate.
 * Uses 5-component hash for RED_TEAM/ANALOGIST analyses.
 */
function reconstructRootHashV1(cert: AnalysisCertificate): string {
  const components = [
    cert.schemaVersion,
    cert.hashes.coreHash,
    cert.lineage.engineVersion,
    cert.lineage.promptSetVersion,
    cert.lineage.coreSchemaVersion,
  ];

  const rootString = components.join('\n');
  return 'sha256:' + sha256Hex(rootString);
}

/**
 * Reconstruct root hash from v2 certificate (with source lineage).
 * Uses 7-component hash for PRE_MORTEM analyses.
 *
 * @throws Error if sourceLineage is missing
 */
function reconstructRootHashV2(cert: AnalysisCertificate): string {
  if (!cert.lineage.sourceLineage) {
    throw new Error('sourceLineage is required for v2 certificate verification');
  }

  const components = [
    cert.schemaVersion,
    cert.hashes.coreHash,
    cert.lineage.engineVersion,
    cert.lineage.promptSetVersion,
    cert.lineage.coreSchemaVersion,
    cert.lineage.sourceLineage.sourceAnalysisId,
    cert.lineage.sourceLineage.sourceCoreHash,
  ];

  const rootString = components.join('\n');
  return 'sha256:' + sha256Hex(rootString);
}
