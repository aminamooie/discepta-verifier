/**
 * Which certificate fields the signature covers.
 *
 * The signature is over the root hash, and the root binds a fixed list of values for each
 * schema version (see schema.ts). Two structures are bound through hashes the verifier
 * recomputes: findingsCore, in full, through findingsDataHash and coreHash; and, in v3, 15
 * fields of each embedded candidate-ledger row through candidateLedgerHash. Every other field,
 * including any field this verifier does not know, could have been changed after signing
 * without failing verification, so the output lists it as not covered.
 *
 * Fields are classified by their position in the parsed JSON, never by a dotted string: a
 * top-level key literally named "hashes.coreHash" is not hashes.coreHash.
 *
 * The root binds each value as text. verify refuses (exit 2) a certificate with an object or
 * array, or a value of the wrong type, at a signed position (schema.ts, rootComponentErrors),
 * so on any certificate that passes, a signed position holds a string, a number or null. As a
 * second guard, a value counts as covered here only when it is a string, number, boolean or
 * null.
 *
 * Fields not covered are split into the ones the certificate format defines (such as
 * document.filename) and the ones a file adds; the output lists all of them, the format's
 * own first.
 */

import { LEDGER_HASHED_FIELDS } from './candidate-ledger.js';
import { CERTIFICATE_SCHEMA_VERSION_V2, CERTIFICATE_SCHEMA_VERSION_V3 } from './schema.js';

export type PathSegment = string | number;

export type FieldCoverage = 'covered' | 'not_covered' | 'signature_block';

export interface CoverageEntry {
  /** Display path, such as document.filename or candidateLedger[0].note. */
  path: string;
  value: unknown;
  /** For entries not covered: whether the field is part of the certificate format at all. */
  known?: boolean;
}

export interface Coverage {
  /** Individual fields the root binds. */
  covered: CoverageEntry[];
  /** Structures covered through a recomputed hash rather than field by field. */
  coveredStructures: Array<'findingsCore' | 'candidateLedger'>;
  /** Everything else: could have been changed after signing. */
  notCovered: CoverageEntry[];
}

const V1_SIGNED: PathSegment[][] = [
  ['schemaVersion'],
  ['hashes', 'certificateRootHash'],
  ['hashes', 'coreHash'],
  ['hashes', 'findingsDataHash'],
  ['lineage', 'engineVersion'],
  ['lineage', 'promptSetVersion'],
  ['lineage', 'coreSchemaVersion'],
];

const V2_SIGNED: PathSegment[][] = [
  ...V1_SIGNED,
  ['lineage', 'sourceLineage', 'sourceAnalysisId'],
  ['lineage', 'sourceLineage', 'sourceCoreHash'],
];

/** The 24 values of the v3 root, and the root hash itself. */
const V3_SIGNED: PathSegment[][] = [
  ['schemaVersion'],
  ['claimLevel'],
  ['issuedAt'],
  ['analysisId'],
  ['document', 'documentHash'],
  ['document', 'byteSize'],
  ['document', 'canonicalTextHash'],
  ['document', 'textExtractorVersion'],
  ['hashes', 'coreHash'],
  ['hashes', 'findingsDataHash'],
  ['hashes', 'candidateLedgerHash'],
  ['hashes', 'candidateLedgerFileHash'],
  ['hashes', 'candidateLedgerByteSize'],
  ['hashes', 'reproducibilityProfileHash'],
  ['hashes', 'reviewerAttestationHash'],
  ['hashes', 'certificateRootHash'],
  ['lineage', 'engineVersion'],
  ['lineage', 'promptSetVersion'],
  ['lineage', 'promptSetHash'],
  ['lineage', 'contractVersion'],
  ['lineage', 'compilerVersion'],
  ['lineage', 'normalizerVersion'],
  ['lineage', 'coreSchemaVersion'],
  ['lineage', 'sourceLineage', 'sourceAnalysisId'],
  ['lineage', 'sourceLineage', 'sourceCoreHash'],
];

/** The signature block selects the key and carries the signature; it is reported with the key. */
const SIGNATURE_BLOCK: PathSegment[][] = [
  ['verification', 'signature', 'algorithm'],
  ['verification', 'signature', 'publicKeyId'],
  ['verification', 'signature', 'signatureB64'],
];

/** Fields of the certificate format that no root binds (the issuer's own type at 5e295dc4). */
const LEGACY_UNSIGNED_FIELDS: PathSegment[][] = [
  ['issuedAt'],
  ['analysisId'],
  ['document', 'documentId'],
  ['document', 'filename'],
  ['document', 'documentHash'],
  ['document', 'byteSize'],
  ['document', 'contentType'],
  ['document', 'ingestedAt'],
  ['lineage', 'promptSetHash'],
  ['lineage', 'manifestHash'],
];

const V3_UNSIGNED_FIELDS: PathSegment[][] = [
  ['document', 'documentId'],
  ['document', 'filename'],
  ['document', 'contentType'],
  ['document', 'ingestedAt'],
  ['lineage', 'manifestHash'],
];

const ids = (paths: PathSegment[][]): Set<string> => new Set(paths.map((p) => JSON.stringify(p)));
const KNOWN_UNSIGNED_IDS: Record<string, Set<string>> = {
  [CERTIFICATE_SCHEMA_VERSION_V3]: ids(V3_UNSIGNED_FIELDS),
};
const LEGACY_KNOWN_UNSIGNED_IDS = ids([
  ...LEGACY_UNSIGNED_FIELDS,
  // Known to the format, but bound by the root only in v2.
  ['lineage', 'sourceLineage', 'sourceAnalysisId'],
  ['lineage', 'sourceLineage', 'sourceCoreHash'],
]);

/**
 * Whether a field that is not covered is part of the certificate format (such as
 * document.filename), rather than something added to this file that the format does not have.
 */
export function isKnownField(schemaVersion: unknown, segments: readonly PathSegment[]): boolean {
  const known = KNOWN_UNSIGNED_IDS[String(schemaVersion)] ?? LEGACY_KNOWN_UNSIGNED_IDS;
  return known.has(JSON.stringify(segments));
}
const SIGNED_IDS: Record<string, Set<string>> = {
  [CERTIFICATE_SCHEMA_VERSION_V2]: ids(V2_SIGNED),
  [CERTIFICATE_SCHEMA_VERSION_V3]: ids(V3_SIGNED),
};
const V1_IDS = ids(V1_SIGNED);
const SIGNATURE_BLOCK_IDS = ids(SIGNATURE_BLOCK);

/** Values the root can bind as text. */
function isScalar(value: unknown): boolean {
  return value === null || ['string', 'number', 'boolean'].includes(typeof value);
}

/**
 * Classify one leaf of a certificate, given by its path segments and value. Anything this
 * function does not recognise as signed is not covered.
 */
export function classifyPath(
  schemaVersion: unknown,
  segments: readonly PathSegment[],
  value: unknown
): FieldCoverage {
  const id = JSON.stringify(segments);
  if (SIGNATURE_BLOCK_IDS.has(id)) return 'signature_block';
  if (segments[0] === 'findingsCore') return 'covered';
  if (schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3 && segments[0] === 'candidateLedger') {
    if (segments.length === 1) return 'covered'; // an empty ledger
    const field = segments[2];
    if (typeof segments[1] === 'number' && typeof field === 'string' && LEDGER_HASHED_FIELDS.includes(field)) {
      return 'covered';
    }
    return 'not_covered';
  }
  const signed = SIGNED_IDS[String(schemaVersion)] ?? V1_IDS;
  return signed.has(id) && isScalar(value) ? 'covered' : 'not_covered';
}

const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/** Render path segments for display; keys that are not plain identifiers are quoted. */
export function renderPath(segments: readonly PathSegment[]): string {
  return segments
    .map((segment, i) => {
      if (typeof segment === 'number') return `[${segment}]`;
      if (IDENTIFIER.test(segment)) return i === 0 ? segment : `.${segment}`;
      return `[${JSON.stringify(segment)}]`;
    })
    .join('');
}

/**
 * A backstop for the walk below. The CLI never reaches it: reading the file refuses anything
 * nested deeper than MAX_JSON_DEPTH levels (strict-json.ts), so no path here is longer than 64
 * segments.
 */
const MAX_DEPTH = 64;

/** Visit every leaf: scalars, empty arrays and empty objects. */
function walk(
  value: unknown,
  segments: PathSegment[],
  visit: (segments: PathSegment[], value: unknown) => void
): void {
  if (segments.length > MAX_DEPTH) {
    visit(segments, `[nested more than ${MAX_DEPTH} levels deep; not shown]`);
    return;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return visit(segments, value);
    value.forEach((item, i) => walk(item, [...segments, i], visit));
    return;
  }
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value);
    if (keys.length === 0) return visit(segments, value);
    for (const key of keys) walk((value as Record<string, unknown>)[key], [...segments, key], visit);
    return;
  }
  visit(segments, value);
}

/** Sort a certificate's fields into covered, covered structures and not covered. */
export function describeCoverage(cert: Record<string, unknown>): Coverage {
  const schemaVersion = cert.schemaVersion;
  const covered: CoverageEntry[] = [];
  const notCovered: CoverageEntry[] = [];
  const structures = new Set<'findingsCore' | 'candidateLedger'>();

  walk(cert, [], (segments, value) => {
    const kind = classifyPath(schemaVersion, segments, value);
    if (kind === 'signature_block') return;
    if (kind === 'covered' && segments[0] === 'findingsCore') {
      structures.add('findingsCore');
      return;
    }
    if (kind === 'covered' && segments[0] === 'candidateLedger') {
      structures.add('candidateLedger');
      return;
    }
    if (kind === 'covered') {
      covered.push({ path: renderPath(segments), value });
    } else {
      notCovered.push({ path: renderPath(segments), value, known: isKnownField(schemaVersion, segments) });
    }
  });

  // Fields of the format first, then anything else the file added, each group in file order.
  const sortedNotCovered = [...notCovered.filter((e) => e.known), ...notCovered.filter((e) => !e.known)];
  const order: Array<'findingsCore' | 'candidateLedger'> = ['findingsCore', 'candidateLedger'];
  return { covered, coveredStructures: order.filter((s) => structures.has(s)), notCovered: sortedNotCovered };
}

/**
 * Entries as a JSON object. Object.fromEntries defines own properties, so a key such as
 * "__proto__" is kept as data rather than changing the object's prototype.
 */
export function entriesToObject(entries: CoverageEntry[]): Record<string, unknown> {
  return Object.fromEntries(entries.map((entry) => [entry.path, entry.value]));
}
