/**
 * Hash utilities for CLI verification
 *
 * Provides SHA-256 hashing, stable JSON serialization, and recomputation
 * of the findings hashes for deterministic certificate verification.
 *
 * computeFindingsDataHash and computeCoreHash follow the issuer's recipes,
 * so the CLI can independently recompute both hashes from a certificate's
 * findingsCore and detect tampering even when stored hashes/signatures are
 * intact. `src/__tests__/app-parity.test.ts` locks both to known answers.
 */

import { createHash } from 'crypto';
import type { CertificateFindingsCore } from './schema.js';

/**
 * Compute SHA-256 hash of a string, returning hex digest.
 *
 * @param data - String to hash
 * @returns 64-character hex string
 */
export function sha256Hex(data: string): string {
  return createHash('sha256').update(data, 'utf8').digest('hex');
}

/** The one key a sorted copy cannot hold: assigning it runs the prototype setter instead. */
export const PROTO_KEY = '__proto__';

/**
 * A copy of `value` with every object rebuilt as a plain object whose keys are inserted in
 * sorted order (UTF-16 code units), built exactly as the issuer builds it at commit 5e295dc4
 * (`sortRecursively` in src/lib/hash/util.ts).
 */
function sortRecursively(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (Array.isArray(value)) return value.map(sortRecursively);
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      // The issuer's copy would run the prototype setter here and lose the key, and the data
      // under it, from the hash. verify refuses such a certificate before hashing (exit 2);
      // this stops the setter if anything else ever gets here.
      if (key === PROTO_KEY) {
        throw new Error('A key named "__proto__" cannot be written as canonical JSON: the issuer\'s hash skips it');
      }
      sorted[key] = sortRecursively((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Canonical JSON, as the issuer computes it at commit 5e295dc4 (`stableJSONStringify` in
 * src/lib/hash/util.ts): JSON.stringify of the sorted copy. JavaScript writes an object's
 * array-index keys ("0" to "4294967294" in canonical decimal form) first, in ascending numeric
 * order, and its other keys in insertion order, which here is sorted order. So
 * `{"b":1,"10":2,"a":3,"2":4}` is written `{"2":4,"10":2,"a":3,"b":1}`.
 * `canonical-json-parity.test.ts` pins this to the issuer's own outputs and algorithm.
 *
 * @throws if any object, at any depth, has a key named `__proto__`
 */
export function stableJSONStringify(value: unknown): string {
  return JSON.stringify(sortRecursively(value));
}

/**
 * Create a content-addressable hash with the sha256: prefix.
 *
 * @param content - String content to hash
 * @param prefix - Hash algorithm prefix (default: 'sha256')
 * @returns Prefixed hash in format `{prefix}:{hex}`
 */
export function contentHash(content: string, prefix: string = 'sha256'): string {
  return `${prefix}:${sha256Hex(content)}`;
}

/**
 * Recompute the canonical findingsDataHash from a FindingsCore structure.
 *
 * Used by the verifier to detect a tampered findingsCore where the stored
 * hash was left unchanged.
 *
 * @param findingsCore - The FindingsCore embedded in the certificate
 * @returns SHA-256 hash prefixed with 'sha256:'
 */
export function computeFindingsDataHash(findingsCore: CertificateFindingsCore): string {
  return contentHash(stableJSONStringify(findingsCore));
}

/**
 * Recompute the canonical coreHash from FindingsCore + lineage metadata.
 *
 * The field order written here (engineVersion, findingsDataHash, metrics,
 * promptSetVersion) does not matter: stableJSONStringify sorts the keys.
 *
 * @param findingsCore - The FindingsCore embedded in the certificate
 * @param engineVersion - cert.lineage.engineVersion
 * @param promptSetVersion - cert.lineage.promptSetVersion
 * @param findingsDataHash - cert.hashes.findingsDataHash (prefixed)
 * @returns SHA-256 hash prefixed with 'sha256:'
 */
export function computeCoreHash(
  findingsCore: CertificateFindingsCore,
  engineVersion: string,
  promptSetVersion: string,
  findingsDataHash: string
): string {
  const coreData = {
    engineVersion,
    findingsDataHash,
    metrics: findingsCore.metrics,
    promptSetVersion,
  };
  return contentHash(stableJSONStringify(coreData));
}
