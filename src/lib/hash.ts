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

/**
 * Stable JSON serialization with sorted keys.
 *
 * Ensures deterministic serialization regardless of object property
 * insertion order. Critical for hash verification.
 *
 * @param obj - Object to serialize
 * @returns JSON string with sorted keys
 */
export function stableJSONStringify(obj: unknown): string {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }

  if (Array.isArray(obj)) {
    return '[' + obj.map((item) => stableJSONStringify(item)).join(',') + ']';
  }

  const sortedKeys = Object.keys(obj).sort();
  const pairs = sortedKeys.map(
    (key) => JSON.stringify(key) + ':' + stableJSONStringify((obj as Record<string, unknown>)[key])
  );
  return '{' + pairs.join(',') + '}';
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
 * Field order (engineVersion, findingsDataHash, metrics, promptSetVersion)
 * is canonical and matches stableJSONStringify's alphabetic sort.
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
