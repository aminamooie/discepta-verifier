/**
 * Offline document↔certificate coherence (`verify --check-coherence <doc>`).
 *
 * Checks the review-record coherence of a verified analysis.cert.v3 cert against the
 * ORIGINAL DOCUMENT BYTES (the review-record level in docs/certificates.md). In order:
 *   1. byteSize       — the supplied bytes' length equals document.byteSize,
 *   2. documentHash    — sha256 of the original bytes equals document.documentHash,
 *   3. canonicalTextHash — the UTF-8 decoded text hashes to document.canonicalTextHash,
 *   4. evidence spans  — every ANCHORED ledger row (non-null resolved_span +
 *                        evidence_quote_hash — includes e.g. rejected_duplicate rows that
 *                        still anchored) slices to text whose hash equals evidence_quote_hash.
 *
 * Takes the RAW BYTES (not a pre-decoded string) so documentHash + byteSize are verifiable.
 * byteSize uses the BYTE length (multibyte-safe: bytes ≠ code units for non-ASCII).
 *
 * Deterministic; uses only sha256 over bytes + the CLI's `contentHash` over text — the same
 * primitives the issuer uses to produce documentHash / canonicalTextHash / the span quote
 * hashes. The verify command owns source gating (text-passthrough-v1 only) and exit codes.
 * Rows without a resolved_span/evidence_quote_hash (e.g. rejected_unanchored /
 * rejected_schema) are skipped — only anchored rows are span-checked.
 *
 * Repaired rows (repair_succeeded) are checked like every other anchored row: their span
 * must slice to their quote hash. This verifier does not check how the issuer's pipeline
 * chose a repaired span (see docs/certificates.md).
 */

import { createHash } from 'crypto';
import { contentHash } from './hash.js';
import type { AnalysisCertificateV3 } from './schema.js';

export interface CoherenceResult {
  coherent: boolean;
  error?: string;
  details?: unknown;
}

/** sha256 of raw bytes → `sha256:<64hex>`, the form of document.documentHash. */
function sha256OfBytes(bytes: Uint8Array): string {
  return 'sha256:' + createHash('sha256').update(bytes).digest('hex');
}

export function checkCoherence(documentBytes: Uint8Array, cert: AnalysisCertificateV3): CoherenceResult {
  // 1. byteSize — the ORIGINAL document length in BYTES (not string code units).
  if (documentBytes.length !== cert.document.byteSize) {
    return {
      coherent: false,
      error: 'byteSize mismatch — the supplied document length differs from the certified byteSize',
      details: { stored: cert.document.byteSize, actual: documentBytes.length },
    };
  }

  // 2. documentHash — sha256 of the ORIGINAL bytes equals the certified, signed documentHash.
  const recomputedDocHash = sha256OfBytes(documentBytes);
  if (recomputedDocHash !== cert.document.documentHash) {
    return {
      coherent: false,
      error: 'documentHash mismatch — the supplied document does not match the certified original',
      details: { stored: cert.document.documentHash, recomputed: recomputedDocHash },
    };
  }

  // 3. canonicalTextHash — the UTF-8 text used for evidence anchoring (decode only AFTER the
  // raw-byte checks above). Decoded exactly as the issuer's text-passthrough-v1 extractor
  // decodes it: WHATWG UTF-8 with default options, which drops one leading byte-order mark
  // (EF BB BF) and turns each invalid byte sequence into U+FFFD. Nothing else changes.
  const canonicalText = new TextDecoder('utf-8').decode(documentBytes);
  const recomputedTextHash = contentHash(canonicalText);
  if (recomputedTextHash !== cert.document.canonicalTextHash) {
    return {
      coherent: false,
      error: 'canonicalTextHash mismatch — the supplied document text does not match the certified text',
      details: { stored: cert.document.canonicalTextHash, recomputed: recomputedTextHash },
    };
  }

  // 4. Per-row evidence coherence: each ANCHORED row (non-null span + quote hash) must slice
  // to its quote hash. Skips rows that never anchored (null span/hash).
  for (const r of cert.candidateLedger) {
    if (r.resolved_span === null || r.evidence_quote_hash === null) continue; // not anchored
    const { start, end } = r.resolved_span;
    if (
      !Number.isInteger(start) ||
      !Number.isInteger(end) ||
      start < 0 ||
      end > canonicalText.length ||
      start > end
    ) {
      return {
        coherent: false,
        error: `evidence span out of bounds for ${r.step_id}:${r.ordinal_in_step}`,
        details: { start, end, length: canonicalText.length },
      };
    }
    const sliceHash = contentHash(canonicalText.slice(start, end));
    if (sliceHash !== r.evidence_quote_hash) {
      return {
        coherent: false,
        error: `evidence span mismatch for ${r.step_id}:${r.ordinal_in_step} — certified evidence does not match the document`,
        details: { stored: r.evidence_quote_hash, recomputed: sliceHash },
      };
    }
  }

  return { coherent: true };
}
