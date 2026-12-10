#!/usr/bin/env node
/**
 * Makes the example certificate, key manifest and tampered copies from document.md.
 *
 *   node examples/make-examples.mjs [output-folder]
 *
 * Without an output folder it writes to a new temporary folder and prints its path, so the
 * committed examples are never overwritten by accident. To replace them, name this folder.
 *
 * It creates a THROWAWAY Ed25519 keypair, signs an analysis.cert.v3 certificate for
 * document.md with it, writes the public half to keys.json and never writes the private
 * half anywhere, so nothing can sign with that key again. The files committed in this
 * folder came from one run; every run makes a new key, so its output differs.
 *
 * The hashes are computed here from the recipes in docs/certificates.md, without this
 * package's own code, so the examples double as a second implementation of the recipes.
 * The analysis itself is invented: no model produced these findings.
 */

import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import nacl from 'tweetnacl';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT =
  process.argv[2] !== undefined
    ? resolve(process.argv[2])
    : mkdtempSync(join(tmpdir(), 'discepta-verifier-examples-'));

const KEY_ID = 'example-key-1';
const KEY_CREATED_AT = '2026-12-01T00:00:00.000Z';
const ISSUED_AT = '2026-12-10T00:00:00.000Z';
const REVOKED_AT = '2026-12-10T12:00:00.000Z';

// ---------------------------------------------------------------------------
// Recipes (docs/certificates.md, "Recipes")
// ---------------------------------------------------------------------------

const sha256Hex = (data) => createHash('sha256').update(data).digest('hex');
const contentHash = (text) => 'sha256:' + sha256Hex(Buffer.from(text, 'utf8'));

/**
 * Canonical JSON: JSON.stringify of a copy in which every object is rebuilt with its keys
 * inserted in sorted order (UTF-16 code units). JavaScript writes array-index keys first, in
 * numeric order, then the rest in sorted order. The examples hold no array-index keys and no
 * "__proto__" key.
 */
function sortedCopy(value) {
  if (Array.isArray(value)) return value.map(sortedCopy);
  if (value === null || typeof value !== 'object') return value;
  const sorted = {};
  for (const key of Object.keys(value).sort()) {
    if (key === '__proto__') throw new Error('A "__proto__" key cannot be hashed');
    sorted[key] = sortedCopy(value[key]);
  }
  return sorted;
}
const canonical = (value) => JSON.stringify(sortedCopy(value));

const LEDGER_FIELDS = [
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

function ledgerHash(rows) {
  const projected = rows.map((row) => Object.fromEntries(LEDGER_FIELDS.map((f) => [f, row[f]])));
  projected.sort((a, b) =>
    a.step_id !== b.step_id ? (a.step_id < b.step_id ? -1 : 1) : a.ordinal_in_step - b.ordinal_in_step
  );
  return contentHash(canonical(projected));
}

/** Fill in every hash and the root of a v3 certificate, then sign the root. */
function seal(cert, secretKey) {
  const { document: doc, lineage, hashes } = cert;
  hashes.findingsDataHash = contentHash(canonical(cert.findingsCore));
  hashes.coreHash = contentHash(
    canonical({
      engineVersion: lineage.engineVersion,
      findingsDataHash: hashes.findingsDataHash,
      metrics: cert.findingsCore.metrics,
      promptSetVersion: lineage.promptSetVersion,
    })
  );
  hashes.candidateLedgerHash = ledgerHash(cert.candidateLedger);
  const text = (v) => (v === undefined || v === null ? '' : String(v));
  const root = [
    cert.schemaVersion,
    cert.claimLevel,
    cert.issuedAt,
    cert.analysisId,
    doc.documentHash,
    text(doc.byteSize),
    doc.canonicalTextHash,
    doc.textExtractorVersion,
    hashes.coreHash,
    hashes.findingsDataHash,
    hashes.candidateLedgerHash,
    text(hashes.candidateLedgerFileHash),
    text(hashes.candidateLedgerByteSize),
    text(hashes.reproducibilityProfileHash),
    text(hashes.reviewerAttestationHash),
    lineage.engineVersion,
    lineage.promptSetVersion,
    lineage.promptSetHash,
    lineage.contractVersion,
    lineage.compilerVersion,
    lineage.normalizerVersion,
    lineage.coreSchemaVersion,
    text(lineage.sourceLineage?.sourceAnalysisId),
    text(lineage.sourceLineage?.sourceCoreHash),
  ].join('\n');
  hashes.certificateRootHash = 'sha256:' + sha256Hex(Buffer.from(root, 'utf8'));
  const signature = nacl.sign.detached(Buffer.from(hashes.certificateRootHash, 'utf8'), secretKey);
  cert.verification.signature.signatureB64 = Buffer.from(signature).toString('base64');
  return cert;
}

// ---------------------------------------------------------------------------
// The certificate
// ---------------------------------------------------------------------------

const documentBytes = readFileSync(join(HERE, 'document.md'));
// The issuer's text-passthrough-v1 decoding: WHATWG UTF-8, which drops one leading byte-order
// mark and turns invalid bytes into U+FFFD (see docs/certificates.md).
const documentText = new TextDecoder('utf-8').decode(documentBytes);

const QUOTES = {
  claim: 'The new shop will double monthly revenue within six months of opening.',
  assumption: 'Foot traffic on Mill Street matches our current corner on Station Road.',
  contradiction: 'Profit margins will stay at 18 percent while wages rise.',
  question: 'The current head baker can run both kitchens without extra staff.',
};
const MISSING_QUOTE = 'Sales at the first shop tripled last year.';

function anchoredRow(stepId, ordinal, localId, type, quote, findingId) {
  const start = documentText.indexOf(quote);
  if (start < 0) throw new Error(`Quote not found in document.md: ${quote}`);
  return {
    step_id: stepId,
    ordinal_in_step: ordinal,
    local_id: localId,
    raw_candidate_json: { localId, type, evidenceQuote: quote },
    contract_status: 'accepted_core',
    rejection_reason: null,
    taxonomy_code: 'EXAMPLE_' + type.toUpperCase(),
    evidence_quote_hash: contentHash(quote),
    resolved_span: { start, end: start + quote.length },
    accepted_finding_id: findingId,
    repair_attempted: false,
    repair_succeeded: false,
    contract_version: 'v1',
    compiler_version: 'v1',
    normalizer_version: 'v1',
  };
}

function unsealedCertificate() {
  return {
    schemaVersion: 'analysis.cert.v3',
    claimLevel: 'review_record',
    issuedAt: ISSUED_AT,
    analysisId: 'example-analysis-1',
    document: {
      documentId: 'example-document-1',
      filename: 'document.md',
      contentType: 'text/markdown',
      documentHash: 'sha256:' + sha256Hex(documentBytes),
      byteSize: documentBytes.length,
      ingestedAt: ISSUED_AT,
      canonicalTextHash: contentHash(documentText),
      textExtractorVersion: 'text-passthrough-v1',
    },
    lineage: {
      engineVersion: '1.0.0',
      promptSetVersion: '1.0.0',
      promptSetHash: contentHash('example prompt set'),
      contractVersion: 'v1',
      compilerVersion: 'v1',
      normalizerVersion: 'v1',
      coreSchemaVersion: 'v2',
    },
    hashes: { coreHash: '', findingsDataHash: '', candidateLedgerHash: '', certificateRootHash: '' },
    findingsCore: {
      claims: [
        {
          id: 'C-001',
          type: 'claim',
          title: 'Revenue doubles within six months',
          description: 'The memo gives no basis for doubling revenue so soon after opening.',
          severity: 'high',
          evidence: [QUOTES.claim],
        },
      ],
      assumptions: [
        {
          id: 'A-001',
          type: 'assumption',
          title: 'Mill Street has the same foot traffic as Station Road',
          description: 'No count of passers-by on Mill Street is offered.',
          severity: 'medium',
          evidence: [QUOTES.assumption],
        },
      ],
      contradictions: [
        {
          id: 'X-001',
          type: 'contradiction',
          title: 'Margins hold while wages rise',
          description: 'Rising wages lower the margin unless prices rise, which the memo does not plan.',
          severity: 'medium',
          evidence: [QUOTES.contradiction],
        },
      ],
      questions: [
        {
          id: 'Q-001',
          type: 'question',
          title: 'Who runs the second kitchen?',
          description: 'One head baker for two kitchens needs a schedule.',
          severity: 'low',
          evidence: [QUOTES.question],
        },
      ],
      metrics: { totalFindings: 4, riskScore: 58, criticalCount: 0 },
    },
    candidateLedger: [
      anchoredRow('P1', 0, 'c1', 'claim', QUOTES.claim, 'C-001'),
      anchoredRow('P2', 0, 'a1', 'assumption', QUOTES.assumption, 'A-001'),
      anchoredRow('P3', 0, 'x1', 'contradiction', QUOTES.contradiction, 'X-001'),
      anchoredRow('P3', 1, 'q1', 'question', QUOTES.question, 'Q-001'),
      {
        step_id: 'P3',
        ordinal_in_step: 2,
        local_id: 'r1',
        raw_candidate_json: { localId: 'r1', type: 'claim', evidenceQuote: MISSING_QUOTE },
        contract_status: 'rejected_unanchored',
        rejection_reason: 'quote_not_found',
        taxonomy_code: null,
        evidence_quote_hash: null,
        resolved_span: null,
        accepted_finding_id: null,
        repair_attempted: false,
        repair_succeeded: false,
        contract_version: 'v1',
        compiler_version: 'v1',
        normalizer_version: 'v1',
      },
    ],
    verification: { signature: { algorithm: 'eddsa_ed25519', publicKeyId: KEY_ID, signatureB64: '' } },
  };
}

// ---------------------------------------------------------------------------
// Keys, files and tampered copies
// ---------------------------------------------------------------------------

const exampleKey = nacl.sign.keyPair(); // throwaway: the secret key is never written
const attackerKey = nacl.sign.keyPair(); // throwaway: signs the forged copy
const publicKeyBase64 = Buffer.from(exampleKey.publicKey).toString('base64');

function manifest(key) {
  return {
    manifestVersion: 'keys.v1',
    publishedAt: ISSUED_AT,
    comment:
      'Throwaway example key. Its private half was never written down, so it can sign nothing ' +
      'again. Trust it for nothing but these examples.',
    keys: [{ keyId: KEY_ID, algo: 'eddsa_ed25519', publicKeyBase64, createdAt: KEY_CREATED_AT, ...key }],
  };
}

const certificate = seal(unsealedCertificate(), exampleKey.secretKey);
const copy = () => structuredClone(certificate);

const findings = copy();
findings.findingsCore.claims[0].title = 'Revenue grows modestly';

const claimLevel = copy();
claimLevel.claimLevel = 'pipeline_reproducible';

const ledger = copy();
ledger.candidateLedger[4].contract_status = 'accepted_core';

const reSigned = unsealedCertificate();
reSigned.findingsCore.metrics.riskScore = 5;
seal(reSigned, attackerKey.secretKey); // publicKeyId still names the example key

const noSignature = copy();
noSignature.verification.signature.signatureB64 = '';

const filename = copy();
filename.document.filename = 'board-approved-plan.md';

const json = (value) => JSON.stringify(value, null, 2) + '\n';
mkdirSync(join(OUT, 'tampered'), { recursive: true });
writeFileSync(join(OUT, 'certificate.json'), json(certificate));
writeFileSync(join(OUT, 'keys.json'), json(manifest({ status: 'active' })));
writeFileSync(join(OUT, 'tampered', 'findings.json'), json(findings));
writeFileSync(join(OUT, 'tampered', 'claim-level.json'), json(claimLevel));
writeFileSync(join(OUT, 'tampered', 'ledger.json'), json(ledger));
writeFileSync(join(OUT, 'tampered', 're-signed.json'), json(reSigned));
writeFileSync(join(OUT, 'tampered', 'no-signature.json'), json(noSignature));
writeFileSync(join(OUT, 'tampered', 'filename.json'), json(filename));
writeFileSync(join(OUT, 'tampered', 'document.md'), documentText.replace('double monthly revenue', 'triple monthly revenue'));
writeFileSync(join(OUT, 'tampered', 'keys-revoked.json'), json(manifest({ status: 'revoked', revokedAt: REVOKED_AT })));

const fingerprint = 'sha256:' + sha256Hex(exampleKey.publicKey);
console.log(`Wrote the examples to ${OUT}`);
console.log(`Example key ${KEY_ID}, fingerprint ${fingerprint}`);
