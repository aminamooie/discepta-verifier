/**
 * Verify Command
 *
 * Certificate verification with full validation flow.
 *
 * Performs:
 * 1. Load certificate from file
 * 2. Validate schema structure
 * 3. Reconstruct and verify root hash
 * 3a. Recompute findingsDataHash from findingsCore and compare to stored value
 * 3b. Recompute coreHash from findingsCore + lineage and compare to stored value
 * 3c. (v3) Recompute candidateLedgerHash from the embedded ledger
 * 4. Load the key manifest: the file named by --manifest, else the per-user cache that
 *    `keys pull --url` writes. Never the current directory, and never the network.
 * 5. Verify Ed25519 signature
 * 6. Check the key was valid at issuedAt: not revoked (unless --allow-revoked), and
 *    issuedAt inside [createdAt, expiresAt) and before revokedAt (see key-validity.ts)
 *
 * Steps 3a + 3b close the gap where a tampered findingsCore embedded in
 * the certificate could pass root-hash + signature verification because the
 * stored hash values were never independently rederived from the data.
 *
 * Every run that reaches the key reports where the manifest came from and the signing
 * key's fingerprint, so the user can compare it with a fingerprint the issuer publishes.
 *
 * Exit Codes:
 * - 0: Success
 * - 1: Generic error
 * - 2: Schema validation failed
 * - 3: Signature/hash verification failed (incl. findingsDataHash/coreHash mismatch)
 * - 4: Signing key not valid at issuedAt (revoked, or issuedAt outside its window)
 * - 7: Key manifest unreadable or invalid (including a --manifest file that does not exist)
 * - 9: No key manifest: no --manifest, and nothing in the per-user cache
 */

import { readFile } from 'fs/promises';
import { resolve } from 'path';
import chalk from 'chalk';
import {
  validateCertificateStructure,
  reconstructRootHash,
  CERTIFICATE_SCHEMA_VERSION_V3,
  type AnyAnalysisCertificate,
  type AnalysisCertificateV3,
} from '../lib/schema.js';
import { verifySignature } from '../lib/crypto.js';
import { computeFindingsDataHash, computeCoreHash } from '../lib/hash.js';
import { computeCandidateLedgerHash } from '../lib/candidate-ledger.js';
import { checkCoherence } from '../lib/coherence.js';
import { describeCoverage, entriesToObject, type Coverage } from '../lib/coverage.js';
import { checkKeyValidity } from '../lib/key-validity.js';
import { clean, printFailure, toJson } from '../lib/output.js';
import {
  loadManifestFromFile,
  loadManifestFromCache,
  cachedManifestPath,
  getKeyById,
  publicKeyFingerprint,
  type KeyManifest,
  type KeySource,
  type PublicKeyEntry,
} from '../lib/manifest.js';

export interface VerifyOptions {
  cert: string;
  /** Accept a revoked key for a historical check (issuedAt must precede revokedAt, if given). */
  allowRevoked?: boolean;
  /** Path to the source document for offline coherence re-derivation (v3 only). */
  checkCoherence?: string;
  /** Key manifest file to trust (else the per-user cache). */
  manifest?: string;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
  /** Commander sets this to false when --no-network is passed */
  network?: boolean;
}

/** The signing key as reported in every result that reaches it. */
interface KeyReport {
  source: KeySource['kind'];
  path: string;
  keyId: string;
  fingerprint: string;
  status: string;
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
}

interface VerifyResult {
  valid: boolean;
  /** 'verified_with_revoked_key' only with --allow-revoked: never an unqualified pass. */
  verdict: 'verified' | 'verified_with_revoked_key';
  schemaVersion: string;
  /** Fields the root binds (dotted paths), and structures bound through recomputed hashes. */
  coveredBySignature: {
    fields: Record<string, unknown>;
    structures: Coverage['coveredStructures'];
  };
  /** Everything else, which could have been changed after signing (dotted paths). */
  notCoveredBySignature: Record<string, unknown>;
  key: KeyReport;
  warnings?: string[];
  /** true when --check-coherence ran and passed (v3 review-record coherence). */
  coherenceChecked?: boolean;
}

function keyReport(source: KeySource, key: PublicKeyEntry): KeyReport {
  return {
    source: source.kind,
    path: source.location,
    keyId: key.keyId,
    fingerprint: publicKeyFingerprint(key.publicKeyBase64),
    status: key.status,
    createdAt: key.createdAt,
    ...(key.expiresAt !== undefined ? { expiresAt: key.expiresAt } : {}),
    ...(key.revokedAt !== undefined ? { revokedAt: key.revokedAt } : {}),
  };
}

/** Human lines naming the manifest and the signing key, every value cleaned. */
function keyLines(report: KeyReport): string[] {
  const from = report.source === 'manifest' ? '--manifest' : 'per-user cache, written by keys pull';
  const until = report.expiresAt !== undefined ? `until ${clean(report.expiresAt)}` : '(no expiry given)';
  return [
    `  Keys from:   ${clean(report.path)} (${from})`,
    `  Signing key: ${clean(report.keyId)} (${clean(report.status)})`,
    `  Key window:  from ${clean(report.createdAt)} ${until}`,
    `  Fingerprint: ${clean(report.fingerprint)}`,
    chalk.dim('  Trust rests on this fingerprint: compare it with one the issuer publishes.'),
  ];
}

const MAX_LISTED = 100;
const MAX_VALUE_CHARS = 200;

function displayValue(value: unknown): string {
  const text = typeof value === 'string' ? (value === '' ? '""' : value) : JSON.stringify(value) ?? String(value);
  return text.length > MAX_VALUE_CHARS
    ? `${text.slice(0, MAX_VALUE_CHARS)}... (${text.length} characters)`
    : text;
}

/** Human lines for what the signature covers and what it does not, every value cleaned. */
function coverageLines(coverage: Coverage, certificate: AnyAnalysisCertificate): string[] {
  const findings = certificate.findingsCore;
  const covered: Array<[string, string]> = coverage.covered.map((e) => [clean(e.path), clean(displayValue(e.value))]);
  if (coverage.coveredStructures.includes('findingsCore')) {
    covered.push([
      'findingsCore',
      `all of it (claims ${findings.claims.length}, assumptions ${findings.assumptions.length}, ` +
        `contradictions ${findings.contradictions.length}, questions ${findings.questions.length}; ` +
        `risk score ${clean(findings.metrics.riskScore)})`,
    ]);
  }
  if (coverage.coveredStructures.includes('candidateLedger')) {
    const rows = (certificate as AnalysisCertificateV3).candidateLedger.length;
    covered.push(['candidateLedger', `15 fields of each of its ${rows} rows, as a set (row order is not covered)`]);
  }
  const notCovered: Array<[string, string]> = coverage.notCovered
    .slice(0, MAX_LISTED)
    .map((e) => [clean(e.path), clean(displayValue(e.value))]);
  const width = Math.min(36, Math.max(0, ...[...covered, ...notCovered].map(([path]) => path.length)));
  const line = ([path, value]: [string, string]) => `    ${path.padEnd(width)}  ${value}`;

  const lines = ['  Covered by the signature:', ...covered.map(line), ''];
  lines.push(chalk.yellow('  Not covered by the signature (could have been changed after signing):'));
  if (certificate.schemaVersion !== CERTIFICATE_SCHEMA_VERSION_V3) {
    lines.push(
      chalk.dim(
        '    (v1 and v2 sign only the findings, the method versions and, in v2, the source lineage; ' +
          'v3 also signs analysisId, issuedAt and the document hashes)'
      )
    );
  }
  if (notCovered.length === 0) lines.push('    (nothing)');
  lines.push(...notCovered.map(line));
  if (coverage.notCovered.length > MAX_LISTED) {
    lines.push(`    ... and ${coverage.notCovered.length - MAX_LISTED} more (see --json)`);
  }
  return lines;
}

/**
 * Exit with error message and code.
 */
function exitWithError(
  message: string,
  details: unknown | null,
  code: number,
  json = false
): never {
  printFailure(json, { valid: false }, message, details, code);
  process.exit(code);
}

/**
 * Load the key manifest: the file named by --manifest, else the per-user cache. Nothing is
 * read from the current directory and nothing is fetched.
 */
async function loadKeyManifest(
  options: VerifyOptions,
  globalOpts: GlobalOptions
): Promise<{ manifest: KeyManifest; source: KeySource }> {
  if (options.manifest) {
    const path = resolve(options.manifest);
    try {
      return { manifest: await loadManifestFromFile(path), source: { kind: 'manifest', location: path } };
    } catch (error) {
      exitWithError(`Failed to load key manifest: ${path}`, error, 7, globalOpts.json);
    }
  }

  const cachePath = cachedManifestPath();
  let cached: Awaited<ReturnType<typeof loadManifestFromCache>>;
  try {
    cached = await loadManifestFromCache();
  } catch (error) {
    exitWithError(`Failed to load the cached key manifest: ${cachePath}`, error, 7, globalOpts.json);
  }
  if (cached) {
    return { manifest: cached.manifest, source: { kind: 'cache', location: cached.path } };
  }

  exitWithError(
    'No key manifest: pass --manifest <file>, or run "keys pull --url <url>" to fill the per-user cache',
    { cache: cachePath },
    9,
    globalOpts.json
  );
}

/**
 * Verify command implementation.
 */
export async function verifyCommand(
  options: VerifyOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  const warnings: string[] = [];

  try {
    // 1. Load certificate
    let certContent: string;
    try {
      certContent = await readFile(options.cert, 'utf-8');
    } catch (error) {
      exitWithError(
        `Failed to read certificate file: ${options.cert}`,
        error,
        1,
        globalOpts.json
      );
    }

    let certificate: AnyAnalysisCertificate;
    try {
      certificate = JSON.parse(certContent);
    } catch (error) {
      exitWithError('Failed to parse certificate JSON', error, 2, globalOpts.json);
    }

    // 2. Validate schema
    const validation = validateCertificateStructure(certificate);
    if (!validation.valid) {
      exitWithError(
        'Certificate schema validation failed',
        validation.errors,
        2,
        globalOpts.json
      );
    }

    // 3. Reconstruct and verify root hash
    const reconstructed = reconstructRootHash(certificate);
    if (reconstructed !== certificate.hashes.certificateRootHash) {
      exitWithError(
        'Root hash mismatch - certificate may have been tampered with',
        {
          expected: certificate.hashes.certificateRootHash,
          reconstructed,
        },
        3,
        globalOpts.json
      );
    }

    // 3a. Recompute findingsDataHash from findingsCore and verify it matches
    // the stored value. This catches tampering of the embedded findingsCore
    // that left the hashes/signature blocks untouched.
    const recomputedFindingsDataHash = computeFindingsDataHash(certificate.findingsCore);
    if (recomputedFindingsDataHash !== certificate.hashes.findingsDataHash) {
      exitWithError(
        'findingsDataHash mismatch - findingsCore may have been tampered with',
        {
          stored: certificate.hashes.findingsDataHash,
          recomputed: recomputedFindingsDataHash,
        },
        3,
        globalOpts.json
      );
    }

    // 3b. Recompute coreHash from findingsCore + lineage and verify it matches
    // the stored value. This catches tampering of metrics or lineage fields.
    const recomputedCoreHash = computeCoreHash(
      certificate.findingsCore,
      certificate.lineage.engineVersion,
      certificate.lineage.promptSetVersion,
      certificate.hashes.findingsDataHash
    );
    if (recomputedCoreHash !== certificate.hashes.coreHash) {
      exitWithError(
        'coreHash mismatch - lineage or metrics may have been tampered with',
        {
          stored: certificate.hashes.coreHash,
          recomputed: recomputedCoreHash,
        },
        3,
        globalOpts.json
      );
    }

    // 3c. (v3 only) Recompute candidateLedgerHash from the EMBEDDED ledger and compare to
    // the bound value. The root binds candidateLedgerHash (a STRING), not the rows — the
    // signature (step 7) proves that bound hash authentic — so a verifier must also confirm
    // the embedded audit ledger actually hashes to that commitment, else the embed is
    // forgeable. Wrapped so a malformed embed yields a clean exit-3 verdict, never a crash.
    // The issuer's own verification performs the same recompute.
    if (certificate.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3) {
      const v3 = certificate as AnalysisCertificateV3;
      let recomputedLedgerHash: string;
      try {
        recomputedLedgerHash = computeCandidateLedgerHash(v3.candidateLedger);
      } catch (error) {
        exitWithError(
          'candidateLedger embed is malformed',
          error instanceof Error ? error.message : String(error),
          3,
          globalOpts.json
        );
      }
      if (recomputedLedgerHash !== v3.hashes.candidateLedgerHash) {
        exitWithError(
          'candidateLedgerHash mismatch - embedded candidate ledger may have been tampered with',
          {
            stored: v3.hashes.candidateLedgerHash,
            recomputed: recomputedLedgerHash,
          },
          3,
          globalOpts.json
        );
      }
    }

    // 4. Load key manifest
    const { manifest, source } = await loadKeyManifest(options, globalOpts);

    // 5. Get public key
    const keyId = certificate.verification.signature.publicKeyId;
    const key = getKeyById(manifest, keyId);

    if (!key) {
      exitWithError(
        `Public key ${keyId} not found in manifest`,
        { keysFrom: source.location, availableKeys: manifest.keys.map((k) => k.keyId) },
        3,
        globalOpts.json
      );
    }
    const report = keyReport(source, key);

    // 6. Verify signature
    const signatureValid = verifySignature(
      reconstructed,
      certificate.verification.signature.signatureB64,
      key.publicKeyBase64
    );

    if (!signatureValid) {
      exitWithError('Signature verification failed', { key: report }, 3, globalOpts.json);
    }

    // 7. Was the key valid when the certificate says it was issued? A revoked key fails
    // unless --allow-revoked; issuedAt must sit inside the key's window (exit 4).
    const validity = checkKeyValidity(key, certificate.issuedAt, options.allowRevoked === true);
    if (!validity.ok) {
      exitWithError(
        validity.failure.message,
        { reason: validity.failure.code, ...validity.failure.details, key: report },
        4,
        globalOpts.json
      );
    }
    const signedRoot = certificate.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3;
    if (!signedRoot) {
      warnings.push(
        `issuedAt is not covered by the signature in ${certificate.schemaVersion}, so the key-validity check compared the key's dates with an unsigned value`
      );
    }
    if (validity.revoked) {
      warnings.push(
        `The signing key is revoked (revokedAt: ${validity.revokedAt ?? 'not given in the manifest'}); accepted because of --allow-revoked`
      );
    }
    if (key.status === 'retiring') {
      warnings.push('The signing key is retiring');
    }

    // 7b. (--check-coherence, v3 only) Offline document↔certificate coherence. The cert is
    // verified (root + hashes + embed + signature) at this point; coherence additionally
    // proves the certified canonical text + evidence spans match a SUPPLIED document.
    let coherenceChecked = false;
    if (options.checkCoherence) {
      if (certificate.schemaVersion !== CERTIFICATE_SCHEMA_VERSION_V3) {
        exitWithError(
          '--check-coherence requires an analysis.cert.v3 certificate',
          { schemaVersion: certificate.schemaVersion },
          1,
          globalOpts.json
        );
      }
      const v3cert = certificate as AnalysisCertificateV3;
      // Gate: only text-passthrough-v1 sources are offline-coherence-verifiable. Binary
      // (PDF/DOCX) extraction would need the issuer's extraction libraries, which this
      // CLI does not include.
      if (v3cert.document.textExtractorVersion !== 'text-passthrough-v1') {
        exitWithError(
          `--check-coherence supports only 'text-passthrough-v1' sources (got '${v3cert.document.textExtractorVersion}'); binary PDF/DOCX sources are not supported`,
          { textExtractorVersion: v3cert.document.textExtractorVersion },
          1,
          globalOpts.json
        );
      }
      // Read the ORIGINAL document BYTES (not decoded text) so coherence can verify
      // documentHash + byteSize against the raw bytes, then decode UTF-8 internally for
      // the canonicalTextHash + span checks (no normalization).
      let documentBytes: Buffer;
      try {
        documentBytes = await readFile(options.checkCoherence);
      } catch (error) {
        exitWithError(
          `Failed to read coherence document: ${options.checkCoherence}`,
          error,
          1,
          globalOpts.json
        );
      }
      const coherence = checkCoherence(documentBytes, v3cert);
      if (!coherence.coherent) {
        exitWithError(coherence.error ?? 'Coherence check failed', coherence.details ?? null, 3, globalOpts.json);
      }
      coherenceChecked = true;
    }

    // 8. Output results
    // Every certificate value appears under one of two labels: covered by the signature,
    // or not covered (and so could have been changed after signing).
    const coverage = describeCoverage(certificate as unknown as Record<string, unknown>);
    const result: VerifyResult = {
      valid: true,
      verdict: validity.revoked ? 'verified_with_revoked_key' : 'verified',
      schemaVersion: certificate.schemaVersion,
      coveredBySignature: {
        fields: entriesToObject(coverage.covered),
        structures: coverage.coveredStructures,
      },
      notCoveredBySignature: entriesToObject(coverage.notCovered),
      key: report,
    };

    if (warnings.length > 0) {
      result.warnings = warnings;
    }
    if (coherenceChecked) {
      result.coherenceChecked = true;
    }

    if (globalOpts.json) {
      console.log(toJson(result));
    } else if (!globalOpts.quiet) {
      // Scope what this CLI run actually proved: "artifact integrity" for every
      // version; v3 adds an explicit claimLevel and the --check-coherence flag
      // for review-record verification. Pipeline reproducibility (LLM rerun) is
      // never proved here. See docs/certificates.md.
      // Every certificate- or manifest-derived value goes through clean().
      // A revoked key accepted by --allow-revoked never gets an unqualified "verified".
      if (validity.revoked) {
        console.log(chalk.yellow('! Signature and hashes check out, but the signing key is revoked'));
        console.log(`  Key revoked at: ${clean(validity.revokedAt ?? 'not given in the manifest')}`);
        console.log(chalk.dim('  Accepted only because of --allow-revoked: this is a historical check.'));
      } else {
        console.log(chalk.green('✓ Certificate verification successful'));
      }
      console.log(`  Schema:      ${clean(certificate.schemaVersion)}`);
      console.log(
        `  ${validity.revoked ? 'Checked: ' : 'Verified:'}    artifact integrity ` +
          chalk.dim('(signature + hash chain + findingsCore/lineage rederivation)')
      );
      console.log(
        `  Not verified: pipeline reproducibility ` +
          chalk.dim('(the LLM was not rerun — see docs/certificates.md)')
      );
      console.log('');
      for (const line of keyLines(report)) console.log(line);
      console.log('');
      for (const line of coverageLines(coverage, certificate)) console.log(line);
      if (warnings.length > 0) {
        console.log('');
        for (const warning of warnings) console.log(chalk.yellow(`  ! ${clean(warning)}`));
      }
    }

    process.exit(0);
  } catch (error) {
    exitWithError('Verification failed', error, 1, globalOpts.json);
  }
}
