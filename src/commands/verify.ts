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
 * 4. Load key manifest (file, network, or cache)
 * 5. Verify Ed25519 signature
 *
 * Steps 3a + 3b close the gap where a tampered findingsCore embedded in
 * the certificate could pass root-hash + signature verification because the
 * stored hash values were never independently rederived from the data.
 *
 * Exit Codes:
 * - 0: Success
 * - 1: Generic error
 * - 2: Schema validation failed
 * - 3: Signature/hash verification failed (incl. findingsDataHash/coreHash mismatch)
 * - 7: Key manifest schema error
 * - 9: Network error
 */

import { readFile } from 'fs/promises';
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
import {
  loadManifestFromFile,
  loadManifestFromUrl,
  loadManifestFromCache,
  getKeyById,
  DEFAULT_KEY_URL,
  ManifestSchemaError,
  type KeyManifest,
} from '../lib/manifest.js';

export interface VerifyOptions {
  cert: string;
  strict?: boolean;
  /** Path to the source document for offline coherence re-derivation (v3 only). */
  checkCoherence?: string;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
  /** Commander sets this to false when --no-network is passed */
  network?: boolean;
  keyFile?: string;
}

interface VerifyResult {
  valid: boolean;
  analysisId: string;
  coreHash: string;
  publicKeyId: string;
  keyStatus: string;
  issuedAt: string;
  warnings?: string[];
  /** true when --check-coherence ran and passed (v3 review-record coherence). */
  coherenceChecked?: boolean;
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
  if (json) {
    console.log(
      JSON.stringify(
        {
          valid: false,
          error: message,
          details: details || undefined,
          exitCode: code,
        },
        null,
        2
      )
    );
  } else {
    console.error(chalk.red(`✗ ${message}`));
    if (details) {
      console.error(details);
    }
  }
  process.exit(code);
}

/**
 * Load key manifest from available sources.
 */
async function loadKeyManifest(globalOpts: GlobalOptions): Promise<KeyManifest> {
  // 1. Try local file if specified
  if (globalOpts.keyFile) {
    try {
      return await loadManifestFromFile(globalOpts.keyFile);
    } catch (error) {
      exitWithError(
        `Failed to load key file: ${globalOpts.keyFile}`,
        error,
        7,
        globalOpts.json
      );
    }
  }

  // 2. Try network (unless disabled via --no-network which sets network=false)
  if (globalOpts.network !== false) {
    try {
      return await loadManifestFromUrl(DEFAULT_KEY_URL);
    } catch (error) {
      // Distinguish schema errors (exit 7) from network errors (continue to cache)
      if (error instanceof ManifestSchemaError) {
        exitWithError('Key manifest schema validation failed', error.message, 7, globalOpts.json);
      }
      // Log warning and fall through to cache for network errors
      if (!globalOpts.quiet) {
        console.warn(chalk.yellow(`⚠️  Network fetch failed, trying cache...`));
      }
    }
  }

  // 3. Try cache
  const cached = await loadManifestFromCache();
  if (cached) {
    if (!globalOpts.quiet && !globalOpts.json) {
      console.log(chalk.dim('Using cached key manifest'));
    }
    return cached;
  }

  // 4. No source available
  exitWithError(
    'No key source available (offline mode without key file or cache)',
    null,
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
    const manifest = await loadKeyManifest(globalOpts);

    // 5. Get public key
    const keyId = certificate.verification.signature.publicKeyId;
    const key = getKeyById(manifest, keyId);

    if (!key) {
      exitWithError(
        `Public key ${keyId} not found in manifest`,
        { availableKeys: manifest.keys.map((k) => k.keyId) },
        3,
        globalOpts.json
      );
    }

    // 6. Check key status
    if (key.status === 'revoked') {
      warnings.push('Certificate signed with revoked key');
      if (!globalOpts.quiet && !globalOpts.json) {
        console.warn(chalk.yellow('⚠️  Warning: Certificate signed with revoked key'));
      }
      if (options.strict) {
        exitWithError(
          'Certificate signed with revoked key (strict mode)',
          null,
          3,
          globalOpts.json
        );
      }
    }

    if (key.status === 'retiring') {
      warnings.push('Certificate signed with retiring key');
    }

    // 7. Verify signature
    const signatureValid = verifySignature(
      reconstructed,
      certificate.verification.signature.signatureB64,
      key.publicKeyBase64
    );

    if (!signatureValid) {
      exitWithError('Signature verification failed', null, 3, globalOpts.json);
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
    const result: VerifyResult = {
      valid: true,
      analysisId: certificate.analysisId,
      coreHash: certificate.hashes.coreHash,
      publicKeyId: keyId,
      keyStatus: key.status,
      issuedAt: certificate.issuedAt,
    };

    if (warnings.length > 0) {
      result.warnings = warnings;
    }
    if (coherenceChecked) {
      result.coherenceChecked = true;
    }

    if (globalOpts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (!globalOpts.quiet) {
      // Scope what this CLI run actually proved: "artifact integrity" for every
      // version; v3 adds an explicit claimLevel and the --check-coherence flag
      // for review-record verification. Pipeline reproducibility (LLM rerun) is
      // never proved here. See docs/certificates.md.
      const schemaVersion = certificate.schemaVersion ?? 'analysis.cert.v1';
      console.log(chalk.green('✓ Certificate verification successful'));
      console.log(`  Schema:      ${schemaVersion}`);
      console.log(
        `  Verified:    artifact integrity ` +
          chalk.dim('(signature + hash chain + findingsCore/lineage rederivation)')
      );
      console.log(
        `  Not verified: pipeline reproducibility ` +
          chalk.dim('(the LLM was not rerun — see docs/certificates.md)')
      );
      console.log('');
      console.log(`  Analysis ID: ${certificate.analysisId}`);
      console.log(`  Core Hash:   ${certificate.hashes.coreHash.substring(0, 23)}...`);
      console.log(`  Signed with: ${keyId}`);
      console.log(`  Key Status:  ${key.status}`);
      console.log(`  Issued at:   ${certificate.issuedAt}`);
      console.log('');
      console.log(chalk.dim('  FindingsCore:'));
      console.log(`    Claims: ${certificate.findingsCore.claims.length}`);
      console.log(`    Assumptions: ${certificate.findingsCore.assumptions.length}`);
      console.log(`    Contradictions: ${certificate.findingsCore.contradictions.length}`);
      console.log(`    Questions: ${certificate.findingsCore.questions.length}`);
      console.log(`    Risk Score: ${certificate.findingsCore.metrics.riskScore}`);
    }

    process.exit(0);
  } catch (error) {
    exitWithError('Verification failed', error, 1, globalOpts.json);
  }
}
