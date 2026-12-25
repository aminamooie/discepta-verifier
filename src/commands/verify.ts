/**
 * Verify Command
 *
 * Certificate verification with full validation flow.
 *
 * Performs:
 * 1. Load the certificate file and read it as strict UTF-8 and strict JSON (no bytes that are
 *    not UTF-8, no repeated member names, no number too large to read; see certificate-json.ts)
 * 2. Validate schema structure, including every value the root joins (see schema.ts)
 * 3. Reconstruct and verify root hash
 * 3a. Recompute findingsDataHash from findingsCore and compare to stored value
 * 3b. Recompute coreHash from findingsCore + lineage and compare to stored value
 * 3c. (v3) Recompute candidateLedgerHash from the embedded ledger
 * 4. Load the key manifest: the file named by --manifest, else the per-user cache that
 *    `keys pull --url` writes. Never the current directory, and never the network.
 * 5. Check the signature is in canonical form, then verify it (Ed25519)
 * 6. Check the key was valid at issuedAt: not revoked (unless --allow-revoked), and
 *    issuedAt inside [createdAt, expiresAt) and before revokedAt (see key-validity.ts)
 *
 * Steps 3a + 3b close the gap where a tampered findingsCore embedded in
 * the certificate could pass root-hash + signature verification because the
 * stored hash values were never independently rederived from the data.
 *
 * Every run that finds the signing key in the manifest reports where the manifest came from
 * and the key's fingerprint, so the user can compare it with a fingerprint the issuer
 * publishes, whether the run then passes or fails. A
 * pass with a qualification (a revoked key accepted by --allow-revoked, a v1 or v2
 * certificate's unsigned fields, a claim this verifier does not check) says so first, even
 * with --quiet.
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
  CLAIM_LEVEL_PIPELINE_REPRODUCIBLE,
  type AnyAnalysisCertificate,
  type AnalysisCertificateV3,
} from '../lib/schema.js';
import { parseCertificateJson } from '../lib/certificate-json.js';
import { decodeUtf8Strict } from '../lib/strict-json.js';
import { signatureEncodingProblem, verifySignature } from '../lib/crypto.js';
import { computeFindingsDataHash, computeCoreHash } from '../lib/hash.js';
import { computeCandidateLedgerHash } from '../lib/candidate-ledger.js';
import { checkCoherence } from '../lib/coherence.js';
import { describeCoverage, entriesToObject, type Coverage } from '../lib/coverage.js';
import { checkKeyValidity } from '../lib/key-validity.js';
import { clean, exitWithError, setExitCode, toJson, type GlobalOptions } from '../lib/output.js';
import {
  loadManifestFromFile,
  loadManifestFromCache,
  cachedManifestPath,
  getKeyById,
  publicKeyFingerprint,
  type KeyManifest,
  type KeySource,
  type PublicKeyEntry,
  type PulledFrom,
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

/** The signing key as reported in every result that reaches it. */
interface KeyReport {
  source: KeySource['kind'];
  path: string;
  /** For the cache: the URL `keys pull` fetched it from, when recorded. */
  pulledFrom?: PulledFrom;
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
  /** Qualifications of the pass, in the order the human output prints them. */
  warnings?: string[];
  /** true when --check-coherence ran and passed (v3 review-record coherence). */
  coherenceChecked?: boolean;
  /** The document --check-coherence compared the certificate with. */
  coherenceDocument?: string;
}

function keyReport(source: KeySource, key: PublicKeyEntry): KeyReport {
  return {
    source: source.kind,
    path: source.location,
    ...(source.pulledFrom ? { pulledFrom: source.pulledFrom } : {}),
    keyId: key.keyId,
    fingerprint: publicKeyFingerprint(key.publicKeyBase64),
    status: key.status,
    createdAt: key.createdAt,
    ...(key.expiresAt !== undefined ? { expiresAt: key.expiresAt } : {}),
    ...(key.revokedAt !== undefined ? { revokedAt: key.revokedAt } : {}),
  };
}

/** Where the keys came from, as one human line. */
function keySourceLine(report: KeyReport): string {
  let from: string;
  if (report.source === 'manifest') {
    from = '--manifest';
  } else if (report.pulledFrom) {
    from = `per-user cache, pulled from ${clean(report.pulledFrom.url)} at ${clean(report.pulledFrom.fetchedAt)}`;
  } else {
    from = 'per-user cache; the URL it came from is not recorded';
  }
  return `  Keys from:   ${clean(report.path)} (${from})`;
}

/** Human lines naming the manifest and the signing key, every value cleaned. */
function keyLines(report: KeyReport): string[] {
  const until = report.expiresAt !== undefined ? `until ${clean(report.expiresAt)}` : '(no expiry given)';
  return [
    keySourceLine(report),
    `  Signing key: ${clean(report.keyId)} (${clean(report.status)})`,
    `  Key window:  from ${clean(report.createdAt)} ${until}`,
    `  Fingerprint: ${clean(report.fingerprint)}`,
    chalk.dim('  Trust rests on this fingerprint: compare it with one the issuer publishes.'),
  ];
}

const MAX_VALUE_CHARS = 200;

function displayValue(value: unknown): string {
  const text = typeof value === 'string' ? (value === '' ? '""' : value) : JSON.stringify(value) ?? String(value);
  return text.length > MAX_VALUE_CHARS
    ? `${text.slice(0, MAX_VALUE_CHARS)}... (${text.length} characters)`
    : text;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * Human lines for what the signature covers and what it does not, every value cleaned. The
 * fields not covered are all listed, never cut: their count first, then the fields of the
 * certificate format, then any field the format does not have.
 */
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
  const entry = (e: Coverage['notCovered'][number]): [string, string] => [clean(e.path), clean(displayValue(e.value))];
  const known = coverage.notCovered.filter((e) => e.known).map(entry);
  const extra = coverage.notCovered.filter((e) => !e.known).map(entry);
  const width = Math.min(36, Math.max(0, ...[...covered, ...known, ...extra].map(([path]) => path.length)));
  const line = ([path, value]: [string, string]) => `    ${path.padEnd(width)}  ${value}`;

  const lines = ['  Covered by the signature:', ...covered.map(line), ''];
  lines.push(
    chalk.yellow(
      `  Not covered by the signature (could have been changed after signing): ` +
        plural(coverage.notCovered.length, 'field', 'fields')
    )
  );
  if (certificate.schemaVersion !== CERTIFICATE_SCHEMA_VERSION_V3) {
    lines.push(
      chalk.dim(
        '    (v1 and v2 sign only the findings, the method versions and, in v2, the source lineage; ' +
          'v3 also signs analysisId, issuedAt and the document hashes)'
      )
    );
  }
  lines.push(...known.map(line));
  if (extra.length > 0) {
    lines.push(`    Not part of the certificate format: ${plural(extra.length, 'field', 'fields')}`);
    lines.push(...extra.map(line));
  }
  return lines;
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
    return {
      manifest: cached.manifest,
      source: {
        kind: 'cache',
        location: cached.path,
        ...(cached.pulledFrom ? { pulledFrom: cached.pulledFrom } : {}),
      },
    };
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
  try {
    // 1. Load certificate
    let certBytes: Buffer;
    try {
      certBytes = await readFile(options.cert);
    } catch (error) {
      exitWithError(
        `Failed to read certificate file: ${options.cert}`,
        error,
        1,
        globalOpts.json
      );
    }

    // Strict UTF-8 first: bytes that are not UTF-8 fail here, never read as U+FFFD.
    let certificate: AnyAnalysisCertificate;
    try {
      certificate = parseCertificateJson(decodeUtf8Strict(certBytes)) as AnyAnalysisCertificate;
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
    // signature (step 5) proves that bound hash authentic — so a verifier must also confirm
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

    // 4a. Get the public key the certificate names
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

    // 5. Verify the signature. Only its one canonical encoding is accepted: a signature that
    // decodes to the same bytes from other text, or whose S is not below the group order,
    // fails here rather than passing as a second form of the same signature.
    const signatureB64 = certificate.verification.signature.signatureB64;
    const encodingProblem = signatureEncodingProblem(signatureB64);
    if (encodingProblem !== null) {
      exitWithError(
        `Signature is not in canonical form: ${encodingProblem}`,
        { key: report },
        3,
        globalOpts.json
      );
    }
    if (!verifySignature(reconstructed, signatureB64, key.publicKeyBase64)) {
      exitWithError('Signature verification failed', { key: report }, 3, globalOpts.json);
    }

    // 6. Was the key valid when the certificate says it was issued? A revoked key fails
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

    // 6a. (--check-coherence, v3 only) Offline document↔certificate coherence. The cert is
    // verified (root + hashes + embed + signature) at this point; coherence additionally
    // proves the certified canonical text + evidence spans match a SUPPLIED document. Every
    // failure from here on still reports the signing key, as a pass does.
    let coherenceChecked = false;
    if (options.checkCoherence) {
      if (certificate.schemaVersion !== CERTIFICATE_SCHEMA_VERSION_V3) {
        exitWithError(
          '--check-coherence requires an analysis.cert.v3 certificate',
          { schemaVersion: certificate.schemaVersion, key: report },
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
          { textExtractorVersion: v3cert.document.textExtractorVersion, key: report },
          1,
          globalOpts.json
        );
      }
      // Read the ORIGINAL document BYTES (not decoded text) so coherence can verify
      // documentHash + byteSize against the raw bytes, then decode them as the issuer does
      // for the canonicalTextHash + span checks.
      let documentBytes: Buffer;
      try {
        documentBytes = await readFile(options.checkCoherence);
      } catch (error) {
        exitWithError(
          `Failed to read coherence document: ${options.checkCoherence}`,
          { error: error instanceof Error ? error.message : String(error), key: report },
          1,
          globalOpts.json
        );
      }
      const coherence = checkCoherence(documentBytes, v3cert);
      if (!coherence.coherent) {
        const details =
          coherence.details !== null && typeof coherence.details === 'object'
            ? { ...(coherence.details as Record<string, unknown>), key: report }
            : { key: report };
        exitWithError(coherence.error ?? 'Coherence check failed', details, 3, globalOpts.json);
      }
      coherenceChecked = true;
    }

    // 7. Qualifications of the pass, said first in every output mode.
    const isV3 = certificate.schemaVersion === CERTIFICATE_SCHEMA_VERSION_V3;
    const legacyGap = `${certificate.schemaVersion} does not sign analysisId, issuedAt or any document field`;
    const warnings: string[] = [];
    if (validity.revoked) {
      warnings.push(
        `The signing key is revoked (revokedAt: ${validity.revokedAt ?? 'not given in the manifest'}); ` +
          'accepted only because of --allow-revoked, as a historical check. It cannot tell a genuine old ' +
          'certificate from one signed after the revocation with a stolen key and a backdated issuedAt, ' +
          "because issuedAt is the signer's word"
      );
    }
    if (!isV3) {
      warnings.push(
        `${legacyGap}, so the key-validity check compared the key's dates with an issuedAt the signature does not cover`
      );
    }
    if (key.status === 'retiring') {
      warnings.push('The signing key is retiring');
    }
    if (isV3 && (certificate as AnalysisCertificateV3).claimLevel === CLAIM_LEVEL_PIPELINE_REPRODUCIBLE) {
      warnings.push(
        'claimLevel pipeline_reproducible is the issuer\'s claim, and this verifier does not check it: nothing here reruns the analysis'
      );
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
      result.coherenceDocument = resolve(options.checkCoherence as string);
    }

    // A pass sets the exit code and returns rather than exiting at once, so a long listing
    // written to a pipe is never cut short.
    if (globalOpts.json) {
      console.log(toJson(result));
      setExitCode(0);
      return;
    }

    // Human output, built whole before any of it is printed: if building it failed, no
    // verdict would have been printed ahead of the failure. Every certificate- or
    // manifest-derived value goes through clean(). A pass with a qualification never gets an
    // unqualified headline, and --quiet still prints the headline, every qualification, the
    // coherence result, where the keys came from and the fingerprint: it leaves out only the
    // field lists.
    const lines: string[] = [];
    if (validity.revoked) {
      lines.push(chalk.yellow('! Signature and hashes check out, but the signing key is revoked'));
    } else if (!isV3) {
      lines.push(chalk.yellow(`! Signature and hashes check out, but ${clean(legacyGap)}`));
    } else {
      // The signature never speaks for every field, and with --quiet nobody sees the list of the
      // others, so the first line already says how many there are.
      const open = coverage.notCovered.length;
      const rest = open === 0 ? '' : `. ${plural(open, 'field is', 'fields are')} not signed and could have been changed`;
      lines.push(chalk.green('✓ Certificate verification successful') + chalk.yellow(rest));
    }
    for (const warning of warnings) lines.push(chalk.yellow(`  ! ${clean(warning)}`));
    // A revoked key accepted by --allow-revoked never gets an unqualified "Verified:" label.
    const checkedLabel = validity.revoked ? 'Checked:     ' : 'Verified:    ';
    const coherenceLine = coherenceChecked
      ? `  ${checkedLabel} review-record coherence against ${clean(resolve(options.checkCoherence as string))}`
      : null;

    if (globalOpts.quiet) {
      if (coherenceLine) lines.push(coherenceLine);
      lines.push(keySourceLine(report));
      lines.push(`  Fingerprint: ${clean(report.fingerprint)}`);
    } else {
      // Scope what this CLI run actually proved: "artifact integrity" for every version; v3
      // adds an explicit claimLevel and the --check-coherence flag for review-record
      // verification. Pipeline reproducibility is never proved here. See docs/certificates.md.
      lines.push(`  Schema:       ${clean(certificate.schemaVersion)}`);
      lines.push(
        `  ${checkedLabel} artifact integrity ` +
          chalk.dim(
            isV3
              ? '(the signature over the root, and the findings, core and ledger hashes recomputed from this file)'
              : '(the signature over the root, and the findings and core hashes recomputed from this file)'
          )
      );
      if (coherenceLine) lines.push(coherenceLine);
      lines.push(
        '  Not verified: pipeline reproducibility ' +
          chalk.dim('(the analysis was not rerun; see docs/certificates.md)')
      );
      lines.push('', ...keyLines(report), '', ...coverageLines(coverage, certificate));
    }

    console.log(lines.join('\n'));
    setExitCode(0);
  } catch (error) {
    exitWithError('Verification failed', error, 1, globalOpts.json);
  }
}
