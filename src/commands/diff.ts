/**
 * Diff Command
 *
 * Compares two certificates as written. It checks the structure of both files but no
 * signature and no hash, so run `verify` on both first; the output says so.
 *
 * It reports:
 * - structural drift: the stored core hash or document hash differs (exit 5);
 * - the finding counts (claims, assumptions, contradictions and questions);
 * - whether findingsCore differs in any way, and with --verbose which finding IDs were added,
 *   removed or changed (same ID, different content);
 * - a warning when the findings and the stored core hashes disagree, which means at least
 *   one file would fail `verify`.
 *
 * Exit Codes:
 * - 0: No structural drift
 * - 1: Generic error
 * - 2: Schema validation failed
 * - 5: Structural drift detected
 */

import { readFile } from 'fs/promises';
import chalk from 'chalk';
import { validateCertificateStructure, type AnyAnalysisCertificate } from '../lib/schema.js';
import { parseCertificateJson } from '../lib/certificate-json.js';
import { diffCertificates, DriftType, type FindingCounts } from '../lib/diff.js';
import { clean, printFailure, toJson } from '../lib/output.js';

export interface DiffOptions {
  from: string;
  to: string;
  verbose?: boolean;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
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
  printFailure(json, {}, message, details, code);
  process.exit(code);
}

/**
 * Load a certificate file and check its structure (read as strict JSON, like verify).
 */
async function loadCertificate(
  path: string,
  label: string,
  json: boolean
): Promise<AnyAnalysisCertificate> {
  let content: string;
  try {
    content = await readFile(path, 'utf-8');
  } catch (error) {
    exitWithError(`Failed to read ${label} certificate: ${path}`, error, 1, json);
  }

  let certificate: AnyAnalysisCertificate;
  try {
    certificate = parseCertificateJson(content) as AnyAnalysisCertificate;
  } catch (error) {
    exitWithError(`Failed to parse ${label} certificate JSON`, error, 2, json);
  }

  const validation = validateCertificateStructure(certificate);
  if (!validation.valid) {
    exitWithError(
      `${label} certificate schema validation failed`,
      validation.errors,
      2,
      json
    );
  }

  return certificate;
}

function countsLine(from: FindingCounts, to: FindingCounts): string {
  return (['claims', 'assumptions', 'contradictions', 'questions'] as const)
    .map((kind) => `${kind} ${from[kind]} → ${to[kind]}`)
    .join(', ');
}

/**
 * Diff command implementation.
 */
export async function diffCommand(
  options: DiffOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  try {
    // 1. Load both certificates
    const fromCert = await loadCertificate(options.from, 'source', globalOpts.json ?? false);
    const toCert = await loadCertificate(options.to, 'target', globalOpts.json ?? false);

    // 2. Perform diff
    const diff = diffCertificates(fromCert, toCert, options.verbose);

    // 3. Output results
    if (globalOpts.json) {
      console.log(toJson(diff));
    } else if (!globalOpts.quiet) {
      if (diff.driftType === DriftType.None) {
        console.log(chalk.green('✓ No structural drift: the stored core hashes and document hashes are the same'));
      } else {
        console.log(chalk.red('✗ Structural drift: the stored core hash or document hash differs'));
      }
      console.log(chalk.dim('  diff compares the files as written and checks no signature or hash: run verify on both.'));
      console.log('');

      console.log(chalk.dim('Details:'));
      console.log(`  Stored core hash differs:     ${formatBool(diff.details.coreHashChanged)}`);
      console.log(`  Stored document hash differs: ${formatBool(diff.details.documentChanged)}`);
      console.log(`  findingsCore differs:         ${formatBool(diff.details.findingsContentChanged)}`);
      console.log(`  Finding counts:               ${countsLine(diff.counts.from, diff.counts.to)}`);
      console.log(`  Engine version differs:       ${formatBool(diff.details.engineVersionChanged)}`);
      console.log(`  Prompt-set version differs:   ${formatBool(diff.details.promptVersionChanged)}`);
      if (diff.findingsDisagreeWithHashes) {
        console.log('');
        console.log(
          chalk.yellow(
            '! The findings and the stored core hashes disagree, so at least one of these files ' +
              'would fail verify: its findings are not the ones its hashes commit to.'
          )
        );
      }

      // Verbose findings diff, matched by ID. Finding IDs come from the certificates: clean()
      // them like every other value.
      if (diff.findingsDiff) {
        console.log('');
        console.log(chalk.dim('Findings, matched by ID:'));
        const ids = (list: string[]) => list.map(clean).join(', ');
        let total = 0;
        for (const [kind, change] of Object.entries(diff.findingsDiff)) {
          total += change.added.length + change.removed.length + change.changed.length;
          if (change.added.length > 0) console.log(`  Added ${kind}: ${ids(change.added)}`);
          if (change.removed.length > 0) console.log(`  Removed ${kind}: ${ids(change.removed)}`);
          if (change.changed.length > 0) {
            console.log(`  Changed ${kind} (same ID, different content): ${ids(change.changed)}`);
          }
        }
        if (total === 0) {
          console.log('  No finding added, removed or changed');
        }
      }
    }

    // 4. Exit with appropriate code
    process.exitCode = diff.driftType === DriftType.Structural ? 5 : 0;
  } catch (error) {
    exitWithError('Diff failed', error, 1, globalOpts.json ?? false);
  }
}

/**
 * Format boolean for display.
 */
function formatBool(value: boolean): string {
  return value ? chalk.red('yes') : chalk.green('no');
}
