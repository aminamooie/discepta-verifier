/**
 * Diff Command
 *
 * Certificate comparison with drift detection.
 *
 * Compares two certificates and classifies drift:
 * - structural: core findings or document changed
 * - narrative: only counts/phrasing changed
 * - none: certificates are equivalent
 *
 * Exit Codes:
 * - 0: No drift (or narrative-only)
 * - 1: Generic error
 * - 2: Schema validation failed
 * - 5: Structural drift detected
 */

import { readFile } from 'fs/promises';
import chalk from 'chalk';
import {
  validateCertificateStructure,
  type AnalysisCertificate,
} from '../lib/schema.js';
import { diffCertificates, DriftType } from '../lib/diff.js';

export interface DiffOptions {
  from: string;
  to: string;
  verbose?: boolean;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
}

interface DiffResult {
  driftType: string;
  structuralDrift: boolean;
  narrativeDrift: boolean;
  details: {
    coreHashChanged: boolean;
    findingsCountChanged: boolean;
    engineVersionChanged: boolean;
    promptVersionChanged: boolean;
    documentChanged: boolean;
  };
  findingsDiff?: {
    addedClaims: string[];
    removedClaims: string[];
    addedAssumptions: string[];
    removedAssumptions: string[];
    addedContradictions: string[];
    removedContradictions: string[];
    addedQuestions: string[];
    removedQuestions: string[];
  };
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
 * Load and validate a certificate file.
 */
async function loadCertificate(
  path: string,
  label: string,
  json: boolean
): Promise<AnalysisCertificate> {
  let content: string;
  try {
    content = await readFile(path, 'utf-8');
  } catch (error) {
    exitWithError(`Failed to read ${label} certificate: ${path}`, error, 1, json);
  }

  let certificate: AnalysisCertificate;
  try {
    certificate = JSON.parse(content);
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

    // 3. Build result
    const result: DiffResult = {
      driftType: diff.driftType,
      structuralDrift: diff.structuralDrift,
      narrativeDrift: diff.narrativeDrift,
      details: diff.details,
    };

    if (diff.findingsDiff) {
      result.findingsDiff = diff.findingsDiff;
    }

    // 4. Output results
    if (globalOpts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (!globalOpts.quiet) {
      // Header
      if (diff.driftType === DriftType.None) {
        console.log(chalk.green('✓ No drift detected'));
      } else if (diff.driftType === DriftType.Narrative) {
        console.log(chalk.yellow('⚠️  Narrative drift detected'));
      } else {
        console.log(chalk.red('✗ Structural drift detected'));
      }

      console.log('');

      // Details
      console.log(chalk.dim('Details:'));
      console.log(`  Core hash changed: ${formatBool(diff.details.coreHashChanged)}`);
      console.log(`  Document changed: ${formatBool(diff.details.documentChanged)}`);
      console.log(`  Findings count changed: ${formatBool(diff.details.findingsCountChanged)}`);
      console.log(`  Engine version changed: ${formatBool(diff.details.engineVersionChanged)}`);
      console.log(`  Prompt version changed: ${formatBool(diff.details.promptVersionChanged)}`);

      // Verbose findings diff
      if (diff.findingsDiff) {
        console.log('');
        console.log(chalk.dim('Findings Changes:'));

        if (diff.findingsDiff.addedClaims.length > 0) {
          console.log(`  Added claims: ${diff.findingsDiff.addedClaims.join(', ')}`);
        }
        if (diff.findingsDiff.removedClaims.length > 0) {
          console.log(`  Removed claims: ${diff.findingsDiff.removedClaims.join(', ')}`);
        }
        if (diff.findingsDiff.addedAssumptions.length > 0) {
          console.log(`  Added assumptions: ${diff.findingsDiff.addedAssumptions.join(', ')}`);
        }
        if (diff.findingsDiff.removedAssumptions.length > 0) {
          console.log(`  Removed assumptions: ${diff.findingsDiff.removedAssumptions.join(', ')}`);
        }
        if (diff.findingsDiff.addedContradictions.length > 0) {
          console.log(`  Added contradictions: ${diff.findingsDiff.addedContradictions.join(', ')}`);
        }
        if (diff.findingsDiff.removedContradictions.length > 0) {
          console.log(`  Removed contradictions: ${diff.findingsDiff.removedContradictions.join(', ')}`);
        }
        if (diff.findingsDiff.addedQuestions.length > 0) {
          console.log(`  Added questions: ${diff.findingsDiff.addedQuestions.join(', ')}`);
        }
        if (diff.findingsDiff.removedQuestions.length > 0) {
          console.log(`  Removed questions: ${diff.findingsDiff.removedQuestions.join(', ')}`);
        }

        const totalChanges =
          diff.findingsDiff.addedClaims.length +
          diff.findingsDiff.removedClaims.length +
          diff.findingsDiff.addedAssumptions.length +
          diff.findingsDiff.removedAssumptions.length +
          diff.findingsDiff.addedContradictions.length +
          diff.findingsDiff.removedContradictions.length +
          diff.findingsDiff.addedQuestions.length +
          diff.findingsDiff.removedQuestions.length;

        if (totalChanges === 0) {
          console.log('  No individual findings changed');
        }
      }
    }

    // 5. Exit with appropriate code
    if (diff.driftType === DriftType.Structural) {
      process.exit(5);
    }
    process.exit(0);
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
