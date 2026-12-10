/**
 * Reproduce Command (stub)
 *
 * Reserves the verb for "pipeline reproducibility": rerunning the original
 * analysis pipeline (the recorded engineVersion / promptSetHash /
 * contractVersion / compilerVersion / normalizerVersion and model lineage)
 * against the same source document and confirming the resulting `core_hash`
 * matches. That needs the pipeline and its model at verification time, so it
 * cannot be an offline check, and this verifier does not perform it.
 *
 * See docs/certificates.md for what each claim level proves.
 *
 * Exit Codes:
 *   2 - "Not available" (this stub always exits 2)
 */

import chalk from 'chalk';
import type { GlobalOptions } from './verify.js';

export interface ReproduceOptions {
  cert: string;
}

export async function reproduceCommand(
  _options: ReproduceOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  const message = 'discepta-verifier reproduce: not available.';
  const detail =
    'Pipeline reproducibility (rerun the original pipeline and compare core_hash) ' +
    'cannot be checked offline, and this verifier does not check it. ' +
    'See docs/certificates.md.';

  if (globalOpts.json) {
    console.log(
      JSON.stringify(
        {
          valid: false,
          error: message,
          details: detail,
          exitCode: 2,
        },
        null,
        2
      )
    );
  } else {
    console.error(chalk.yellow(`! ${message}`));
    console.error(chalk.dim(`  ${detail}`));
  }
  process.exit(2);
}
