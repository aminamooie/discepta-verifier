#!/usr/bin/env node
/**
 * Discepta Verifier CLI
 *
 * Command-line tool for verifying Discepta analysis certificates offline,
 * using Ed25519 signatures.
 *
 * Verification scope (see docs/certificates.md):
 *   - "verify" checks ARTIFACT INTEGRITY for analysis.cert v1, v2 and v3
 *     (signature + hash chain + findingsCore/lineage rederivation, and the
 *     embedded candidate ledger for v3). With `--check-coherence <doc>` it
 *     also checks a v3 certificate against the original document
 *     (REVIEW-RECORD COHERENCE).
 *   - "reproduce" (PIPELINE REPRODUCIBILITY) would need the original analysis
 *     pipeline rerun. It is a stub that always exits 2: this CLI cannot prove
 *     reproducibility.
 *
 * Commands:
 *   verify <certificate>      Verify a certificate's signature and hashes
 *   diff <from> <to>          Compare two certificates for drift
 *   keys list                 List public keys from manifest
 *   keys pull                 Fetch and cache latest key manifest
 *   reproduce <certificate>   [stub] Pipeline reproducibility — not available
 *
 * Global Options:
 *   --json                    Output in JSON format
 *   --quiet                   Suppress non-essential output
 *   --no-network              Offline mode (use cached keys only)
 *   --key-file <path>         Use specific key manifest file
 *
 * Exit Codes:
 *   0 - Success
 *   1 - Generic error
 *   2 - Schema validation failed (or "reproduce", which is not available)
 *   3 - Signature/hash verification failed
 *   5 - Structural drift detected
 *   7 - Key manifest schema error
 *   9 - Network error
 */

import { readFileSync } from 'node:fs';
import { Command } from 'commander';
import { verifyCommand, type VerifyOptions, type GlobalOptions } from './commands/verify.js';
import { diffCommand, type DiffOptions } from './commands/diff.js';
import {
  keysListCommand,
  keysPullCommand,
  type KeysListOptions,
  type KeysPullOptions,
} from './commands/keys.js';
import { reproduceCommand, type ReproduceOptions } from './commands/reproduce.js';

// dist/index.js → ../package.json, which npm always ships with the package.
const { version } = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf-8')
) as { version: string };

const program = new Command();

// Configure program with global options
// NOTE: --no-network uses Commander's negation pattern:
// Commander creates a 'network' option defaulting to true,
// and sets it to false when --no-network is passed.
// Commands should check: globalOpts.network === false
program
  .name('discepta-verifier')
  .description(
    'Verify Discepta analysis certificates offline. ' +
    'Checks ARTIFACT INTEGRITY (signature + hash chain + finding/lineage ' +
    'rederivation). Does NOT check PIPELINE REPRODUCIBILITY — the LLM is not ' +
    'rerun. See docs/certificates.md for what each claim level proves.'
  )
  .version(version)
  .option('--json', 'Output in JSON format')
  .option('--quiet', 'Suppress non-essential output')
  .option('--no-network', 'Offline mode (use cached keys only)')
  .option('--key-file <path>', 'Use specific key manifest file');

// ============================================================================
// verify
// ============================================================================

program
  .command('verify')
  .description(
    'Verify a certificate file (artifact integrity: signature + hash chain + ' +
    'findingsCore/lineage rederivation). Pipeline reproducibility is NOT ' +
    'checked here.'
  )
  .argument('<certificate>', 'Path to certificate JSON file')
  .option('--strict', 'Fail on revoked keys (exit code 3)')
  .option(
    '--check-coherence <doc>',
    'Re-extract canonical text from <doc> and verify v3 review-record coherence ' +
      '(text-passthrough-v1 sources only)'
  )
  .action(async (certificate: string, options: { strict?: boolean; checkCoherence?: string }) => {
    const globalOpts = program.opts() as GlobalOptions;
    const verifyOpts: VerifyOptions = {
      cert: certificate,
      strict: options.strict,
      checkCoherence: options.checkCoherence,
    };
    await verifyCommand(verifyOpts, globalOpts);
  });

// ============================================================================
// diff
// ============================================================================

program
  .command('diff')
  .description('Compare two certificates and detect drift')
  .argument('<from>', 'Path to source certificate')
  .argument('<to>', 'Path to target certificate')
  .option('-v, --verbose', 'Show detailed findings diff')
  .action(async (from: string, to: string, options: { verbose?: boolean }) => {
    const globalOpts = program.opts() as GlobalOptions;
    const diffOpts: DiffOptions = {
      from,
      to,
      verbose: options.verbose,
    };
    await diffCommand(diffOpts, globalOpts);
  });

// ============================================================================
// keys
// ============================================================================

const keysCommand = program
  .command('keys')
  .description('Key manifest management');

keysCommand
  .command('list')
  .description('List public keys from manifest')
  .option('--source <source>', 'Source: network, cache, or file', 'network')
  .option('--file <path>', 'Manifest file path (when source=file)')
  .option('--show-expired', 'Include expired keys')
  .action(async (options: { source?: string; file?: string; showExpired?: boolean }) => {
    const globalOpts = program.opts() as GlobalOptions;
    const listOpts: KeysListOptions = {
      source: options.source as 'network' | 'cache' | 'file' | undefined,
      file: options.file,
      showExpired: options.showExpired,
    };
    await keysListCommand(listOpts, globalOpts);
  });

keysCommand
  .command('pull')
  .description('Fetch and cache latest key manifest')
  .option('--url <url>', 'Override manifest URL')
  .action(async (options: { url?: string }) => {
    const globalOpts = program.opts() as GlobalOptions;
    const pullOpts: KeysPullOptions = {
      url: options.url,
    };
    await keysPullCommand(pullOpts, globalOpts);
  });

// ============================================================================
// reproduce (stub)
// ============================================================================

program
  .command('reproduce')
  .description('Pipeline reproducibility — NOT AVAILABLE (always exits 2).')
  .argument('<certificate>', 'Path to certificate JSON file')
  .action(async (certificate: string) => {
    const globalOpts = program.opts() as GlobalOptions;
    const reproduceOpts: ReproduceOptions = { cert: certificate };
    await reproduceCommand(reproduceOpts, globalOpts);
  });

// ============================================================================
// Parse and Execute
// ============================================================================

program.parse();
