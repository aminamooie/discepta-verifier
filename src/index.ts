#!/usr/bin/env node
/**
 * Discepta Verifier CLI
 *
 * Command-line tool for verifying, offline, the Ed25519-signed analysis
 * certificates of Discepta, a product that stress-tests and repairs
 * consequential documents with AI agents.
 *
 * Verification scope (see docs/certificates.md):
 *   - "verify" checks ARTIFACT INTEGRITY for analysis.cert v1, v2 and v3: the
 *     signature over the root hash, and the findings, core and (v3) candidate
 *     ledger hashes recomputed from the file. With `--check-coherence <doc>` it
 *     also checks a v3 certificate against the original document
 *     (REVIEW-RECORD COHERENCE).
 *   - "reproduce" (PIPELINE REPRODUCIBILITY) would need the original analysis
 *     pipeline rerun. It is a stub that always exits 2: this CLI cannot prove
 *     reproducibility.
 *
 * Commands:
 *   verify <certificate>      Verify a certificate's signature and hashes
 *   diff <from> <to>          Compare two certificates for drift
 *   keys list                 List public keys from a manifest, with fingerprints
 *   keys pull --url <url>     Fetch a key manifest into the per-user cache
 *   reproduce <certificate>   [stub] Pipeline reproducibility — not available
 *
 * Keys come from `verify --manifest <file>` or from the per-user cache that only
 * `keys pull --url` writes; never from the current directory.
 *
 * Global Options:
 *   --json                    Output in JSON format
 *   --quiet                   Print less (verify still prints its verdict, any
 *                             qualification, the key source and fingerprint)
 *   --no-network              Refuse network access (keys pull, keys list --url)
 *
 * Exit Codes:
 *   0 - Success
 *   1 - Generic or usage error
 *   2 - Schema validation failed (or "reproduce", which is not available)
 *   3 - Signature/hash verification failed
 *   4 - Signing key not valid at issuedAt (revoked, or outside its validity window)
 *   5 - Structural drift detected
 *   7 - Key manifest unreadable or invalid
 *   9 - No key manifest available, or a network error
 */

import { readFileSync } from 'node:fs';
import { Command, CommanderError } from 'commander';
import { verifyCommand, type VerifyOptions } from './commands/verify.js';
import { diffCommand, type DiffOptions } from './commands/diff.js';
import {
  keysListCommand,
  keysPullCommand,
  type KeysListOptions,
  type KeysPullOptions,
} from './commands/keys.js';
import { reproduceCommand, type ReproduceOptions } from './commands/reproduce.js';
import {
  allowClosedPipes,
  CommandExit,
  exitWhenWritten,
  finishedCode,
  printFailure,
  type ExitCode,
  type GlobalOptions,
} from './lib/output.js';

allowClosedPipes();

// dist/index.js → ../package.json, which npm always ships with the package.
const { version } = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf-8')
) as { version: string };

const program = new Command();

// Commander's own failures (a missing argument or option value, an unknown option or command,
// no command at all) are reported like every other failure: "✗" and the message on stderr, or
// one JSON object on stdout under --json. So Commander throws instead of exiting
// (exitOverride), and what it would write to stderr, its error line or the usage it shows when
// no command is given, is kept for stopCode (below) instead of written. Both are set before any
// command is added, because each command copies them when it is created. --help and --version
// still print to stdout and end with 0.
let commanderText = '';
program.exitOverride();
program.configureOutput({
  writeErr: (text) => {
    commanderText += text;
  },
});

// Configure program with global options
// NOTE: --no-network uses Commander's negation pattern:
// Commander creates a 'network' option defaulting to true,
// and sets it to false when --no-network is passed.
// Commands should check: globalOpts.network === false
program
  .name('discepta-verifier')
  .description(
    'Verify Discepta analysis certificates offline. ' +
    'Checks ARTIFACT INTEGRITY (the signature, and the hashes recomputed from ' +
    'the file). Does NOT check PIPELINE REPRODUCIBILITY: the analysis is not ' +
    'rerun. See docs/certificates.md for what each claim level proves.'
  )
  .version(version)
  .option('--json', 'Output in JSON format')
  .option(
    '--quiet',
    'Print less: verify still prints its verdict, every qualification, where the keys came from and the fingerprint'
  )
  .option('--no-network', 'Refuse network access (keys pull, keys list --url); verify never uses the network');

// ============================================================================
// verify
// ============================================================================

program
  .command('verify')
  .description(
    'Verify a certificate file (artifact integrity: the signature, and the ' +
    'hashes recomputed from the file). Pipeline reproducibility is NOT ' +
    'checked here.'
  )
  .argument('<certificate>', 'Path to certificate JSON file')
  .option(
    '--manifest <file>',
    'Key manifest to trust (default: the per-user cache written by "keys pull --url")'
  )
  .option(
    '--allow-revoked',
    'Historical check: accept a revoked signing key if issuedAt is before its revokedAt ' +
      '(a revoked key otherwise fails with exit code 4)'
  )
  .option(
    '--check-coherence <doc>',
    'Re-extract canonical text from <doc> and verify v3 review-record coherence ' +
      '(text-passthrough-v1 sources only)'
  )
  .action(
    async (
      certificate: string,
      options: { manifest?: string; allowRevoked?: boolean; checkCoherence?: string }
    ) => {
      const globalOpts = program.opts() as GlobalOptions;
      const verifyOpts: VerifyOptions = {
        cert: certificate,
        manifest: options.manifest,
        allowRevoked: options.allowRevoked,
        checkCoherence: options.checkCoherence,
      };
      await verifyCommand(verifyOpts, globalOpts);
    }
  );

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
  .description(
    'List every key in the per-user cache, a manifest file or a URL, with its fingerprint, ' +
      'marking expired and revoked keys'
  )
  .option('--manifest <file>', 'Show this manifest file instead of the per-user cache')
  .option('--url <url>', 'Show the manifest at this URL instead (https; nothing is cached)')
  .action(async (options: { manifest?: string; url?: string }) => {
    const globalOpts = program.opts() as GlobalOptions;
    const listOpts: KeysListOptions = {
      manifest: options.manifest,
      url: options.url,
    };
    await keysListCommand(listOpts, globalOpts);
  });

keysCommand
  .command('pull')
  .description('Fetch a key manifest and cache it for verify (there is no default URL)')
  .requiredOption('--url <url>', 'Manifest URL (https; plain http only for localhost)')
  .action(async (options: { url: string }) => {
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

/**
 * Whether this run asked for JSON output. The program reads its own options (--json among
 * them) from every argument before a "--", wherever they stand and whatever comes before
 * them, and before any command reads its arguments: so this is known for every usage error a
 * command reports.
 */
function jsonRequested(): boolean {
  return (program.opts() as GlobalOptions).json === true;
}

/**
 * The code to exit with after an error stopped the run, reporting the error first unless a
 * command has already reported it (CommandExit).
 */
function stopCode(error: unknown): ExitCode {
  if (error instanceof CommandExit) return error.code;
  if (error instanceof CommanderError) {
    // --help and --version have printed their text: not a failure.
    if (error.exitCode === 0) return 0;
    // A usage failure, exit 1.
    if (error.code === 'commander.help') {
      // No command given (`discepta-verifier` or `discepta-verifier keys` alone), or `help`
      // named a command there is not: the details are the usage Commander shows, by line.
      printFailure(jsonRequested(), 'Missing or unknown command', commanderText.trimEnd().split('\n'), 1);
      return 1;
    }
    // Commander's message starts "error: ", and a suggestion such as "(Did you mean
    // verify?)" may follow on a line of its own.
    const [first, ...rest] = error.message.replace(/^error: /, '').split('\n');
    const message = first.charAt(0).toUpperCase() + first.slice(1);
    printFailure(jsonRequested(), message, rest.join(' '), 1);
    return 1;
  }
  printFailure(jsonRequested(), 'Unexpected error', error, 1);
  return 1;
}

let code: ExitCode;
try {
  await program.parseAsync();
  code = finishedCode();
} catch (error) {
  code = stopCode(error);
}
// Every run, pass or failure, ends here, and only once its output is written: exiting while
// output is still queued for a pipe would cut it short.
await exitWhenWritten(code);
