/**
 * Helpers for tests that run the BUILT CLI (dist/index.js) as a child process, with the same
 * node binary that runs the tests. setup/build-cli.ts builds dist/ before any test runs.
 */

import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The package root (where package.json lives). */
export const ROOT = fileURLToPath(new URL('../../../', import.meta.url));

/** The published bin: package.json "bin": { "discepta-verifier": "./dist/index.js" }. */
export const DIST_ENTRY = join(ROOT, 'dist', 'index.js');

export interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

export interface CliOptions {
  /** Working directory for the child (default: the package root). */
  cwd?: string;
  /** Environment overrides; a value of undefined removes the variable. */
  env?: Record<string, string | undefined>;
}

/**
 * An empty per-user cache directory for this test process, so a key manifest the developer
 * pulled into their own cache can never change a test's outcome.
 */
const ISOLATED_CACHE_HOME = mkdtempSync(join(tmpdir(), 'discepta-verifier-cache-home-'));

/** Plain output (no colour codes, so tests can match messages exactly) and an isolated cache. */
function childEnv(overrides: CliOptions['env'] = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FORCE_COLOR: '0',
    XDG_CACHE_HOME: ISOLATED_CACHE_HOME,
  };
  delete env.NO_COLOR;
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) delete env[name];
    else env[name] = value;
  }
  return env;
}

/** Run `node dist/index.js <args>` and wait for it. */
export function runCli(args: string[], options: CliOptions = {}): CliResult {
  const r = spawnSync(process.execPath, [DIST_ENTRY, ...args], {
    cwd: options.cwd ?? ROOT,
    encoding: 'utf-8',
    env: childEnv(options.env),
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

/**
 * Same as runCli, without blocking this process: for tests that serve HTTP from the test
 * process while the CLI runs.
 */
export function runCliAsync(args: string[], options: CliOptions = {}): Promise<CliResult> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [DIST_ENTRY, ...args], {
      cwd: options.cwd ?? ROOT,
      env: childEnv(options.env),
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf-8');
    child.stderr.setEncoding('utf-8');
    child.stdout.on('data', (chunk: string) => (stdout += chunk));
    child.stderr.on('data', (chunk: string) => (stderr += chunk));
    child.on('error', reject);
    child.on('close', (status) => resolvePromise({ status, stdout, stderr }));
  });
}
