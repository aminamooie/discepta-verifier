/**
 * Vitest global setup: build the CLI once, before any test runs.
 *
 * The subprocess tests run the BUILT entry point (dist/index.js, the package's `bin`), not
 * the TypeScript source, so they exercise the same native-ESM code a user installs. Building
 * here, from the current source and into an emptied dist/, keeps them from passing against a
 * stale build. This is the same compile `npm run build` runs.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));

export default function setup(): void {
  const require = createRequire(import.meta.url);
  const tsc = require.resolve('typescript/bin/tsc');

  rmSync(new URL('../../../dist', import.meta.url), { recursive: true, force: true });
  const build = spawnSync(process.execPath, [tsc, '-p', 'tsconfig.build.json'], {
    cwd: ROOT,
    encoding: 'utf-8',
  });
  if (build.status !== 0) {
    throw new Error(`CLI build failed (exit ${build.status}):\n${build.stdout}\n${build.stderr}`);
  }
  if (!existsSync(new URL('../../../dist/index.js', import.meta.url))) {
    throw new Error('CLI build finished but dist/index.js is missing');
  }
}
