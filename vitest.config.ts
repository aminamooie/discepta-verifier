import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['src/**/*.test.ts'],
    // Builds dist/ from the current source once, before any test: the subprocess tests run
    // the built CLI, never the TypeScript source.
    globalSetup: ['src/__tests__/setup/build-cli.ts'],
    // Half the cores: the subprocess tests start the built CLI up to 18 times each, and with
    // a worker on every core they starve each other on a busy machine.
    maxWorkers: '50%',
    // A limit that catches a hang, not a speed target: on a machine loaded by other work, one
    // test's 18 starts of the CLI took 20.2 s alone.
    testTimeout: 60_000,
  },
});
