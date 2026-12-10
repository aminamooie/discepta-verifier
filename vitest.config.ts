import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['src/**/*.test.ts'],
    // Builds dist/ from the current source once, before any test: the subprocess tests run
    // the built CLI, never the TypeScript source.
    globalSetup: ['src/__tests__/setup/build-cli.ts'],
    testTimeout: 20_000,
  },
});
