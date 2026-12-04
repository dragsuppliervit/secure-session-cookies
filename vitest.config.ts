import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@hassp/protocol': path.resolve(rootDir, 'packages/hassp-protocol/src/index.ts'),
      '@hassp/client-sdk': path.resolve(rootDir, 'packages/hassp-client/src/index.ts'),
    },
  },
  test: {
    testTimeout: 30_000,
    hookTimeout: 30_000,
    fileParallelism: false,
  },
});
