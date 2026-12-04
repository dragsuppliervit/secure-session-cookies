import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 60_000,
  retries: 0,
  workers: 1,
  use: {
    channel: 'chrome',
    baseURL: process.env.E2E_BASE_URL ?? 'https://hassp.localhost:8443',
    ignoreHTTPSErrors: false,
    headless: true,
    viewport: { width: 1280, height: 720 },
  },
});
