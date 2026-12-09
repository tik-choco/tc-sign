import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.PORT || 4173);
const publishedBase = process.env.MISTSIGN_E2E_BASE_URL;
const baseURL = publishedBase || `http://127.0.0.1:${PORT}/tc-sign/`;
const base = new URL(baseURL);
if (!base.pathname.endsWith('/') || base.search || base.hash || base.username || base.password ||
    (base.protocol !== 'https:' && !(base.protocol === 'http:' && base.hostname === '127.0.0.1'))) {
  throw new Error('テスト対象のベース URL は末尾が / の HTTPS または 127.0.0.1 の HTTP URL にしてください。');
}

export default defineConfig({
  testDir: './tests',
  testMatch: publishedBase ? /(?:csp|verify)\.spec\.mjs$/ : undefined,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 1,
  timeout: 120_000,
  expect: {
    timeout: 30_000,
  },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  use: {
    baseURL: base.href,
    serviceWorkers: publishedBase ? 'block' : 'allow',
    trace: 'retain-on-failure',
  },
  webServer: publishedBase ? undefined : {
    command: 'node serve.mjs',
    url: base.href,
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
    {
      name: 'firefox',
      use: { ...devices['Desktop Firefox'] },
    },
    {
      name: 'webkit',
      use: { ...devices['Desktop Safari'] },
    },
    {
      name: 'webkit-iphone',
      use: { ...devices['iPhone 15'] },
    },
  ],
});
