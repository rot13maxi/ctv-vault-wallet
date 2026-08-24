import { defineConfig } from '@playwright/test';

// Dedicated Playwright project for `just web-live-smoke` (Task 015 frozen
// "Live behavior"). The harness (`e2e-live/live-smoke.mjs`) starts the real
// node-gateway and guardian binaries on ephemeral ports plus the Vite preview
// server (whose same-origin proxies forward `/__gateway` and `/__guardian` to
// them) and runs this project. It is NOT part of `just e2e` and NOT part of
// `just check`.
//
// No `webServer` here: the harness owns the full lifecycle (services, preview,
// and teardown). The ports are passed through the LIVE_* environment
// variables; `LIVE_REPORT` names the evidence-report path the spec writes.

const previewPort = process.env.LIVE_PREVIEW_PORT ?? '4173';

export default defineConfig({
  testDir: './e2e-live',
  fullyParallel: false,
  workers: 1,
  timeout: 180_000,
  reporter: [['list']],
  use: {
    baseURL: `http://127.0.0.1:${previewPort}`,
    viewport: { width: 390, height: 844 },
  },
});
