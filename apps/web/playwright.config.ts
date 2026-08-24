import { defineConfig } from '@playwright/test';

// Browser E2E validation for the workspace-bootstrap shell. Launches the built
// web app (a production `vite build` is required before this runs — `just e2e`
// performs it) at a real Chromium viewport of 390x844, together with the real
// mock services (e2e/mock-services.mjs) on the frozen gateway/guardian ports
// 3100/3101 that the preview proxy forwards `/__gateway` and `/__guardian` to.
// A control server on 3199 lets specs mutate mock behavior.
export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 90_000,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
  },
  webServer: {
    command: 'node e2e/mock-services.mjs & pnpm build && pnpm preview',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
