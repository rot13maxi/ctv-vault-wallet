/// <reference types="vitest/config" />
import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const html = (name: string) => fileURLToPath(new URL(name, import.meta.url));

// Frozen origin/proxy contract (Task 015): the services are Axum processes on
// 127.0.0.1:3100 (gateway) and 127.0.0.1:3101 (guardian). A same-origin proxy
// is configured for BOTH `server` and `preview`: `/__gateway` -> GATEWAY_ORIGIN
// and `/__guardian` -> GUARDIAN_ORIGIN, each with `changeOrigin: false`,
// `ws: false`, and a path rewrite stripping the prefix. The two origins are
// read from `process.env.LATCH_GATEWAY_ORIGIN` / `LATCH_GUARDIAN_ORIGIN` at
// config load, defaulting to the ports above. In this mode every response
// header — including `x-latch-stream-id` and `x-request-id` — is readable
// without CORS configuration.
const GATEWAY_ORIGIN = process.env.LATCH_GATEWAY_ORIGIN ?? 'http://127.0.0.1:3100';
const GUARDIAN_ORIGIN = process.env.LATCH_GUARDIAN_ORIGIN ?? 'http://127.0.0.1:3101';

const serviceProxy = {
  '/__gateway': {
    target: GATEWAY_ORIGIN,
    changeOrigin: false,
    ws: false,
    rewrite: (p: string) => p.replace(/^\/__gateway/, ''),
  },
  '/__guardian': {
    target: GUARDIAN_ORIGIN,
    changeOrigin: false,
    ws: false,
    rewrite: (p: string) => p.replace(/^\/__guardian/, ''),
  },
};

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: serviceProxy,
  },
  preview: {
    proxy: serviceProxy,
  },
  build: {
    rollupOptions: {
      input: {
        // The shipped app page plus a test-only second entry
        // (`wasm-parity.html`) that the Playwright WASM-parity spec navigates
        // to so it can drive the real generated WASM bindings in a real
        // browser through the shipped `?url` asset loading path. The entry is
        // never linked from the product UI.
        main: html('index.html'),
        'wasm-parity': html('wasm-parity.html'),
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: './src/test/setup.ts',
    css: false,
    // Unit/component tests live under src; e2e specs are Playwright's territory.
    include: ['src/**/*.test.{ts,tsx}'],
    exclude: ['e2e/**', 'node_modules/**'],
    testTimeout: 20_000,
    hookTimeout: 20_000,
  },
});
