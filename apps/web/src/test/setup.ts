import '@testing-library/jest-dom/vitest';
import { webcrypto } from 'node:crypto';
import 'fake-indexeddb/auto';

// Frozen crypto availability contract (Task 015): `crypto.subtle` is a real
// platform primitive in every environment. jsdom does not provide it, so under
// Vitest we install Node's `webcrypto` — but ONLY when `crypto.subtle` is
// absent. The app itself contains no shim, no fallback, and no polyfill; the
// real-browser Playwright specs prove the same code paths run with no shim at
// all.
if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
  Object.defineProperty(globalThis, 'crypto', {
    value: webcrypto,
    configurable: true,
    writable: true,
  });
}

// jsdom does not implement `window.scrollTo`; stub it (the app calls it on
// every navigation).
if (typeof window !== 'undefined' && typeof window.scrollTo !== 'function') {
  window.scrollTo = () => undefined;
}
