import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import { appStore } from './state/singleton';
import './index.css';

void appStore.init().then(() => {
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  );
});

// Task 018 testability handle: expose the app store so the recovery-live
// harness (and the fresh validator, per tasks/018-recovery-kit.md criterion
// 6) can call the underlying state-layer signing entry point from the browser
// console to prove a watch-only vault refuses structurally before any unlock
// session or network call. Not part of the UI; never a secret.
(window as unknown as Record<string, unknown>).__latchStore = appStore;

// The service worker is registered ONLY in production; it is never registered
// in the dev server, so the dev proxy path is never shadowed by a cached
// response. Updates never activate mid-session: when a new worker reaches
// `waiting`, the app shows the "Reload to update" Notice, and only that
// action posts `{type:'SKIP_WAITING'}`.
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').then((reg) => {
      reg.addEventListener('updatefound', () => {
        const newWorker = reg.installing;
        if (!newWorker) return;
        newWorker.addEventListener('statechange', () => {
          if (newWorker.state === 'installed' && navigator.serviceWorker.controller) {
            appStore.notifyUpdateAvailable();
          }
        });
      });
    });
  });
}
