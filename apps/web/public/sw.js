/* Latch service worker (Task 015 frozen PWA contract; hand-written, no
 * Workbox).
 *
 * THE ABSOLUTE RULE: the fetch handler returns `fetch(request)` untouched —
 * no cache read, no cache write, no respondWith of a cached value — whenever
 * ANY of the following holds:
 *   - the request URL's origin differs from the app's origin; or
 *   - the request URL's path starts with `/v1/`, `/__gateway`, or
 *     `/__guardian`; or
 *   - the request URL's path equals `/healthz`; or
 *   - the request's `Accept` header contains `text/event-stream`; or
 *   - the request method is not `GET`.
 * Everything else is cache-first against the shell cache with a network
 * fallback. This structurally makes it impossible to cache a service
 * response (DESIGN.md §21.8: the worker may cache the shell but must NEVER
 * imply fresh chain state while offline).
 *
 * The WASM asset is not precached; it is cached opportunistically on first
 * successful fetch into `latch-wasm-v1`.
 *
 * Updates never activate mid-session: no `skipWaiting()` here, and the page
 * never calls `clients.claim()` automatically. When a new worker reaches
 * `waiting`, the app shows a "Reload to update" Notice; only that action
 * posts `{type:'SKIP_WAITING'}`, handled below.
 */

const SHELL_CACHE = 'latch-shell-v1';
const WASM_CACHE = 'latch-wasm-v1';

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(SHELL_CACHE);
      // The built app shell plus the manifest and the two icons.
      await cache.addAll([
        '/',
        '/index.html',
        '/manifest.webmanifest',
        '/icon-192.png',
        '/icon-512.png',
      ]);
      // The hashed JS and CSS entry assets are referenced from the shell HTML;
      // discover and precache them (the WASM asset is deliberately excluded).
      try {
        const response = await fetch('/');
        if (response.ok) {
          const html = await response.text();
          const assetUrls = Array.from(
            html.matchAll(/(?:src|href)="([^"]+\.(?:js|css))"/g),
            (m) => m[1],
          );
          await cache.addAll(assetUrls);
        }
      } catch {
        // Install still succeeds with the static shell; assets are cached on
        // first successful fetch.
      }
    })(),
  );
});

self.addEventListener('activate', (event) => {
  // No clients.claim(): a new worker does not take over active clients.
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k !== SHELL_CACHE && k !== WASM_CACHE)
          .map((k) => caches.delete(k)),
      );
    })(),
  );
});

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

function isExcluded(url) {
  const path = url.pathname;
  if (url.origin !== self.location.origin) return true;
  if (path.startsWith('/v1/')) return true;
  if (path.startsWith('/__gateway') || path.startsWith('/__guardian')) return true;
  if (path === '/healthz') return true;
  return false;
}

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);

  const accept = req.headers.get('accept') || '';
  const notGet = req.method !== 'GET';
  const isEventStream = accept.includes('text/event-stream');

  // THE ABSOLUTE RULE.
  if (isExcluded(url) || isEventStream || notGet) {
    return; // untouched: default network fetch, no cache involvement
  }

  // Navigation requests fall back to the cached /index.html when offline.
  if (req.mode === 'navigate') {
    event.respondWith(
      (async () => {
        try {
          return await fetch(req);
        } catch {
          const cache = await caches.open(SHELL_CACHE);
          const cached = await cache.match('/index.html');
          return cached || Response.error();
        }
      })(),
    );
    return;
  }

  // Everything else: cache-first against the shell cache with a network
  // fallback; WASM is cached opportunistically into its own cache.
  event.respondWith(
    (async () => {
      const cacheName = url.pathname.endsWith('.wasm') ? WASM_CACHE : SHELL_CACHE;
      const cache = await caches.open(cacheName);
      const cached = await cache.match(req);
      if (cached) return cached;
      try {
        const fresh = await fetch(req);
        if (fresh.ok) cache.put(req, fresh.clone());
        return fresh;
      } catch {
        return Response.error();
      }
    })(),
  );
});
