// The URL-rewrite seam and per-client fetcher (Task 015 frozen origin/proxy/
// URL-rewrite contract).
//
// The generated `ApiClient` constructs `new URL(opts.path, this.baseUrl)`; an
// absolute path discards a base path, so `new URL('/v1/network',
// 'http://host/__gateway/')` resolves to `http://host/v1/network` and cannot
// reach a prefixed proxy on its own. Frozen resolution: each client is
// constructed with `SENTINEL_BASE = 'http://latch.invalid/'` and the injected
// fetcher performs the rewrite itself:
//
//   1. parse the incoming URL; assert its origin is exactly
//      `http://latch.invalid` and throw a typed `ClientMisconfigured` error
//      otherwise (a bug that skipped the rewrite must fail loudly, and
//      `.invalid` is reserved by RFC 6761 so it can never resolve);
//   2. rebuild the target as `new URL(u.pathname.slice(1) + u.search,
//      resolvedBaseUrl)` where `resolvedBaseUrl` is normalized to end in
//      exactly one `/`;
//   3. attach `Authorization: Bearer <token>` when a token is configured for
//      that client, and never otherwise;
//   4. attach Accept-Language-free, cookie-free, credential-free defaults:
//      `credentials: 'omit'`, `cache: 'no-store'`, `redirect: 'error'`;
//   5. call the real `fetch`.
//
// `/healthz` is never sent a bearer token by either client (both services
// leave it open and unauthenticated).

export const SENTINEL_BASE = 'http://latch.invalid/';

/** Typed misconfiguration: a request reached the fetcher unrewritten. */
export class ClientMisconfigured extends Error {
  constructor(readonly origin: string) {
    super(
      `client misconfigured: a request reached the fetcher with origin ${origin}; ` +
        'expected the sentinel base http://latch.invalid/',
    );
    this.name = 'ClientMisconfigured';
  }
}

/** Normalize a base URL so it ends in exactly one `/`. */
export function normalizeBaseUrl(baseUrl: string): string {
  const url = new URL(baseUrl);
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return url.toString();
}

/**
 * Build the injected fetcher for one client. `token` is that client's own
 * bearer token (empty string = none). Returns the real `fetch`-shaped
 * function.
 */
export function makeFetcher(resolvedBaseUrl: string, token: string): typeof fetch {
  const base = normalizeBaseUrl(resolvedBaseUrl);
  const sentinelOrigin = new URL(SENTINEL_BASE).origin;
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const incoming = new URL(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
    if (incoming.origin !== sentinelOrigin) {
      throw new ClientMisconfigured(incoming.origin);
    }
    const target = new URL(incoming.pathname.slice(1) + incoming.search, base);
    const headers = new Headers(init?.headers);
    // `/healthz` is unauthenticated on both services; never send a token (the
    // proxied path is `<prefix>/healthz`, hence the suffix check).
    if (token && !target.pathname.endsWith('/healthz')) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    return fetch(target.toString(), {
      ...init,
      headers,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
  };
}
