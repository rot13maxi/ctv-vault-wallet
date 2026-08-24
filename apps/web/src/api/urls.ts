// URL helpers for the API client layer.

export function isAbsoluteUrl(value: string): boolean {
  return /^https?:\/\//i.test(value);
}

/** True when `baseUrl` is an absolute URL pointing at a DIFFERENT origin than
 * the app (the case where the services would need to send CORS headers). */
export function isCrossOriginAbsolute(baseUrl: string): boolean {
  try {
    const u = new URL(baseUrl);
    return isAbsoluteUrl(baseUrl) && u.origin !== window.location.origin;
  } catch {
    return false;
  }
}

/** Validate a configurable service base URL (frozen settings contract). */
export function validateBaseUrl(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'must parse as a URL';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return 'must use http: or https:';
  }
  return null;
}
