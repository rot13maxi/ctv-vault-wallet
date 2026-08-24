// SHA-256 via the platform `crypto.subtle`. No hand-written SHA-256 anywhere
// in this task — the platform primitive is the audited one (Task 015 frozen
// contract). `crypto.subtle` exists in browsers on secure contexts and in
// Node >= 18 as `webcrypto`; the test setup installs it under jsdom only when
// absent, and the app itself never shims it.

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  // Copy into an ArrayBuffer-backed view so the value satisfies `BufferSource`
  // under TS 5.7's generic typed arrays.
  const buf = new Uint8Array(bytes);
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return new Uint8Array(digest);
}
