// Which operations are idempotent reads (the ONLY operations the frozen
// error-handling contract allows to be retried automatically, and only on the
// frozen backoff). `retryable: true` on the wire NEVER triggers an automatic
// retry of a mutating request — broadcast, registration, cancellation, watch
// creation, faucet, and mining are retried only by explicit user action.

const IDEMPOTENT_READS = new Set([
  'getHealth',
  'getNetwork',
  'getTransaction',
  'getOutpoint',
  'listVaults',
  'getVault',
  'getProvider',
]);

export function isIdempotentRead(operation: string): boolean {
  return IDEMPOTENT_READS.has(operation);
}
