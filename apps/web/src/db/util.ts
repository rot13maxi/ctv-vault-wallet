// Repository boundary validation (Task 015 frozen repository contract):
// every repository method validates its inputs at the boundary and throws a
// typed `RepositoryError`, writing nothing, on a violation.

export class RepositoryError extends Error {
  constructor(readonly field: string, readonly reason: string) {
    super(`repository error: ${field} ${reason}`);
    this.name = 'RepositoryError';
  }
}

export const VAULT_ID_RE = /^[0-9a-f]{64}$/;
export const FINGERPRINT_RE = /^[0-9a-f]{8}$/;

export function assertVaultId(vaultId: string): void {
  if (typeof vaultId !== 'string' || !VAULT_ID_RE.test(vaultId)) {
    throw new RepositoryError('vaultId', 'must be a lowercase 64-character hex string');
  }
}

export function assertFingerprint(fp: string): void {
  if (typeof fp !== 'string' || !FINGERPRINT_RE.test(fp)) {
    throw new RepositoryError('masterFingerprint', 'must be an 8-character lowercase hex string');
  }
}

export function assertRole(role: number): void {
  if (!Number.isInteger(role) || role < 0 || role > 5) {
    throw new RepositoryError('role', 'must be an integer in 0..5');
  }
}

export function assertSafeInteger(value: number, field: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RepositoryError(field, 'must be a nonnegative safe integer');
  }
}

export function assertSettingInteger(value: number, field: string, min: number, max: number): void {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new RepositoryError(field, `must be an integer in ${min}..=${max}`);
  }
}

export function assertBaseUrl(url: string): void {
  if (typeof url !== 'string' || url.length === 0) {
    throw new RepositoryError('baseUrl', 'must be a non-empty string');
  }
}
