// Task 028 — the recovery-kit staleness signal. Pure, deterministic: "has a
// manifest been added since the most recent export" (DESIGN.md's own stated
// trigger, "the kit gains new manifests as buckets are created" -- generalized
// to any new manifest, not only bucket-produced ones, since a direct-funded
// vault equally adds a manifest the kit does not yet contain).

export type RecoveryStaleness =
  | { stale: false }
  | { stale: true; reason: 'never_exported' }
  | { stale: true; reason: 'new_vaults'; newVaultIds: string[] };

/**
 * `currentVaultIds`: every `ManifestRow.vaultId` currently stored.
 * `exportedVaultIds`: the set recorded at the most recent export, or `null`
 * if this device has never exported a kit.
 */
export function computeRecoveryStaleness(
  currentVaultIds: string[],
  exportedVaultIds: string[] | null,
): RecoveryStaleness {
  if (exportedVaultIds === null) {
    return currentVaultIds.length === 0 ? { stale: false } : { stale: true, reason: 'never_exported' };
  }
  const exported = new Set(exportedVaultIds);
  const newVaultIds = currentVaultIds.filter((id) => !exported.has(id));
  if (newVaultIds.length === 0) return { stale: false };
  return { stale: true, reason: 'new_vaults', newVaultIds };
}
