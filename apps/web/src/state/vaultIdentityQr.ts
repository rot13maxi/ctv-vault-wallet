// Task 030: the compact "registration/identity" QR payload DESIGN.md §22.2
// names, distinct from (and no substitute for) the full recovery kit. A
// single vault's manifest JSON measures ~19.7KB -- roughly 7x a QR code's
// absolute maximum capacity even at the lowest error-correction level -- so
// this deliberately encodes only enough to identify and cross-verify a
// specific vault against a separately-held full kit export, not to recover
// funds on its own.

import type { ManifestRow } from '../db/types';

export interface VaultIdentityPayload {
  schemaVersion: 1;
  kind: 'latch_vault_identity';
  vaultId: string;
  policyId: string;
  manifestHash: string;
  network: ManifestRow['network'];
  birthdayHeight: number | null;
  label: string;
}

export function buildVaultIdentityPayload(manifest: ManifestRow): VaultIdentityPayload {
  return {
    schemaVersion: 1,
    kind: 'latch_vault_identity',
    vaultId: manifest.vaultId,
    policyId: manifest.policyId,
    manifestHash: manifest.manifestHash,
    network: manifest.network,
    birthdayHeight: manifest.birthdayHeight,
    label: manifest.label,
  };
}

export function vaultIdentityPayloadJson(manifest: ManifestRow): string {
  return JSON.stringify(buildVaultIdentityPayload(manifest));
}
