// Task 030 required tests: the vault-identity QR payload builder.

import { describe, it, expect } from 'vitest';
import { buildVaultIdentityPayload, vaultIdentityPayloadJson } from './vaultIdentityQr';
import type { ManifestRow } from '../db/types';

function manifest(overrides: Partial<ManifestRow> = {}): ManifestRow {
  return {
    vaultId: 'a'.repeat(64),
    policyId: 'b'.repeat(64),
    manifestHash: 'c'.repeat(64),
    manifestJson: '{"policy":{}}',
    network: 'regtest',
    birthdayHeight: 123,
    label: 'My savings',
    createdAtUnixMs: 1000,
    verifiedAtUnixMs: 1000,
    ...overrides,
  };
}

describe('buildVaultIdentityPayload (required tests)', () => {
  it('maps every frozen field exactly off the manifest, nothing else', () => {
    const m = manifest();
    expect(buildVaultIdentityPayload(m)).toEqual({
      schemaVersion: 1,
      kind: 'latch_vault_identity',
      vaultId: m.vaultId,
      policyId: m.policyId,
      manifestHash: m.manifestHash,
      network: m.network,
      birthdayHeight: m.birthdayHeight,
      label: m.label,
    });
  });

  it('a null birthdayHeight is carried through as null, not coerced', () => {
    const m = manifest({ birthdayHeight: null });
    expect(buildVaultIdentityPayload(m).birthdayHeight).toBeNull();
  });

  it('JSON.stringify output parses back to an equal object', () => {
    const m = manifest();
    const json = vaultIdentityPayloadJson(m);
    expect(JSON.parse(json)).toEqual(buildVaultIdentityPayload(m));
  });

  it('two different manifests produce different payloads (no field aliasing)', () => {
    const a = manifest({ vaultId: 'a'.repeat(64), label: 'Vault A' });
    const b = manifest({ vaultId: 'd'.repeat(64), label: 'Vault B' });
    expect(vaultIdentityPayloadJson(a)).not.toBe(vaultIdentityPayloadJson(b));
  });

  it('a signet manifest carries the real network through, not a hardcoded default', () => {
    const m = manifest({ network: 'signet' });
    expect(buildVaultIdentityPayload(m).network).toBe('signet');
  });
});
