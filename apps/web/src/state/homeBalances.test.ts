// Task 029 required tests: Home's balance-aggregation computation.

import { describe, it, expect } from 'vitest';
import { computeHomeBalances } from './homeBalances';
import type { ManifestRow, VaultDraftRow } from '../db/types';

function manifest(vaultId: string, amountSat: number): ManifestRow {
  return {
    vaultId,
    policyId: 'p'.repeat(64),
    manifestHash: 'h'.repeat(64),
    manifestJson: JSON.stringify({ policy: { protectedAmountSat: amountSat } }),
    network: 'regtest',
    birthdayHeight: 0,
    label: `Vault ${vaultId}`,
    createdAtUnixMs: 0,
    verifiedAtUnixMs: 0,
  };
}

function vault(vaultId: string, amountSat: number, viewState: string | null) {
  return { viewState, manifest: manifest(vaultId, amountSat) };
}

function draft(draftId: string, amountSat: number, status: VaultDraftRow['status']): VaultDraftRow {
  return {
    draftId,
    network: 'regtest',
    label: `Draft ${draftId}`,
    status,
    keyIndex: 0,
    graphRequest: '{}',
    origins: '{}',
    protectedScriptPubKey: '5120' + '00'.repeat(32),
    protectedAddress: 'bcrt1p' + '0'.repeat(58),
    protectedAmountSat: amountSat,
    safetySource: 'guardian_allocation',
    safetyAddress: null,
    safetyAllocationId: null,
    guardianBaseUrl: '',
    guardianXonlyPublicKey: '',
    birthdayHeight: 0,
    fundingWatchId: null,
    fundingSource: null,
    fundingTxid: null,
    fundingVout: null,
    fundingAmountSat: null,
    vaultId: null,
    createdAtUnixMs: 0,
    updatedAtUnixMs: 0,
    lastError: null,
  };
}

describe('Home balance aggregation (required tests)', () => {
  it('the empty wallet is every balance 0, not null', () => {
    const b = computeHomeBalances([], [], 0);
    expect(b).toEqual({
      protectedSat: 0,
      protectingSat: 0,
      withdrawingSat: 0,
      totalSat: 0,
      protectedCount: 0,
      protectingCount: 0,
      withdrawingCount: 0,
    });
  });

  it('sums each of the three categories independently over every view state in play', () => {
    const vaults = [
      vault('a', 100_000, 'protected'),
      vault('b', 50_000, 'protected'),
      vault('c', 10_000, 'securing_mempool'),
      vault('d', 20_000, 'securing_confirmed'),
      vault('e', 30_000, 'unknown'),
      vault('f', 40_000, null),
      vault('g', 5_000, 'withdrawal_mempool'),
      vault('h', 6_000, 'cooling_locked'),
      vault('i', 7_000, 'cooling_ready'),
    ];
    const b = computeHomeBalances(vaults, [], 0);
    expect(b.protectedSat).toBe(150_000);
    expect(b.protectedCount).toBe(2);
    expect(b.protectingSat).toBe(100_000); // 10k+20k+30k+40k
    expect(b.protectingCount).toBe(4);
    expect(b.withdrawingSat).toBe(18_000); // 5k+6k+7k
    expect(b.withdrawingCount).toBe(3);
  });

  it('drafts contribute to Protecting only when awaiting_funding or funded', () => {
    const drafts = [
      draft('d1', 1_000, 'awaiting_funding'),
      draft('d2', 2_000, 'funded'),
      draft('d3', 3_000, 'promoted'),
      draft('d4', 4_000, 'abandoned'),
    ];
    const b = computeHomeBalances([], drafts, 0);
    expect(b.protectingSat).toBe(3_000);
    expect(b.protectingCount).toBe(2);
  });

  it('the Protecting amount and count always describe the identical vault/draft set', () => {
    const vaults = [
      vault('a', 10_000, 'securing_mempool'),
      vault('b', 20_000, 'protected'),
      vault('c', 30_000, 'withdrawal_mempool'),
    ];
    const drafts = [draft('d1', 5_000, 'funded'), draft('d2', 6_000, 'promoted')];
    const b = computeHomeBalances(vaults, drafts, 0);
    // Exactly vault a (securing_mempool) + draft d1 (funded) contribute.
    expect(b.protectingSat).toBe(15_000);
    expect(b.protectingCount).toBe(2);
  });

  it('Total balance is the sum of all four displayed amounts, including Spending', () => {
    const vaults = [
      vault('a', 100_000, 'protected'),
      vault('b', 10_000, 'securing_mempool'),
      vault('c', 5_000, 'withdrawal_mempool'),
    ];
    const b = computeHomeBalances(vaults, [], 250_000);
    expect(b.totalSat).toBe(250_000 + 100_000 + 10_000 + 5_000);
  });

  it('a malformed manifest JSON contributes 0, never throws', () => {
    const bad: ManifestRow = { ...manifest('x', 0), manifestJson: 'not json' };
    const b = computeHomeBalances([{ viewState: 'protected', manifest: bad }], [], 0);
    expect(b.protectedSat).toBe(0);
    expect(b.protectedCount).toBe(1);
  });
});
