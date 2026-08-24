// Task 028 required tests: the recovery-kit staleness signal.

import { describe, it, expect } from 'vitest';
import { computeRecoveryStaleness } from './recoveryStaleness';

describe('recovery-kit staleness (required tests)', () => {
  it('never exported and zero vaults is not stale (nothing to export yet)', () => {
    expect(computeRecoveryStaleness([], null)).toEqual({ stale: false });
  });

  it('never exported and at least one vault is stale ("export your first kit")', () => {
    expect(computeRecoveryStaleness(['a'], null)).toEqual({
      stale: true,
      reason: 'never_exported',
    });
  });

  it('exported with the current vault set is not stale', () => {
    expect(computeRecoveryStaleness(['a', 'b'], ['a', 'b'])).toEqual({ stale: false });
  });

  it('exported, order-independent, is not stale', () => {
    expect(computeRecoveryStaleness(['b', 'a'], ['a', 'b'])).toEqual({ stale: false });
  });

  it('exported, then a new vault created, is stale and names the new vault', () => {
    expect(computeRecoveryStaleness(['a', 'b', 'c'], ['a', 'b'])).toEqual({
      stale: true,
      reason: 'new_vaults',
      newVaultIds: ['c'],
    });
  });

  it('exported, then the recorded set is reset to include every current vault, is not stale again', () => {
    expect(computeRecoveryStaleness(['a', 'b', 'c'], ['a', 'b', 'c'])).toEqual({ stale: false });
  });

  it('exported with an empty exported set and current vaults is stale', () => {
    expect(computeRecoveryStaleness(['a'], [])).toEqual({
      stale: true,
      reason: 'new_vaults',
      newVaultIds: ['a'],
    });
  });

  it('exported and zero current vaults is not stale', () => {
    expect(computeRecoveryStaleness([], ['a', 'b'])).toEqual({ stale: false });
  });
});
