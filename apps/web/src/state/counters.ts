// The derivation-counter allocation (Task 016 frozen key-allocation
// contract). `derivationCounters` is `{role, nextIndex, updatedAtUnixMs}` and
// nothing has ever written it before this task.
//
// Frozen allocation: every vault draft allocates ONE shared index `i` across
// all of its roles (spending 2, withdrawal 3, phone-cancel 4), not a separate
// index per role. Executed inside a single `readwrite` transaction over
// `derivationCounters` before anything else in draft creation:
//   1. read the rows for roles 2, 3, 4 (a missing row reads `nextIndex: 0`);
//   2. `i = max(nextIndex(2), nextIndex(3), nextIndex(4))`;
//   3. write `nextIndex = i + 1` for all three roles, with updatedAtUnixMs;
//   4. `i` is the draft's `keyIndex`.
//
// Taking the maximum and advancing all three together makes the three roles
// share one index forever (manifest origin paths `.../2/i`, `.../3/i`,
// `.../4/i` are one vault) and makes index reuse impossible even if a partial
// write ever occurred. The counter advances at DRAFT CREATION, never at
// promotion — a draft that is abandoned or never funded BURNS its index
// permanently. `i` is bounded at `0..=0x7FFF_FFFE`; exhaustion is a typed
// refusal, never a wraparound.

import { inTransaction, requestResult } from '../db/connection';
import { RepositoryError } from '../db/util';
import type { DerivationCounterRow } from '../db/types';

export const ALLOCATE_MAX_INDEX = 0x7fff_fffe;
/** The three roles that share one index per vault: spending, withdrawal,
 * phone-cancel. */
export const ALLOCATED_ROLES = [2, 3, 4] as const;

export class DerivationExhaustedError extends Error {
  constructor() {
    super('derivation index exhausted: no further vaults can be created');
    this.name = 'DerivationExhaustedError';
  }
}

export const counterRepo = {
  /**
   * Allocate the next shared derivation index `i` in one `readwrite`
   * transaction over `derivationCounters`, advancing all three roles together
   * to `i + 1`. The effect survives any later failure in draft creation — a
   * burned index is the frozen, deliberate cost of never reusing one. Throws
   * `DerivationExhaustedError` at `0x7FFF_FFFE` exhaustion.
   */
  async allocateSharedIndex(nowUnixMs: number = Date.now()): Promise<number> {
    return inTransaction(['derivationCounters'], 'readwrite', async (tx) => {
      const store = tx.objectStore('derivationCounters');
      const read = async (role: number): Promise<number> => {
        const row = (await requestResult(store.get(role))) as DerivationCounterRow | undefined;
        return row?.nextIndex ?? 0;
      };
      const current = await Promise.all(ALLOCATED_ROLES.map((r) => read(r)));
      const i = Math.max(...current);
      if (i > ALLOCATE_MAX_INDEX) {
        throw new DerivationExhaustedError();
      }
      for (const role of ALLOCATED_ROLES) {
        store.put({ role, nextIndex: i + 1, updatedAtUnixMs: nowUnixMs });
      }
      return i;
    });
  },

  /**
   * Task 020: allocate `count` consecutive shared indices `[i, i+1, …,
   * i+count-1]` in ONE `readwrite` transaction over `derivationCounters`,
   * extending `allocateSharedIndex`'s exact algorithm to N indices: read
   * roles 2/3/4's current `nextIndex` once, `i = max(...)`, write
   * `nextIndex = i + count` for all three roles, return the ascending batch.
   *
   * This is Task 019's frozen principle — N drafts (buckets) created in the
   * same atomic operation each consume the next sequential index exactly as N
   * separate single-vault drafts would, in a single atomic write, in
   * ascending index order matching bucket order — made concrete. `count === 0`
   * is a valid no-op (returns `[]`, writes nothing) for the zero-bucket
   * degenerate case. The effect survives any later failure in the bucket-row
   * write; burned bucket indices are the frozen cost of never reusing one.
   * Throws `DerivationExhaustedError` when the batch would cross
   * `0x7FFF_FFFE`.
   */
  async allocateSharedIndices(
    count: number,
    nowUnixMs: number = Date.now(),
  ): Promise<number[]> {
    if (!Number.isSafeInteger(count) || count < 0) {
      throw new Error('allocateSharedIndices: count must be a nonnegative safe integer');
    }
    if (count === 0) return [];
    return inTransaction(['derivationCounters'], 'readwrite', async (tx) => {
      const store = tx.objectStore('derivationCounters');
      const read = async (role: number): Promise<number> => {
        const row = (await requestResult(store.get(role))) as DerivationCounterRow | undefined;
        return row?.nextIndex ?? 0;
      };
      const current = await Promise.all(ALLOCATED_ROLES.map((r) => read(r)));
      const i = Math.max(...current);
      if (i > ALLOCATE_MAX_INDEX || i + count - 1 > ALLOCATE_MAX_INDEX) {
        throw new DerivationExhaustedError();
      }
      for (const role of ALLOCATED_ROLES) {
        store.put({ role, nextIndex: i + count, updatedAtUnixMs: nowUnixMs });
      }
      return Array.from({ length: count }, (_, k) => i + k);
    });
  },

  /** Read the current per-role counters (test/introspection only). */
  async getAll(): Promise<DerivationCounterRow[]> {
    return inTransaction(['derivationCounters'], 'readonly', async (tx) => {
      const rows = await requestResult(tx.objectStore('derivationCounters').getAll());
      return rows as DerivationCounterRow[];
    });
  },

  /** Task 025: allocate the next index for a SINGLE role in its own
   * `readwrite` transaction over `derivationCounters` (the existing
   * single-index pattern Task 020's deposit engine uses privately for roles 0
   * and 1, made public here for `KeyRole::SpendingReceive` (role 6)). Reads
   * the row fresh, burns the index by writing `nextIndex + 1` in the same
   * transaction. Role 6's counter is independent of every other counter
   * (matching Task 020's `IngressExternal` counter precedent exactly). Throws
   * `DerivationExhaustedError` at `0x7FFF_FFFE` exhaustion. */
  async allocateRoleIndex(role: number, nowUnixMs: number = Date.now()): Promise<number> {
    if (!Number.isSafeInteger(role) || role < 0) {
      throw new Error('allocateRoleIndex: role must be a nonnegative safe integer');
    }
    return inTransaction(['derivationCounters'], 'readwrite', async (tx) => {
      const store = tx.objectStore('derivationCounters');
      const row = (await requestResult(store.get(role))) as DerivationCounterRow | undefined;
      const i = row?.nextIndex ?? 0;
      if (i > ALLOCATE_MAX_INDEX) {
        throw new DerivationExhaustedError();
      }
      store.put({ role, nextIndex: i + 1, updatedAtUnixMs: nowUnixMs });
      return i;
    });
  },
};

export { RepositoryError };
