// Task 016 required test 20: draft repository invariants. `graphRequest` and
// `origins` round-trip byte-identically; every input validator rejects and
// writes nothing; a unique-index violation is a typed `RepositoryError`; no
// module outside `src/db/` references `indexedDB` (asserted here and by the
// source-level gate).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { openDatabase, closeDatabase, databaseName } from './connection';
import { metaRepo } from './metaRepo';
import { draftRepo } from './draftRepo';
import { RepositoryError } from './util';
import type { VaultDraftRow } from './types';

const GUARDIAN_KEY = '11'.repeat(32);

function makeRow(overrides: Partial<VaultDraftRow> = {}): Parameters<typeof draftRepo.put>[0] {
  return {
    draftId: 'ab'.repeat(32),
    network: 'regtest',
    label: 'Vault 0',
    status: 'awaiting_funding',
    keyIndex: 0,
    graphRequest: JSON.stringify({ network: 'regtest', protectedOutpoint: 'deadbeef'.repeat(8) + ':0', protectedAmountSat: 250000 }),
    origins: JSON.stringify({ withdrawal: { masterFingerprint: '73c5da0a', path: "m/86'/1'/0'/3/0" } }),
    protectedScriptPubKey: '5120' + '22'.repeat(32),
    protectedAddress: 'bcrt1p' + '23'.repeat(28),
    protectedAmountSat: 250000,
    safetySource: 'guardian_allocation',
    safetyAddress: null,
    safetyAllocationId: null,
    guardianBaseUrl: 'http://127.0.0.1:3101/',
    guardianXonlyPublicKey: GUARDIAN_KEY,
    birthdayHeight: 0,
    fundingWatchId: null,
    fundingSource: null,
    fundingTxid: null,
    fundingVout: null,
    fundingAmountSat: null,
    vaultId: null,
    createdAtUnixMs: 1,
    updatedAtUnixMs: 1,
    lastError: null,
    ...overrides,
  } as VaultDraftRow;
}

beforeEach(async () => {
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('draft repository invariants (test 20)', () => {
  it('graphRequest and origins round-trip byte-identically', async () => {
    const row = makeRow();
    await draftRepo.put(row);
    const loaded = await draftRepo.get(row.draftId);
    expect(loaded).not.toBeNull();
    expect(loaded!.graphRequest).toBe(row.graphRequest);
    expect(loaded!.origins).toBe(row.origins);
    // Reload (close + reopen) for a true durability check.
    closeDatabase();
    await openDatabase('regtest');
    const reloaded = await draftRepo.get(row.draftId);
    expect(reloaded!.graphRequest).toBe(row.graphRequest);
    expect(reloaded!.origins).toBe(row.origins);
  });

  it('every input validator rejects and writes nothing', async () => {
    const bad = [
      makeRow({ draftId: 'not-hex' }),
      makeRow({ keyIndex: -1 }),
      makeRow({ graphRequest: '' }),
      makeRow({ origins: '' }),
      makeRow({ protectedScriptPubKey: '' }),
      makeRow({ protectedAmountSat: 0 }),
      makeRow({ safetySource: 'bad' as never }),
      makeRow({ guardianXonlyPublicKey: 'zz' }),
      makeRow({ fundingVout: 0x1_0000_0000 }),
      makeRow({ fundingTxid: 'nothex' }),
      makeRow({ vaultId: 'bad' }),
      makeRow({ birthdayHeight: -1 }),
    ];
    for (const row of bad) {
      await expect(draftRepo.put(row)).rejects.toBeInstanceOf(RepositoryError);
    }
    expect(await draftRepo.getAll()).toHaveLength(0);
  });

  it('a unique-index violation on byProtectedScript is a typed RepositoryError', async () => {
    const row = makeRow();
    await draftRepo.put(row);
    const dup = makeRow({ draftId: 'cd'.repeat(32) });
    // Same protectedScriptPubKey -> unique-index violation.
    await expect(draftRepo.put(dup)).rejects.toBeInstanceOf(RepositoryError);
    expect(await draftRepo.get('cd'.repeat(32))).toBeNull();
  });

  it('the byProtectedScript index lookup and byStatus list work', async () => {
    const a = makeRow({ draftId: 'aa'.repeat(32) });
    const b = makeRow({
      draftId: 'bb'.repeat(32),
      protectedScriptPubKey: '5120' + '55'.repeat(32),
      status: 'funded',
      fundingTxid: 'ab'.repeat(32),
      fundingVout: 0,
      fundingAmountSat: 250000,
      fundingSource: 'external',
    });
    await draftRepo.put(a);
    await draftRepo.put(b);
    expect((await draftRepo.getByProtectedScript(a.protectedScriptPubKey))?.draftId).toBe(a.draftId);
    const awaiting = await draftRepo.listByStatus('awaiting_funding');
    expect(awaiting.map((d) => d.draftId)).toEqual([a.draftId]);
    const funded = await draftRepo.listByStatus('funded');
    expect(funded.map((d) => d.draftId)).toEqual([b.draftId]);
  });

  it('no module outside src/db/ references indexedDB', () => {
    const walk = (dir: string, out: string[] = []): string[] => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p, out);
        else if (/\.(ts|tsx)$/.test(name) && !/\.test\.(ts|tsx)$/.test(name)) out.push(p);
      }
      return out;
    };
    const src = join(process.cwd(), 'src');
    for (const p of walk(src)) {
      const rel = p.replace(src + '/', '');
      if (rel.startsWith('db/')) continue;
      const text = readFileSync(p, 'utf8');
      expect(/indexedDB|IDBDatabase|IDBTransaction/.test(text), rel).toBe(false);
    }
  });
});
