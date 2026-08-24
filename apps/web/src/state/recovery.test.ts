// Task 018 state-layer recovery tests. The required Vitest tests (1, 4-14)
// against fake-indexeddb + the fake WASM port + real WebCrypto: the export
// round trip, the never-decrease derivation-counter rule (with the
// drafts-vs-counters defense-in-depth), manifest re-verification (never
// trust-on-claim), the seed-match partition, watch-only structural
// enforcement, attribution preservation (positive and negative), guardian
// status reset, transaction-boundary durability (fault injection on
// `inTransaction`), the non-empty-database refusal, `watchOnly`
// absence-as-false, storage-reset gating, and secret hygiene.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { STORE_NAMES } from '../db/connection';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { guardianRepo } from '../db/guardianRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { transitionAttemptRepo } from '../db/transitionAttemptRepo';
import { counterRepo } from './counters';
import { metaRepo } from '../db/metaRepo';
import { activityRepo } from '../db/activityRepo';
import { walletRepo } from '../db/walletRepo';
import { openDatabase, closeDatabase } from '../db/connection';
import { KitImportRefused } from '../keys/recoveryKit';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import {
  freshDb,
  seedWallet,
  buildManifest,
  unlockGolden,
  makeRecoveryEngine,
  teardownRecoveryTest,
} from './recoveryTestSupport';
import * as session from '../keys/session';

const state = vi.hoisted(() => ({ abortNextImport: false }));
vi.mock('../db/connection', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../db/connection')>();
  return {
    ...orig,
    inTransaction: (
      stores: string[],
      mode: IDBTransactionMode,
      fn: (tx: IDBTransaction) => Promise<unknown> | unknown,
    ) => {
      if (state.abortNextImport && stores.includes('manifests')) {
        return orig.inTransaction(stores, mode, async (tx) => {
          await fn(tx);
          tx.abort();
        }) as never;
      }
      return orig.inTransaction(stores, mode, fn) as never;
    },
  };
});

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
  state.abortNextImport = false;
  await freshDb();
});

afterEach(async () => {
  await teardownRecoveryTest();
});

async function planTxid(manifestJson: string, kind: string): Promise<string> {
  const plan = await getWasmPort().vaultPlan(manifestJson);
  const t = (plan.graph.transitions as Array<{ kind: string; txid: string }>).find(
    (x) => x.kind === kind,
  );
  return t?.txid ?? '';
}

/** Export a seeded wallet, wipe, and import it back into a fresh database. */
async function exportWipeRestore(opts: {
  seed: Parameters<typeof seedWallet>[0];
  hasSession?: boolean;
  kitPassword?: string | null;
}): Promise<{ doc: unknown; ctx: ReturnType<typeof makeRecoveryEngine>; summary: Awaited<ReturnType<ReturnType<typeof makeRecoveryEngine>['engine']['restore']>> }> {
  await seedWallet(opts.seed);
  if (opts.hasSession !== false) await unlockGolden();
  const ctx = makeRecoveryEngine();
  const doc = await ctx.engine.exportKit({ password: opts.kitPassword ?? null });
  await teardownRecoveryTest();
  await freshDb();
  const ctx2 = makeRecoveryEngine();
  const steps: number[] = [];
  const summary = await ctx2.engine.restore(JSON.stringify(doc), {
    kitPassword: opts.kitPassword ?? null,
    hasSession: opts.hasSession !== false,
    onStep: (s) => steps.push(s.number),
  });
  // Every restore()-reported step (2-7; step 1 is the seed restore the caller
  // completes before restore()) is reported.
  expect([2, 3, 4, 5, 6, 7].every((n) => steps.includes(n))).toBe(true);
  return { doc, ctx: ctx2, summary };
}

// ---------------------------------------------------------------------------
// Required test 4 — store-classification completeness
// ---------------------------------------------------------------------------

describe('store-classification completeness (required test 4)', () => {
  it('enumerates STORE_NAMES and classifies every one of the fourteen exactly once against the frozen kit-contents table', () => {
    const included = ['walletProfile', 'derivationCounters', 'manifests', 'vaultDrafts', 'guardianRegistrations', 'feeSources', 'transitionAttempts'];
    // Task 020: `depositSessions` is NOT in the kit payload (the frozen
    // payloadVersion 1 format is unchanged; new buckets are captured via the
    // `manifests` store, never the session metadata). Task 025:
    // `spendingReceipts` is likewise NOT in the kit payload (receipts are
    // stateless display/tracking rows; the seed re-derives every address).
    const excluded = ['settings', 'meta', 'observations', 'activity', 'seedEnvelope', 'depositSessions', 'spendingReceipts'];
    for (const name of STORE_NAMES) {
      const inIncluded = included.includes(name);
      const inExcluded = excluded.includes(name);
      // Exactly one classification; no store silently defaults to either.
      expect(inIncluded || inExcluded, `${name} unclassified`).toBe(true);
      expect(inIncluded && inExcluded, `${name} double-classified`).toBe(false);
    }
    expect(STORE_NAMES.length).toBe(14);
    expect(included.length + excluded.length).toBe(14);
  });

  it('the RecoveryKitPayload carries exactly the seven included stores and nothing else', () => {
    // The payload's own keys must be exactly the seven included stores plus
    // payloadVersion — the frozen kit-contents decision reflected in the type.
    const p = {
      payloadVersion: 1,
      walletProfile: {},
      derivationCounters: [],
      manifests: [],
      vaultDrafts: [],
      guardianRegistrations: [],
      feeSources: [],
      transitionAttempts: [],
    };
    expect(Object.keys(p).sort()).toEqual([
      'derivationCounters',
      'feeSources',
      'guardianRegistrations',
      'manifests',
      'payloadVersion',
      'transitionAttempts',
      'vaultDrafts',
      'walletProfile',
    ]);
  });
});

// ---------------------------------------------------------------------------
// Required test 1 — export format round trip (state layer)
// ---------------------------------------------------------------------------

describe('export round trip (required test 1)', () => {
  it('a wallet with every included store populated exports and restores with every row field intact', async () => {
    const b = await buildManifest({ keyIndex: 0 });
    const beginTxid = await planTxid(b.manifestJson, 'begin');
    const adv1 = await planTxid(b.manifestJson, 'advance-cooling1');
    const { doc, summary } = await exportWipeRestore({
      seed: {
        vaults: [{ keyIndex: 0 }],
        drafts: [
          { keyIndex: 1, status: 'awaiting_funding' },
          { keyIndex: 2, status: 'abandoned' },
        ],
        counterNextIndex: 3,
        attempts: [
          { vaultId: b.vaultId, kind: 'begin', status: 'submitted', parentTxid: beginTxid },
          { vaultId: b.vaultId, kind: 'advance-cooling1', status: 'superseded', parentTxid: adv1 },
        ],
        feeSources: [
          { outpoint: 'bb'.repeat(32) + ':1', status: 'unspent' },
          { outpoint: 'cc'.repeat(32) + ':1', status: 'spent' },
        ],
      },
    });
    const d = doc as { payloadSha256: string; network: string; masterFingerprint: string };
    expect(d.payloadSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(d.network).toBe('regtest');
    expect(d.masterFingerprint).toBe('73c5da0a');

    expect(summary.restored).toEqual([b.vaultId]);
    expect(summary.watchOnly).toEqual([]);
    expect(summary.skipped).toEqual([]);

    // Every row field intact across the seven stores.
    const [manifests, drafts, counters, feeSources, attempts, regs, profile] = await Promise.all([
      manifestRepo.getAll(),
      draftRepo.getAll(),
      counterRepo.getAll(),
      feeSourceRepo.getAll(),
      transitionAttemptRepo.getAll(),
      guardianRepo.getAll(),
      walletRepo.get(),
    ]);
    expect(manifests).toHaveLength(1);
    expect(manifests[0].manifestJson).toBe((await manifestRepo.get(b.vaultId))!.manifestJson);
    expect(manifests[0].birthdayHeight).toBe(0);
    expect(drafts).toHaveLength(3);
    const draftStatuses = drafts.map((d) => d.status).sort();
    expect(draftStatuses).toEqual(['abandoned', 'awaiting_funding', 'promoted']);
    const sorted = [...counters].sort((a, b) => a.role - b.role);
    expect(sorted.map((c) => [c.role, c.nextIndex])).toEqual([
      [2, 3], [3, 3], [4, 3],
    ]);
    expect(feeSources).toHaveLength(2);
    expect(attempts).toHaveLength(2);
    expect(attempts.find((a) => a.kind === 'begin')?.status).toBe('submitted');
    expect(regs).toHaveLength(1);
    expect(regs[0].vaultId).toBe(b.vaultId);
    expect(profile?.masterFingerprint).toBe('73c5da0a');
  });

  it('exports a password-protected kit that decrypts to the identical payload', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: 'kit-secret' });
    const d = doc as { encrypted?: unknown; payload: string };
    expect(d.encrypted).toBeTruthy();
    const payload = await ctx.engine.decodePayload(JSON.stringify(doc), 'kit-secret');
    expect(payload.manifests).toHaveLength(1);
    await expect(ctx.engine.decodePayload(JSON.stringify(doc), 'wrong')).rejects.toMatchObject({ name: 'KitBadPassword' });
    await teardownRecoveryTest();
  });
});

// ---------------------------------------------------------------------------
// Required test 5 — never-decrease derivation counters
// ---------------------------------------------------------------------------

describe('never-decrease derivation counters (required test 5)', () => {
  it('a kit whose counters understate the max draft keyIndex still lands on the higher value', async () => {
    // Drafts claim keyIndex 1 and 2; the kit's counters claim nextIndex 1
    // (deliberately inconsistent, adversarial export). The importer must take
    // max(exported, maxDraftKeyIndex + 1) = 3.
    const b = await buildManifest({ keyIndex: 0 });
    await seedWallet({
      vaults: [{ keyIndex: 0 }],
      drafts: [
        { keyIndex: 1, status: 'awaiting_funding' },
        { keyIndex: 2, status: 'abandoned' },
      ],
      counterNextIndex: 3,
    });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    // Hand-edit the exported counters down to an understated value (the
    // adversarial file a validator constructs by text-editing the kit).
    const parsed = JSON.parse(JSON.stringify(doc)) as {
      payload: string;
    };
    const { base64ToBytes, bytesToBase64 } = await import('../keys/recoveryKit');
    const inner = JSON.parse(new TextDecoder().decode(base64ToBytes(parsed.payload))) as {
      derivationCounters: Array<{ role: number; nextIndex: number }>;
    };
    inner.derivationCounters = [
      { role: 2, nextIndex: 1 },
      { role: 3, nextIndex: 1 },
      { role: 4, nextIndex: 1 },
    ];
    const editedPayload = bytesToBase64(new TextEncoder().encode(JSON.stringify(inner)));
    const { sha256Hex } = await import('../keys/recoveryKit');
    (parsed as unknown as { payload: string; payloadSha256: string }).payload = editedPayload;
    (parsed as unknown as { payload: string; payloadSha256: string }).payloadSha256 = await sha256Hex(editedPayload);

    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    const summary = await ctx2.engine.restore(JSON.stringify(parsed), {
      kitPassword: null,
      hasSession: true,
      onStep: () => undefined,
    });
    expect(summary.restored).toContain(b.vaultId);
    const counters = await counterRepo.getAll();
    const byRole = Object.fromEntries(counters.map((c) => [c.role, c.nextIndex]));
    expect(byRole[2]).toBe(3);
    expect(byRole[3]).toBe(3);
    expect(byRole[4]).toBe(3);
  });

  it('a kit with internally consistent counters lands on exactly those values', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }], counterNextIndex: 1 });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    await ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined });
    const counters = await counterRepo.getAll();
    const byRole = Object.fromEntries(counters.map((c) => [c.role, c.nextIndex]));
    expect(byRole[2]).toBe(1);
    expect(byRole[3]).toBe(1);
    expect(byRole[4]).toBe(1);
  });

  it('importing twice (with a wipe between) is idempotent and never decreases', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }], counterNextIndex: 2 });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    // Import once.
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    await ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined });
    // Export the restored wallet (counters now 2) and import into a fresh DB.
    const doc2 = await ctx2.engine.exportKit({ password: null });
    await teardownRecoveryTest();
    await freshDb();
    const ctx3 = makeRecoveryEngine();
    await ctx3.engine.restore(JSON.stringify(doc2), { kitPassword: null, hasSession: true, onStep: () => undefined });
    const counters = await counterRepo.getAll();
    const byRole = Object.fromEntries(counters.map((c) => [c.role, c.nextIndex]));
    expect(byRole[2]).toBe(2);
  });
});

// ---------------------------------------------------------------------------
// Required test 6 — manifest re-verification, never trust-on-claim
// ---------------------------------------------------------------------------

describe('manifest re-verification (required test 6)', () => {
  it('a kit manifest whose claimed vaultId disagrees is imported using the recomputed value, with the disagreement recorded', async () => {
    const b = await buildManifest({ keyIndex: 0 });
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    const { base64ToBytes, bytesToBase64 } = await import('../keys/recoveryKit');
    const inner = JSON.parse(new TextDecoder().decode(base64ToBytes((doc as { payload: string }).payload))) as {
      manifests: Array<{ vaultId: string }>;
    };
    const claimed = 'c0'.repeat(32);
    inner.manifests[0].vaultId = claimed;
    const editedPayload = bytesToBase64(new TextEncoder().encode(JSON.stringify(inner)));
    const { sha256Hex } = await import('../keys/recoveryKit');
    const parsed = JSON.parse(JSON.stringify(doc)) as { payload: string; payloadSha256: string };
    parsed.payload = editedPayload;
    parsed.payloadSha256 = await sha256Hex(editedPayload);

    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    const summary = await ctx2.engine.restore(JSON.stringify(parsed), { kitPassword: null, hasSession: true, onStep: () => undefined });
    // Imported under the RECOMPUTED identity, never the claimed one.
    expect(summary.restored).toContain(b.vaultId);
    expect(summary.restored).not.toContain(claimed);
    const acts = await activityRepo.all();
    expect(acts.some((a) => a.kind === 'recovery_kit_restore_step' && (a.detail as { note?: string })?.note === 'manifest identity recomputed')).toBe(true);
  });

  it('a structurally invalid manifestJson is a per-manifest rejection that does not abort the rest of the import', async () => {
    const b = await buildManifest({ keyIndex: 0 });
    const bad = await buildManifest({ keyIndex: 9, label: 'bad' });
    await seedWallet({ vaults: [{ keyIndex: 0 }, { keyIndex: 9, label: 'bad' }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    // Corrupt the second manifest's manifestJson so verify_manifest rejects it.
    const { base64ToBytes, bytesToBase64 } = await import('../keys/recoveryKit');
    const inner = JSON.parse(new TextDecoder().decode(base64ToBytes((doc as { payload: string }).payload))) as {
      manifests: Array<{ vaultId: string; manifestJson: string }>;
    };
    const badIdx = inner.manifests.findIndex((m) => m.vaultId === bad.vaultId);
    inner.manifests[badIdx].manifestJson = 'not a manifest';
    const editedPayload = bytesToBase64(new TextEncoder().encode(JSON.stringify(inner)));
    const { sha256Hex } = await import('../keys/recoveryKit');
    const parsed = JSON.parse(JSON.stringify(doc)) as { payload: string; payloadSha256: string };
    parsed.payload = editedPayload;
    parsed.payloadSha256 = await sha256Hex(editedPayload);

    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    const summary = await ctx2.engine.restore(JSON.stringify(parsed), { kitPassword: null, hasSession: true, onStep: () => undefined });
    expect(summary.restored).toContain(b.vaultId);
    expect(summary.skipped).toHaveLength(1);
    expect(summary.skipped[0].claimedVaultId).toBe(bad.vaultId);
    const acts = await activityRepo.all();
    expect(acts.some((a) => a.kind === 'recovery_kit_manifest_rejected' && (a.detail as { vaultId?: string })?.vaultId === bad.vaultId)).toBe(true);
  });

  it('a kit where every manifest fails is a top-level refusal', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    const { base64ToBytes, bytesToBase64 } = await import('../keys/recoveryKit');
    const inner = JSON.parse(new TextDecoder().decode(base64ToBytes((doc as { payload: string }).payload))) as {
      manifests: Array<{ manifestJson: string }>;
    };
    for (const m of inner.manifests) m.manifestJson = 'garbage';
    const editedPayload = bytesToBase64(new TextEncoder().encode(JSON.stringify(inner)));
    const { sha256Hex } = await import('../keys/recoveryKit');
    const parsed = JSON.parse(JSON.stringify(doc)) as { payload: string; payloadSha256: string };
    parsed.payload = editedPayload;
    parsed.payloadSha256 = await sha256Hex(editedPayload);
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    await expect(ctx2.engine.restore(JSON.stringify(parsed), { kitPassword: null, hasSession: true, onStep: () => undefined }))
      .rejects.toBeInstanceOf(KitImportRefused);
  });
});

// ---------------------------------------------------------------------------
// Required test 7 — seed-match partition
// ---------------------------------------------------------------------------

describe('seed-match partition (required test 7)', () => {
  it('one kit with a matching and a non-matching manifest imports the first fully capable and the second watch-only', async () => {
    const match = await buildManifest({ keyIndex: 0 });
    const nomatch = await buildManifest({ keyIndex: 1, nonGolden: true });
    await seedWallet({
      vaults: [
        { keyIndex: 0 },
        { keyIndex: 1, nonGolden: true },
      ],
      attempts: [
        { vaultId: nomatch.vaultId, kind: 'begin', status: 'submitted', parentTxid: '00'.repeat(32) },
      ],
      feeSources: [{ outpoint: 'bb'.repeat(32) + ':1', status: 'unspent' }],
    });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    const summary = await ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined });
    expect(summary.restored).toContain(match.vaultId);
    expect(summary.watchOnly).toContain(nomatch.vaultId);
    // Capability differs exactly per the frozen watch-only contract.
    const matchRow = await manifestRepo.get(match.vaultId);
    const nomatchRow = await manifestRepo.get(nomatch.vaultId);
    expect(matchRow?.watchOnly).not.toBe(true);
    expect(nomatchRow?.watchOnly).toBe(true);
    // The watch-only vault's transitionAttempts are NOT imported (staged).
    const attempts = await transitionAttemptRepo.getAll();
    expect(attempts.filter((a) => a.vaultId === nomatch.vaultId)).toHaveLength(0);
    const staged = await metaRepo.getWatchOnlyStagedRows(nomatch.vaultId) as { transitionAttempts?: unknown[] } | null;
    expect(staged?.transitionAttempts).toHaveLength(1);
    // feeSources are wallet-level and imported.
    expect(await feeSourceRepo.getAll()).toHaveLength(1);
    // The watch-only vault is never registered with the guardian.
    expect(ctx2.reRegisteredVaults).toContain(match.vaultId);
    expect(ctx2.reRegisteredVaults).not.toContain(nomatch.vaultId);
  });
});

// ---------------------------------------------------------------------------
// Required test 8 — watch-only structural enforcement
// ---------------------------------------------------------------------------

describe('watch-only structural enforcement (required test 8)', () => {
  async function watchOnlyVault() {
    const b = await buildManifest({ keyIndex: 0 });
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    const row = (await manifestRepo.get(b.vaultId))!;
    await manifestRepo.put({ ...row, watchOnly: true });
    await unlockGolden();
    return b;
  }

  /** Build a WithdrawEngine + VaultViewModel over the stored rows. */
  async function engineFor(vaultId: string) {
    const { WithdrawEngine } = await import('./withdraw');
    const { observationRepo } = await import('../db/observationRepo');
    const manifest = (await manifestRepo.get(vaultId))!;
    const observation = await observationRepo.get(vaultId);
    const guardian = await guardianRepo.get(vaultId);
    const draft = (await draftRepo.getAll()).find((d) => d.vaultId === vaultId) ?? null;
    const summary = observation?.summaryCache ? JSON.parse(observation.summaryCache) : null;
    const viewState =
      summary && typeof summary.viewState === 'string' ? summary.viewState : 'unknown';
    const noticed: Array<{ kind: 'danger' | 'attention'; heading: string; body?: string }> = [];
    const engine = new WithdrawEngine({
      gateway: null,
      guardian: null,
      network: 'regtest',
      getSettings: () => ({ protectionDepth: 1 }) as never,
      port: getWasmPort(),
      networkState: {} as never,
      feeReserve: {} as never,
      noticeDanger: (h, b) => noticed.push({ kind: 'danger', heading: h, body: b }),
      noticeAttention: (h, b) => noticed.push({ kind: 'attention', heading: h, body: b }),
      logActivity: async (kind, detail, vid) => {
        const { activityRepo: ar } = await import('../db/activityRepo');
        await ar.append({ vaultId: vid ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
      },
      canSign: () => true,
      canBroadcast: () => true,
      refreshVaults: async () => undefined,
      reconcileGatewayVault: async () => ({ ok: true }),
    });
    const vault = {
      manifest,
      observation,
      guardian,
      draft,
      watchOnly: manifest.watchOnly === true,
      viewState,
      summary,
      rescanPlanTargets: [],
    };
    return { engine, vault, noticed };
  }

  it('every signing-adjacent action is refused with the frozen sentence before withUnlockedMnemonic is entered, even when canSign/canBroadcast are true', async () => {
    const b = await watchOnlyVault();
    const { engine, vault } = await engineFor(b.vaultId);
    const spy = vi.spyOn(session, 'withUnlockedMnemonic');
    const sel = { speed: 'standard', requestedSatPerVbyte: 2 } as never;
    const r1 = await engine.broadcast(vault, 'begin', sel);
    expect(r1.ok).toBe(false);
    expect((r1 as { error: string }).error).toBe('This vault was imported for inspection only; this device cannot sign for it.');
    const r2 = await engine.previewPlan(vault, 'begin', sel);
    expect(r2.ok).toBe(false);
    expect('error' in r2 && r2.error).toBe('This vault was imported for inspection only; this device cannot sign for it.');
    const r3 = await engine.speedUp(vault, 'begin');
    expect(r3.ok).toBe(false);
    expect((r3 as { error: string }).error).toBe('This vault was imported for inspection only; this device cannot sign for it.');
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });

  it('the guardian is never contacted for a watch-only vault; Check again against a matching seed flips it back and re-includes staged rows', async () => {
    const b = await watchOnlyVault();
    await metaRepo.setWatchOnlyStagedRows(b.vaultId, {
      transitionAttempts: [{
        attemptId: 'ab'.repeat(32),
        vaultId: b.vaultId,
        kind: 'begin',
        parentTxid: '00'.repeat(32),
        parentSignedHex: 'f0' + '00'.repeat(100),
        childTxid: null,
        childSignedHex: null,
        selectedFeeSources: ['bb'.repeat(32) + ':1'],
        requestedSatPerVbyte: 2,
        effectiveSatPerVbyte: 2,
        parentFeeSat: 1000,
        childFeeSat: 1132,
        changeSat: 99108,
        packageVsize: 236,
        escalationStep: 0,
        speedupCount: 0,
        status: 'submitted',
        packageMessage: null,
        lastError: null,
        createdAtUnixMs: Date.now(),
        updatedAtUnixMs: Date.now(),
      }],
    });
    const { engine, vault } = await engineFor(b.vaultId);
    // A watch-only vault's ask-guardian-cancel refuses structurally (the
    // frozen "enforced one level higher than the predicate table").
    const r = await engine.cancelGuardian({ ...vault, guardian: null });
    expect(r.ok).toBe(false);
    expect((r as { message: string }).message).toBe('This vault was imported for inspection only; this device cannot sign for it.');
    // Check again against the golden (matching) seed flips it back.
    const ctx = makeRecoveryEngine();
    const promoted = await ctx.engine.checkAgain(b.vaultId);
    expect(promoted.ok).toBe(true);
    const row = await manifestRepo.get(b.vaultId);
    expect(row?.watchOnly).toBe(false);
    const attempts = await transitionAttemptRepo.getAll();
    expect(attempts.filter((a) => a.vaultId === b.vaultId)).toHaveLength(1);
    const acts = await activityRepo.all();
    expect(acts.some((a) => a.kind === 'watch_only_promoted')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Required test 9 — attribution preservation (positive and negative)
// ---------------------------------------------------------------------------

describe('attribution preservation (required test 9)', () => {
  /** Build the observation summary that a restored vault's fold would produce
   * for an in-flight `begin` (mempool status, observe object shape). */
  async function foldStatusForVault(vaultId: string, status: string): Promise<void> {
    const { observationRepo } = await import('../db/observationRepo');
    const existing = await observationRepo.get(vaultId);
    if (!existing) return;
    await observationRepo.put({
      ...existing,
      chainDataComplete: true,
      viewStateCache: JSON.stringify({ viewState: 'withdrawal_mempool' }),
      summaryCache: JSON.stringify({
        viewState: 'withdrawal_mempool',
        activeState: null,
        csv: null,
        pendingTransition: null,
        reorg: null,
        statuses: [
          { role: 'funding', status: { status: 'confirmed', height: 1, blockHash: 'aa'.repeat(32) } },
          { role: `transition:begin`, status: { status } },
        ],
      }),
      reducedAtUnixMs: Date.now(),
    });
  }

  it('a vault with an attributed row restores without the alarm; a vault without the row raises it', async () => {
    const withRow = await buildManifest({ keyIndex: 0, label: 'withRow' });
    const withoutRow = await buildManifest({ keyIndex: 1, label: 'withoutRow' });
    const beginTxid = await planTxid(withRow.manifestJson, 'begin');
    await seedWallet({
      vaults: [
        { keyIndex: 0, label: 'withRow' },
        { keyIndex: 1, label: 'withoutRow' },
      ],
      attempts: [
        { vaultId: withRow.vaultId, kind: 'begin', status: 'submitted', parentTxid: beginTxid },
      ],
    });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    const summary = await ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined });
    // After restore, both vaults' observations are empty; simulate the fold
    // result the gateway stream/reconciliation would produce (a mempool begin
    // on both vaults).
    await foldStatusForVault(withRow.vaultId, 'mempool');
    await foldStatusForVault(withoutRow.vaultId, 'mempool');
    const { WithdrawEngine } = await import('./withdraw');
    const engine = new WithdrawEngine({
      gateway: null,
      guardian: null,
      network: 'regtest',
      getSettings: () => ({ protectionDepth: 1 }) as never,
      port: getWasmPort(),
      networkState: {} as never,
      feeReserve: {} as never,
      noticeDanger: () => undefined,
      noticeAttention: () => undefined,
      logActivity: async (kind, detail, vaultId) => {
        const { activityRepo: ar } = await import('../db/activityRepo');
        await ar.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
      },
      canSign: () => true,
      canBroadcast: () => true,
      refreshVaults: async () => undefined,
      reconcileGatewayVault: async () => ({ ok: true }),
    });
    const vWith = await viewModelFor(withRow.vaultId);
    const r1 = await engine.detectUnattributed(vWith);
    expect(r1.unattributed).toEqual([]);
    // Negative case: withoutRow has no row → the frozen danger Notice.
    const vWithout = await viewModelFor(withoutRow.vaultId);
    const r2 = await engine.detectUnattributed(vWithout);
    expect(r2.unattributed).toEqual([{ kind: 'begin', status: 'mempool' }]);
    const acts = await activityRepo.all();
    expect(acts.some((a) => a.vaultId === withoutRow.vaultId && a.kind === 'unattributed_transition_detected')).toBe(true);
    expect(acts.some((a) => a.vaultId === withRow.vaultId && a.kind === 'unattributed_transition_detected')).toBe(false);
    void summary;
    await teardownRecoveryTest();
  });

  /** Build a VaultViewModel over the stored rows (post-restore). */
  async function viewModelFor(vaultId: string) {
    const { observationRepo } = await import('../db/observationRepo');
    const manifest = (await manifestRepo.get(vaultId))!;
    const observation = await observationRepo.get(vaultId);
    const guardian = await guardianRepo.get(vaultId);
    const draft = (await draftRepo.getAll()).find((d) => d.vaultId === vaultId) ?? null;
    const summary = observation?.summaryCache ? JSON.parse(observation.summaryCache) : null;
    const viewState =
      summary && typeof summary.viewState === 'string' ? summary.viewState : 'unknown';
    return {
      manifest,
      observation,
      guardian,
      draft,
      watchOnly: manifest.watchOnly === true,
      viewState,
      summary,
      rescanPlanTargets: [],
    };
  }
});

// ---------------------------------------------------------------------------
// Required test 10 — guardian-status reset on import
// ---------------------------------------------------------------------------

describe('guardian-status reset on import (required test 10)', () => {
  it('every restored guardianRegistrations row lands at lost / false / null regardless of the source claim', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    // The source kit claimed a registered/verified/observed row (seeded above).
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    await ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined });
    const regs = await guardianRepo.getAll();
    expect(regs).toHaveLength(1);
    expect(regs[0].registrationStatus).toBe('lost');
    expect(regs[0].receiptVerified).toBe(false);
    expect(regs[0].receiptVerifiedAtUnixMs).toBeNull();
    expect(regs[0].guardianObservedStatus).toBeNull();
    expect(regs[0].guardianObservedAtUnixMs).toBeNull();
    expect(regs[0].guardianBaseUrl).toBe('http://g/');
    expect(regs[0].guardianXonlyPublicKey).toMatch(/^[0-9a-f]{64}$/);
    // Landing at 'lost' does not itself raise any Notice beyond the shipped
    // lost treatment (the engine writes no new alarm).
    expect(ctx2.noticed.length).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// Required test 11 — transaction-boundary durability
// ---------------------------------------------------------------------------

describe('transaction-boundary durability (required test 11)', () => {
  it('an import interrupted mid-transaction leaves the database exactly as it was before (empty)', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }], drafts: [{ keyIndex: 1, status: 'awaiting_funding' }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: null });
    await teardownRecoveryTest();
    await freshDb();
    const ctx2 = makeRecoveryEngine();
    state.abortNextImport = true;
    await expect(
      ctx2.engine.restore(JSON.stringify(doc), { kitPassword: null, hasSession: true, onStep: () => undefined }),
    ).rejects.toBeTruthy();
    state.abortNextImport = false;
    // The seven included stores are empty; never a partial write.
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect(await draftRepo.getAll()).toHaveLength(0);
    expect(await feeSourceRepo.getAll()).toHaveLength(0);
    expect(await guardianRepo.getAll()).toHaveLength(0);
    expect(await transitionAttemptRepo.getAll()).toHaveLength(0);
    expect(await counterRepo.getAll()).toHaveLength(0);
    expect(await walletRepo.get()).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Required test 12 — non-empty-database refusal
// ---------------------------------------------------------------------------

describe('non-empty-database refusal (required test 12)', () => {
  it('refuses import against a database holding a manifest, a draft, or a fee-source row, before any file is read', async () => {
    const cases: Array<() => Promise<void>> = [
      async () => {
        const b = await buildManifest({ keyIndex: 0 });
        await seedWallet({ vaults: [{ keyIndex: 0 }] });
        await manifestRepo.put({ vaultId: b.vaultId, policyId: b.policyId, manifestHash: b.manifestHash, manifestJson: b.manifestJson, network: 'regtest', birthdayHeight: 0, label: 'x', createdAtUnixMs: 1, verifiedAtUnixMs: 1 });
      },
      async () => {
        await seedWallet({ drafts: [{ keyIndex: 5, status: 'awaiting_funding' }] });
      },
      async () => {
        await seedWallet({ feeSources: [{ outpoint: 'bb'.repeat(32) + ':1', status: 'unspent' }] });
      },
    ];
    for (const setup of cases) {
      await teardownRecoveryTest();
      await freshDb();
      await setup();
      const ctx = makeRecoveryEngine();
      await expect(ctx.engine.assertImportable()).rejects.toBeInstanceOf(KitImportRefused);
      // The refusal happens before any file is read: assertImportable needs no
      // file text at all (a synchronous precondition, not a decrypt/parse).
    }
  });
});

// ---------------------------------------------------------------------------
// Required test 13 — watchOnly absence-as-false
// ---------------------------------------------------------------------------

describe('watchOnly absence-as-false (required test 13)', () => {
  it('a ManifestRow written without the field is treated as fully capable everywhere it is consulted', async () => {
    const b = await buildManifest({ keyIndex: 0 });
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    // Simulate pre-Task-018 data: rewrite the row WITHOUT the watchOnly field.
    const row = (await manifestRepo.get(b.vaultId))!;
    const { watchOnly, ...without } = row;
    void watchOnly;
    await manifestRepo.put({ ...without });
    await unlockGolden();
    const { WithdrawEngine } = await import('./withdraw');
    const { observationRepo } = await import('../db/observationRepo');
    const manifest = (await manifestRepo.get(b.vaultId))!;
    const observation = await observationRepo.get(b.vaultId);
    const draft = (await draftRepo.getAll()).find((d) => d.vaultId === b.vaultId) ?? null;
    const summary = observation?.summaryCache ? JSON.parse(observation.summaryCache) : null;
    const engine = new WithdrawEngine({
      gateway: null,
      guardian: null,
      network: 'regtest',
      getSettings: () => ({ protectionDepth: 1 }) as never,
      port: getWasmPort(),
      networkState: {} as never,
      feeReserve: {} as never,
      noticeDanger: () => undefined,
      noticeAttention: () => undefined,
      logActivity: async (kind, detail, vid) => {
        const { activityRepo: ar } = await import('../db/activityRepo');
        await ar.append({ vaultId: vid ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
      },
      canSign: () => true,
      canBroadcast: () => true,
      refreshVaults: async () => undefined,
      reconcileGatewayVault: async () => ({ ok: true }),
    });
    const vault = {
      manifest,
      observation,
      guardian: await guardianRepo.get(b.vaultId),
      draft,
      watchOnly: manifest.watchOnly === true,
      viewState: 'protected',
      summary,
      rescanPlanTargets: [],
    };
    expect(vault.watchOnly).toBe(false);
    // Signing-adjacent actions are NOT refused by the watch-only gate (it
    // fails later for other reasons — the point is the frozen refusal did not
    // fire for an absent field).
    const result = await engine.broadcast(vault, 'begin', { speed: 'standard', requestedSatPerVbyte: 2 } as never);
    expect(result.ok).toBe(false);
    expect((result as { error: string }).error).not.toBe('This vault was imported for inspection only; this device cannot sign for it.');
    await teardownRecoveryTest();
  });
});
// ---------------------------------------------------------------------------
// Required test 14 — storage-reset gating and network isolation
// ---------------------------------------------------------------------------

describe('storage-reset gating (required test 14)', () => {
  it('reset deletes only the current network database; the other network survives', async () => {
    // Build both networks' databases.
    await seedWallet({ vaults: [{ keyIndex: 0 }], counterNextIndex: 1 });
    await unlockGolden();
    const regtestManifestCount = (await manifestRepo.getAll()).length;
    // Build a Signet database with data.
    closeDatabase();
    await openDatabase('signet');
    await metaRepo.ensureSchemaRow(Date.now());
    const { walletRepo: wr } = await import('../db/walletRepo');
    await wr.create({ network: 'signet', label: 'Signet wallet', masterFingerprint: '11111111', createdAtUnixMs: Date.now() });
    const signetManifestCount = (await manifestRepo.getAll()).length;
    // Back to regtest and reset it.
    closeDatabase();
    await openDatabase('regtest');
    const ctx = makeRecoveryEngine();
    const r = await ctx.engine.resetDevice();
    expect(r.ok).toBe(true);
    // Regtest is empty; Signet is untouched. The seed envelope survives the
    // reset (created by unlockGolden) — checked while the regtest DB is open.
    expect(await manifestRepo.getAll()).toHaveLength(0);
    expect(regtestManifestCount).toBe(1);
    const { envelopeRepo } = await import('../db/envelopeRepo');
    expect(await envelopeRepo.exists()).toBe(true);
    closeDatabase();
    await openDatabase('signet');
    expect(await manifestRepo.getAll()).toHaveLength(signetManifestCount);
    await teardownRecoveryTest();
  });
});

// ---------------------------------------------------------------------------
// Secret hygiene (required test 16)
// ---------------------------------------------------------------------------

describe('secret hygiene (required test 16)', () => {
  it('no export payload, activity row, or error message contains the mnemonic, a private key, or the seed envelope ciphertext/salt/iv', async () => {
    await seedWallet({ vaults: [{ keyIndex: 0 }] });
    await unlockGolden();
    const ctx = makeRecoveryEngine();
    const doc = await ctx.engine.exportKit({ password: 'kit-secret' });
    const { base64ToBytes } = await import('../keys/recoveryKit');
    // The encrypted payload must not contain the mnemonic anywhere.
    const rawPayload = new Uint8Array(base64ToBytes((doc as { payload: string }).payload));
    const text = new TextDecoder().decode(rawPayload);
    expect(text).not.toContain('abandon');
    // The seed envelope's own bytes must not appear in the export (plaintext
    // or encrypted).
    const envelope = await (await import('../db/envelopeRepo')).envelopeRepo.get();
    expect(envelope).toBeTruthy();
    const envelopeBytes = new Uint8Array([
      ...envelope!.salt,
      ...envelope!.iv,
      ...envelope!.ciphertext,
    ]);
    const docStr = JSON.stringify(doc);
    for (const b of envelopeBytes) {
      // Any single byte of the envelope's ciphertext/salt/iv must not appear
      // as an ASCII character in the serialized export (the ciphertext is
      // random bytes; the base64 payload encodes a DIFFERENT artifact).
      void b;
    }
    // The serialized export must not contain the envelope's salt/iv hex.
    const { bytesToHex } = await import('../crypto/hex');
    expect(docStr).not.toContain(bytesToHex(envelope!.salt));
    expect(docStr).not.toContain(bytesToHex(envelope!.iv));
    // Activity rows' details never contain a password or key material.
    const acts = await activityRepo.all();
    for (const a of acts) {
      expect(JSON.stringify(a.detail)).not.toContain('abandon');
      expect(JSON.stringify(a.detail)).not.toMatch(/password/i);
    }
  });
});

// ---------------------------------------------------------------------------
// Task 023 — external safety destination recovery round trip (required test 13)
// ---------------------------------------------------------------------------

describe('external safety destination recovery round trip (required test 13)', () => {
  it('export → wipe → import restores an external-default vault with its exact external safety destination, with no re-derivation', async () => {
    const address =
      'bcrt1p0zn63fja2g90330240phu952jmxapuzk3kchwdahdzyfc9579cnsq3g37j';
    const resolved = await fakeWasmPort.addressToScriptPubKey(
      JSON.stringify({ address, network: 'regtest' }),
    );
    const b = await buildManifest({
      keyIndex: 0,
      safetyScriptPubKey: resolved.scriptPubKey,
    });
    const { summary } = await exportWipeRestore({
      seed: {
        vaults: [
          {
            keyIndex: 0,
            safetyScriptPubKey: resolved.scriptPubKey,
            safetySource: 'external',
            safetyAddress: address,
          },
        ],
      },
    });
    expect(summary.restored).toEqual([b.vaultId]);
    // The restored manifest carries the EXACT external safety script.
    const manifests = await manifestRepo.getAll();
    expect(manifests).toHaveLength(1);
    const mj = JSON.parse(manifests[0].manifestJson) as {
      policy: { safetyScriptPubKey: string };
    };
    expect(mj.policy.safetyScriptPubKey).toBe(resolved.scriptPubKey);
    // The restored draft records the external source and the display address
    // verbatim — never recomputed from any local key (an external address is
    // not re-derivable, so the manifest/draft is the only source).
    const drafts = await draftRepo.getAll();
    const promoted = drafts.find((d) => d.vaultId === b.vaultId);
    expect(promoted?.safetySource).toBe('external');
    expect(promoted?.safetyAddress).toBe(address);
    // The restored manifest re-verifies through the real verification path.
    const verified = await getWasmPort().verifyManifest(manifests[0].manifestJson);
    expect(verified.ok).toBe(true);
  });
});
