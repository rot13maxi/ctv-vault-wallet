// Shared test support for the recovery-kit state-layer tests (Task 018).
// Builds a varied wallet (multiple vaults, drafts of every status, guardian
// registrations, fee sources, transition attempts, derivation counters) over
// the fake WASM port, then constructs a RecoveryEngine with stub network deps
// so the jsdom suite exercises the import/export/restore logic against a real
// fake-indexeddb.

import { openDatabase, closeDatabase, deleteVaultDatabases } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { guardianRepo } from '../db/guardianRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { transitionAttemptRepo } from '../db/transitionAttemptRepo';
import { walletRepo } from '../db/walletRepo';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort, GOLDEN_FINGERPRINT } from '../wasm/fakePort';
import { RecoveryEngine, type RecoveryDeps } from './recovery';
import * as session from '../keys/session';
import type { GuardianReceipt } from '../api/generated/types';

export const GOLDEN_VAULT_A = 'a0'.repeat(32);
export const NON_GOLDEN_FINGERPRINT = '01020304';

export interface BuiltManifest {
  manifestJson: string;
  vaultId: string;
  policyId: string;
  manifestHash: string;
}

/** Build a manifest through the fake WASM port. `nonGolden` uses origins whose
 * withdrawal fingerprint differs from the golden seed's (a seed-match
 * non-match). `safetyScriptPubKey` overrides the default so a test can build
 * an external-safety vault (Task 023). */
export async function buildManifest(opts: {
  keyIndex: number;
  nonGolden?: boolean;
  label?: string;
  fundingTxid?: string;
  safetyScriptPubKey?: string;
}): Promise<BuiltManifest> {
  const request = {
    network: 'regtest',
    protectedOutpoint: `${opts.fundingTxid ?? 'aa'.repeat(32)}:0`,
    protectedAmountSat: 250000,
    spendingScriptPubKey: '5120' + '11'.repeat(32),
    safetyScriptPubKey: opts.safetyScriptPubKey ?? '5120' + '22'.repeat(32),
    withdrawalKey: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    phoneCancelKey: 'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
    guardianCancelKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    cooling1DelayBlocks: 3,
    cooling2DelayBlocks: 3,
    beginFallbackFeeSat: 1000,
    cooling1AdvanceFallbackFeeSat: 1000,
    cooling2AdvanceFallbackFeeSat: 1000,
    protectedPanicFallbackFeeSat: 1000,
    cooling1PanicFallbackFeeSat: 1000,
    cooling2PanicFallbackFeeSat: 1000,
  };
  const fp = opts.nonGolden ? NON_GOLDEN_FINGERPRINT : GOLDEN_FINGERPRINT;
  const origins = {
    withdrawal: { masterFingerprint: fp, path: `m/86'/1'/0'/3/${opts.keyIndex}` },
    phoneCancel: { masterFingerprint: fp, path: `m/86'/1'/0'/4/${opts.keyIndex}` },
    spendingDestination: { masterFingerprint: fp, path: `m/86'/1'/0'/2/${opts.keyIndex}` },
    safetyDestination: null,
  };
  const metadata = { createdAtUnixMs: 1_720_000_000_000, birthdayHeight: 0, label: opts.label ?? `Vault ${opts.keyIndex}` };
  const built = await getWasmPort().buildManifest(
    JSON.stringify(request),
    JSON.stringify(origins),
    JSON.stringify(metadata),
  );
  return {
    manifestJson: built.manifestJson,
    vaultId: built.vaultId,
    policyId: built.policyId,
    manifestHash: built.manifestHash,
  };
}

/** Open a fresh regtest database for a test. */
export async function freshDb(): Promise<void> {
  closeDatabase();
  deleteVaultDatabases('regtest');
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
}

/** Unlock the golden mnemonic so the secret-consuming session wrappers work. */
export async function unlockGolden(): Promise<void> {
  await session.importWallet({
    mnemonic: fakeWasmPortDerivedMnemonic(),
    password: 'password',
    network: 'regtest',
  });
}

function fakeWasmPortDerivedMnemonic(): string {
  // The golden test mnemonic (from the signing golden fixture).
  return 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
}

export interface SeedWalletOpts {
  /** vaults to create (default: one golden protected vault). */
  vaults?: Array<{
    keyIndex: number;
    nonGolden?: boolean;
    label?: string;
    fundingTxid?: string;
    /** Task 023: build this vault with an external safety destination (the
     * manifest's safetyScriptPubKey plus a draft row recording the source and
     * display address). */
    safetyScriptPubKey?: string;
    safetySource?: 'guardian_allocation' | 'wallet_derived' | 'external';
    safetyAddress?: string | null;
  }>;
  drafts?: Array<{ keyIndex: number; status: 'awaiting_funding' | 'funded' | 'promoted' | 'abandoned'; vaultId?: string | null }>;
  counterNextIndex?: number;
  attempts?: Array<{ vaultId: string; kind: string; status: string; parentTxid: string }>;
  feeSources?: Array<{ outpoint: string; status: 'unspent' | 'spent' }>;
}

/** Populate the currently-open regtest database with a varied wallet. Returns
 * the first built manifest (the default golden vault). */
export async function seedWallet(opts: SeedWalletOpts = {}): Promise<BuiltManifest | undefined> {
  const now = Date.now();
  await walletRepo.create({
    network: 'regtest',
    label: 'Latch wallet',
    masterFingerprint: GOLDEN_FINGERPRINT,
    createdAtUnixMs: now,
  });
  const vaults = opts.vaults ?? [{ keyIndex: 0 }];
  const built: BuiltManifest[] = [];
  let draftCounter = 0;
  const nextDraftId = () => {
    draftCounter += 1;
    return `${'a'.repeat(62)}${draftCounter.toString(16).padStart(2, '0')}`;
  };
  for (const v of vaults) {
    const b = await buildManifest(v);
    built.push(b);
    await manifestRepo.put({
      vaultId: b.vaultId,
      policyId: b.policyId,
      manifestHash: b.manifestHash,
      manifestJson: b.manifestJson,
      network: 'regtest',
      birthdayHeight: 0,
      label: v.label ?? `Vault ${v.keyIndex}`,
      createdAtUnixMs: now,
      verifiedAtUnixMs: now,
    });
    await draftRepo.create({
      draftId: nextDraftId(),
      network: 'regtest',
      label: v.label ?? `Vault ${v.keyIndex}`,
      status: 'promoted',
      keyIndex: v.keyIndex,
      graphRequest: '{}',
      origins: JSON.stringify({
        withdrawal: { masterFingerprint: v.nonGolden ? NON_GOLDEN_FINGERPRINT : GOLDEN_FINGERPRINT, path: `m/86'/1'/0'/3/${v.keyIndex}` },
        phoneCancel: { masterFingerprint: v.nonGolden ? NON_GOLDEN_FINGERPRINT : GOLDEN_FINGERPRINT, path: `m/86'/1'/0'/4/${v.keyIndex}` },
        spendingDestination: { masterFingerprint: v.nonGolden ? NON_GOLDEN_FINGERPRINT : GOLDEN_FINGERPRINT, path: `m/86'/1'/0'/2/${v.keyIndex}` },
        safetyDestination: null,
      }),
      protectedScriptPubKey: `5120${'44'.repeat(30)}${draftCounter.toString(16).padStart(2, '0')}`,
      protectedAddress: 'bcrt1p' + '0'.repeat(58),
      protectedAmountSat: 250000,
      safetySource: v.safetySource ?? 'guardian_allocation',
      safetyAddress: v.safetyAddress ?? null,
      safetyAllocationId: null,
      guardianBaseUrl: 'http://g/',
      guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
      birthdayHeight: 0,
      fundingWatchId: null,
      fundingSource: 'regtest_faucet',
      fundingTxid: v.fundingTxid ?? 'aa'.repeat(32),
      fundingVout: 0,
      fundingAmountSat: 250000,
      vaultId: b.vaultId,
      createdAtUnixMs: now,
      updatedAtUnixMs: now,
      lastError: null,
    });
    await guardianRepo.put({
      vaultId: b.vaultId,
      guardianBaseUrl: 'http://g/',
      guardianServiceId: 'gid',
      guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
      receipt: receiptFor(b.manifestHash, b.vaultId),
      receiptVerified: true,
      receiptVerifiedAtUnixMs: now,
      registrationStatus: 'registered',
      lastSeenUpstreamAtUnixMs: now,
      guardianObservedStatus: 'monitoring',
      guardianObservedAtUnixMs: now,
    });
  }
  for (const d of opts.drafts ?? []) {
    await draftRepo.create({
      draftId: nextDraftId(),
      network: 'regtest',
      label: `Draft ${d.keyIndex}`,
      status: d.status,
      keyIndex: d.keyIndex,
      graphRequest: '{}',
      origins: '{}',
      protectedScriptPubKey: `5120${'55'.repeat(30)}${draftCounter.toString(16).padStart(2, '0')}`,
      protectedAddress: 'bcrt1p' + '1'.repeat(58),
      protectedAmountSat: 250000,
      safetySource: 'guardian_allocation',
      safetyAddress: null,
      safetyAllocationId: null,
      guardianBaseUrl: 'http://g/',
      guardianXonlyPublicKey: 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
      birthdayHeight: 0,
      fundingWatchId: null,
      fundingSource: d.status === 'funded' ? 'regtest_faucet' : null,
      fundingTxid: d.status === 'funded' ? 'aa'.repeat(32) : null,
      fundingVout: d.status === 'funded' ? 0 : null,
      fundingAmountSat: d.status === 'funded' ? 250000 : null,
      vaultId: d.vaultId ?? null,
      createdAtUnixMs: now,
      updatedAtUnixMs: now,
      lastError: null,
    });
  }
  // Counters: the shared roles at the desired nextIndex (deterministic).
  const nextIndex = opts.counterNextIndex ?? 1;
  {
    const { inTransaction } = await import('../db/connection');
    await inTransaction(['derivationCounters'], 'readwrite', async (tx) => {
      for (const role of [2, 3, 4]) {
        tx.objectStore('derivationCounters').put({ role, nextIndex, updatedAtUnixMs: now });
      }
    });
  }
  let attemptSeq = 0;
  for (const a of opts.attempts ?? []) {
    await transitionAttemptRepo.createWithActivity(
      {
        attemptId: `${'ab'.repeat(31)}${attemptSeq < 10 ? `0${attemptSeq}` : attemptSeq}`,
        vaultId: a.vaultId,
        kind: a.kind as never,
        parentTxid: a.parentTxid,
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
        status: a.status as never,
        packageMessage: null,
        lastError: null,
        createdAtUnixMs: now,
        updatedAtUnixMs: now,
      },
      'package_planned',
      { kind: a.kind },
      now,
    );
    attemptSeq += 1;
  }
  for (const f of opts.feeSources ?? []) {
    const [txid, voutStr] = f.outpoint.split(':');
    await feeSourceRepo.put({
      outpoint: f.outpoint,
      txid,
      vout: Number(voutStr),
      scriptPubKey: '51208b504268fc91655226876fa3b0beb2576d2840ea36df6a918b83df219b18d9af',
      valueSat: 100000,
      confirmationHeight: 10,
      confirmations: 6,
      status: f.status,
      spentByTxid: f.status === 'spent' ? 'dd'.repeat(32) : null,
      createdAtUnixMs: now,
      updatedAtUnixMs: now,
    });
  }
  return built[0];
}

function receiptFor(manifestHash: string, vaultId: string): GuardianReceipt {
  return {
    schemaVersion: 1,
    guardianServiceId: 'gid',
    manifestHash,
    receiptSignature: '00'.repeat(64),
    registeredAtUnixMs: 1000,
    safetyScriptHash: '00'.repeat(32),
    validation: 'valid',
    vaultId,
  };
}

export interface RecoveryTestContext {
  engine: RecoveryEngine;
  deps: RecoveryDeps;
  noticed: Array<{ kind: 'danger' | 'attention'; heading: string }>;
  reconciledVaults: string[];
  reRegisteredVaults: string[];
}

/** Build a RecoveryEngine with stub network deps. */
export function makeRecoveryEngine(): RecoveryTestContext {
  const noticed: Array<{ kind: 'danger' | 'attention'; heading: string }> = [];
  const reconciledVaults: string[] = [];
  const reRegisteredVaults: string[] = [];
  const deps: RecoveryDeps = {
    gateway: null,
    guardian: null,
    network: 'regtest',
    getSettings: () => ({
      gatewayBaseUrl: '', gatewayToken: '', guardianBaseUrl: '', guardianToken: '',
      protectionDepth: 1, autoLockMs: 300000, defaultProtectedAmountSat: 250000,
      defaultCooling1DelayBlocks: 3, defaultCooling2DelayBlocks: 3, defaultSafetySource: 'guardian_allocation',
    }),
    port: getWasmPort(),
    networkState: {
      setAnyVaultReorging: () => undefined,
    } as never,
    logActivity: async (kind, detail, vaultId) => {
      const { activityRepo } = await import('../db/activityRepo');
      await activityRepo.append({ vaultId: vaultId ?? null, kind: kind as never, createdAtUnixMs: Date.now(), detail });
    },
    reconcileGatewayVault: async (vaultId) => {
      reconciledVaults.push(vaultId);
      return { ok: true };
    },
    reRegister: async (vaultId) => {
      reRegisteredVaults.push(vaultId);
    },
    refreshFeeSources: async () => undefined,
  };
  return { engine: new RecoveryEngine(deps), deps, noticed, reconciledVaults, reRegisteredVaults };
}

export async function teardownRecoveryTest(): Promise<void> {
  closeDatabase();
  deleteVaultDatabases('regtest');
}

export { setWasmPort, fakeWasmPort };
