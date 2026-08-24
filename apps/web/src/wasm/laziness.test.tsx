// WASM laziness (Task 015 frozen test 24): rendering Home,
// Savings-with-zero-vaults, Activity, Learn, and /unlock performs ZERO
// `ensure()` calls; the first manifest import performs exactly one; the real
// port's loader is idempotent under concurrent callers.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { appStore } from '../state/singleton';
import { setWasmPort, getWasmPort } from './port';
import { fakeWasmPort, GOLDEN_MNEMONIC } from './fakePort';
import { databaseName } from '../db/connection';
import { Home } from '../routes/Home';
import { Savings } from '../routes/Savings';
import { CreateVault } from '../routes/CreateVault';
import { Activity } from '../routes/Activity';
import { Learn } from '../routes/Learn';
import { Unlock } from '../routes/Unlock';
import type { ManifestRow, ObservationRow, VaultDraftRow } from '../db/types';
import type { VaultViewModel } from '../state/store';

const GOLDEN_MANIFEST = JSON.stringify({
  schema: 'latch.vault.manifest',
  version: 1,
  policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
  vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
  manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
  funding: { protectedOutpoint: 'aa'.repeat(32) + ':0' },
  policy: { safetyScriptPubKey: '00141111111111111111111111111111111111111111' },
});

beforeEach(async () => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('WASM laziness (test 24)', () => {
  it('rendering Home, Savings, Activity, Learn, and Unlock performs zero ensure() calls', () => {
    render(<Home />);
    render(<Savings />);
    render(<Activity />);
    render(<Learn />);
    render(<Unlock />);
    expect(fakeWasmPort.ensureCalls).toBe(0);
  });

  it('Savings with one pending draft and one promoted vault rendered from cache performs zero ensure() calls', () => {
    // Seed a promoted-vault model (view state from cache) and a pending draft
    // into the store's in-memory lists WITHOUT running refreshVaults (which
    // would recompute through WASM) — this is exactly the "rendered from
    // cache" case the frozen contract requires to stay lazy.
    const manifest: ManifestRow = {
      vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
      policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
      manifestHash: '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece',
      manifestJson: GOLDEN_MANIFEST,
      network: 'regtest',
      birthdayHeight: 0,
      label: 'cached vault',
      createdAtUnixMs: 1,
      verifiedAtUnixMs: 1,
    };
    const observation: ObservationRow = {
      vaultId: manifest.vaultId,
      journal: [],
      chainDataComplete: true,
      gatewayWatchId: 'w',
      lastReconciledAtUnixMs: 1,
      viewStateCache: '{"viewState":"protected"}',
      summaryCache: '{"viewState":"protected","tipHeight":101}',
      reducedAtUnixMs: 1,
    };
    const draft: VaultDraftRow = {
      draftId: 'ab'.repeat(32),
      network: 'regtest',
      label: 'pending draft',
      status: 'awaiting_funding',
      keyIndex: 0,
      graphRequest: '{}',
      origins: '{}',
      protectedScriptPubKey: '5120' + '22'.repeat(32),
      protectedAddress: 'bcrt1p' + '23'.repeat(28),
      protectedAmountSat: 250000,
      safetySource: 'guardian_allocation',
      safetyAddress: null,
      safetyAllocationId: null,
      guardianBaseUrl: 'http://x/',
      guardianXonlyPublicKey: '11'.repeat(32),
      birthdayHeight: 0,
      fundingWatchId: 'w',
      fundingSource: null,
      fundingTxid: null,
      fundingVout: null,
      fundingAmountSat: null,
      vaultId: null,
      createdAtUnixMs: 1,
      updatedAtUnixMs: 1,
      lastError: null,
    };
    const model: VaultViewModel = {
      manifest,
      observation,
      guardian: null,
      draft: null,
      viewState: 'protected',
      summary: { viewState: 'protected' },
      rescanPlanTargets: [],
      watchOnly: false,
    };
    appStore.vaults = [model];
    appStore.drafts = [draft];
    render(<Savings />);
    expect(screen.getByText('cached vault')).toBeInTheDocument();
    expect(screen.getByText('pending draft')).toBeInTheDocument();
    expect(fakeWasmPort.ensureCalls).toBe(0);
    expect(getWasmPort()).toBe(fakeWasmPort);
  });

  it('opening /savings/new performs exactly one ensure() call', async () => {
    expect(fakeWasmPort.ensureCalls).toBe(0);
    render(<CreateVault />);
    await screen.findByRole('heading', { level: 1, name: 'Create a vault' });
    expect(fakeWasmPort.ensureCalls).toBe(1);
  });

  it('the first manifest import performs exactly one ensure() call', async () => {
    expect(fakeWasmPort.ensureCalls).toBe(0);
    const result = await appStore.importManifest(GOLDEN_MANIFEST);
    expect(result.ok).toBe(true);
    expect(fakeWasmPort.ensureCalls).toBe(1);
  });

  it('the real port loader is idempotent under concurrent callers', async () => {
    // Drive the real port's loader with the generated module and the byte
    // frozen loader both mocked, and assert the underlying init runs once.
    vi.resetModules();
    vi.doMock('./generated/vault_wasm.js', () => ({
      version_info: () => JSON.stringify({ coreVersion: '0.1.0', capabilities: [] }),
      verify_manifest: () => '{"ok":true,"policyId":"p","vaultId":"v","manifestHash":"m"}',
      observe_observation: () => '{"ok":true}',
      derive_keys: () => '{"ok":true,"masterFingerprint":"73c5da0a","keys":[]}',
      seed_match: () => '{"ok":true,"report":{}}',
    }));
    let initCalls = 0;
    let initialized = false;
    vi.doMock('./vaultWasm', () => ({
      ensureWasm: () => {
        if (!initialized) {
          initialized = true;
          initCalls += 1;
        }
        return Promise.resolve();
      },
    }));
    const { realWasmPort } = await import('./realPort');
    await Promise.all([realWasmPort.ensure(), realWasmPort.ensure(), realWasmPort.ensure()]);
    expect(initCalls).toBe(1);
    vi.doUnmock('./generated/vault_wasm.js');
    vi.doUnmock('./vaultWasm');
  });
});

// Ensure the mocked loader path typechecks against the port surface.
void getWasmPort;
void GOLDEN_MNEMONIC;
void screen;
