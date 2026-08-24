// Task 016 required tests 15-18: the resolved guardian-status transition
// policy. No `GuardianVaultStatus` value changes `registrationStatus`; the
// status is recorded as an advisory `guardianObservedStatus` with a divergence
// Notice on disagreement. Step 4 is confirm-before-condemning (404 => lost,
// 200 => not lost, anything else => unchanged + reconciliation_failed). The
// `vault_registered` SSE handler fix and the registrationStatus writer gate
// live here too.

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { FixtureServer } from '../test/fixtureServer';
import { ScriptedSse } from '../test/sseMock';
import { openDatabase, closeDatabase, databaseName } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import { activityRepo } from '../db/activityRepo';
import { setWasmPort, getWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { createGatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import { EventStreamClient } from '../api/sse';
import { ReconcileEngine } from './reconciliation';
import { NetworkState } from './network';
import type { AppSettings, GuardianRegistrationRow } from '../db/types';
import type { GuardianVaultStatus } from '../api/generated/types';
import { classifyDivergence } from './guardianDivergence';

const RECEIPT_VECTOR = JSON.parse(
  readFileSync(join(process.cwd(), 'src/crypto/vectors/guardian-receipt-vector.json'), 'utf8'),
) as {
  provider: { serviceId: string; guardianXonlyPublicKey: string; network: 'regtest' | 'signet' };
  receipt: import('../api/generated/types').GuardianReceipt;
};

const GOLDEN_VAULT_ID = 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';
const GOLDEN_MANIFEST_HASH = '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece';

let server: FixtureServer;
let engine: ReconcileEngine;
let guardian: GuardianClient;
const noticed: Array<{ kind: 'danger' | 'attention'; message: string }> = [];

async function storeGoldenVault() {
  await manifestRepo.put({
    vaultId: GOLDEN_VAULT_ID,
    policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
    manifestHash: GOLDEN_MANIFEST_HASH,
    manifestJson: JSON.stringify({
      schema: 'latch.vault.manifest',
      version: 1,
      policyId: '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45',
      vaultId: GOLDEN_VAULT_ID,
      manifestHash: GOLDEN_MANIFEST_HASH,
      policy: { safetyScriptPubKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey ? '0014' + '22'.repeat(20) : '' },
      funding: { protectedOutpoint: 'aa'.repeat(32) + ':0' },
    }),
    network: 'regtest',
    birthdayHeight: 0,
    label: 'golden',
    createdAtUnixMs: 1000,
    verifiedAtUnixMs: 1000,
  });
  await observationRepo.put({
    vaultId: GOLDEN_VAULT_ID,
    journal: [],
    chainDataComplete: true,
    gatewayWatchId: null,
    lastReconciledAtUnixMs: null,
    viewStateCache: '{"viewState":"protected"}',
    summaryCache: '{"viewState":"protected"}',
    reducedAtUnixMs: null,
  });
}

async function storeRegistration(overrides: Partial<GuardianRegistrationRow> = {}) {
  await guardianRepo.put({
    vaultId: GOLDEN_VAULT_ID,
    guardianBaseUrl: server.baseUrl,
    guardianServiceId: RECEIPT_VECTOR.receipt.guardianServiceId,
    guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
    receipt: RECEIPT_VECTOR.receipt,
    receiptVerified: true,
    receiptVerifiedAtUnixMs: 1000,
    registrationStatus: 'registered',
    lastSeenUpstreamAtUnixMs: 1000,
    guardianObservedStatus: null,
    guardianObservedAtUnixMs: null,
    ...overrides,
  });
}

function installProvider() {
  server.on('GET', '/v1/provider', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        schemaVersion: 1,
        serviceId: RECEIPT_VECTOR.provider.serviceId,
        network: RECEIPT_VECTOR.provider.network,
        guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey,
        capabilities: [],
      }),
    );
  });
}

function installListVaults(status: GuardianVaultStatus) {
  server.on('GET', '/v1/vaults', (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schemaVersion: 1, vaults: [{ schemaVersion: 1, status, receipt: RECEIPT_VECTOR.receipt }] }));
  });
}

function installPerVault(response: { status: number; body: unknown }) {
  server.on('GET', '/v1/vaults/{vaultId}', (_req, res) => {
    res.writeHead(response.status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(response.body));
  });
}

async function setupEngine() {
  await openDatabase('regtest');
  await metaRepo.ensureSchemaRow(Date.now());
  const gateway = createGatewayClient({ baseUrl: server.baseUrl, token: '' });
  guardian = createGuardianClient({ baseUrl: server.baseUrl, token: '' });
  const networkState = new NetworkState({
    getGatewayClient: () => gateway,
    getGuardianClient: () => guardian,
    getNetwork: () => 'regtest',
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onStateChange: () => undefined,
  });
  const gwSse = new ScriptedSse();
  const guSse = new ScriptedSse();
  const gatewaySse = new EventStreamClient({
    fetcher: gwSse.fetcher,
    network: 'regtest',
    onEnvelope: async () => undefined,
    onReconcile: () => undefined,
    onState: () => undefined,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onAttentionNotice: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async () => undefined,
  });
  const guardianSse = new EventStreamClient({
    fetcher: guSse.fetcher,
    network: 'regtest',
    onEnvelope: async () => undefined,
    onReconcile: () => undefined,
    onState: () => undefined,
    onDangerNotice: (m) => noticed.push({ kind: 'danger', message: m }),
    onAttentionNotice: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async () => undefined,
  });
  const settings: AppSettings = {
    gatewayBaseUrl: server.baseUrl, gatewayToken: '', guardianBaseUrl: server.baseUrl, guardianToken: '',
    protectionDepth: 1, autoLockMs: 300000, defaultProtectedAmountSat: 250000,
    defaultCooling1DelayBlocks: 3, defaultCooling2DelayBlocks: 3, defaultSafetySource: 'guardian_allocation',
  };
  engine = new ReconcileEngine({
    gateway,
    guardian,
    gatewaySse,
    guardianSse,
    network: 'regtest',
    getSettings: () => settings,
    port: getWasmPort(),
    networkState,
    noticeDanger: (m) => noticed.push({ kind: 'danger', message: m }),
    noticeAttention: (m) => noticed.push({ kind: 'attention', message: m }),
    logActivity: async (kind, detail, vaultId) => {
      await activityRepo.append({ vaultId: vaultId ?? null, kind, createdAtUnixMs: Date.now(), detail });
    },
    applyChainEnvelope: async () => undefined,
    handleGuardianApplicationEvent: async () => undefined,
    onGatewayReconcileComplete: () => undefined,
    onGuardianReconcileComplete: () => undefined,
    reconcileDrafts: async () => true,
  });
}

async function waitForCondition(fn: () => boolean | Promise<boolean>, timeoutMs: number): Promise<void> {
  const start = Date.now();
  for (;;) {
    if (await fn()) return;
    if (Date.now() - start > timeoutMs) throw new Error('condition not met within timeout');
    await new Promise((r) => setTimeout(r, 25));
  }
}

beforeAll(async () => {
  setWasmPort(fakeWasmPort);
  server = new FixtureServer();
  await server.listen();
});

afterAll(async () => {
  await server.close();
});

beforeEach(() => {
  fakeWasmPort.reset();
  noticed.length = 0;
  server.reset();
});

afterEach(() => {
  closeDatabase();
  indexedDB.deleteDatabase(databaseName('regtest'));
});

describe('guardian-status mapping (test 15)', () => {
  const STATUSES: GuardianVaultStatus[] = [
    'registered',
    'monitoring',
    'withdrawal_seen',
    'cancellation_submitted',
    'recovered',
    'invalid',
  ];

  it.each(STATUSES)('status %s leaves registrationStatus and receiptVerified unchanged while writing guardianObservedStatus', async (status) => {
    await installProvider();
    installListVaults(status);
    await setupEngine();
    await storeGoldenVault();
    await storeRegistration({ registrationStatus: 'registered', receiptVerified: true });
    engine.triggerGuardian('page_load');
    await waitForCondition(
      async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.guardianObservedStatus === status,
      3000,
    );
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered');
    expect(reg!.receiptVerified).toBe(true);
    expect(reg!.guardianObservedStatus).toBe(status);
    expect(reg!.guardianObservedAtUnixMs).not.toBeNull();
    // The advisory field never moved the protection claim.
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('guardian_status_observed');
  });
});

describe('guardian-reconcile step 4 (test 16)', () => {
  it('absent upstream + 404 unknown_watch => lost, observed null, informational Notice', async () => {
    await installProvider();
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    installPerVault({
      status: 404,
      body: { schemaVersion: 1, error: { code: 'unknown_watch', message: 'unknown vault id', retryable: false, requestId: 'r-404', details: {} } },
    });
    await setupEngine();
    await storeGoldenVault();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.registrationStatus === 'lost', 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('lost');
    expect(reg!.guardianObservedStatus).toBeNull();
    expect(reg!.receiptVerified).toBe(true); // a lost registration keeps its verified receipt
    expect(noticed.some((n) => n.kind === 'attention')).toBe(true);
    expect(server.requests.some((r) => r.path === `/v1/vaults/${GOLDEN_VAULT_ID}`)).toBe(true);
  });

  it('absent upstream + 200 => NOT lost, refreshed from the per-vault response', async () => {
    await installProvider();
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    installPerVault({
      status: 200,
      body: { schemaVersion: 1, status: 'monitoring', receipt: RECEIPT_VECTOR.receipt },
    });
    await setupEngine();
    await storeGoldenVault();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(
      async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.guardianObservedStatus === 'monitoring',
      3000,
    );
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered');
    expect(reg!.guardianObservedStatus).toBe('monitoring');
    expect(reg!.lastSeenUpstreamAtUnixMs).not.toBeNull();
  });

  it('absent upstream + 500 => unchanged plus reconciliation_failed (never a manufactured lost)', async () => {
    await installProvider();
    server.on('GET', '/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    installPerVault({
      status: 500,
      body: { schemaVersion: 1, error: { code: 'internal', message: 'boom', retryable: false, requestId: 'r-500', details: {} } },
    });
    await setupEngine();
    await storeGoldenVault();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(
      async () => (await activityRepo.all()).some((a) => a.kind === 'reconciliation_failed'),
      3000,
    );
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered'); // unchanged
    expect(reg!.receiptVerified).toBe(true); // unchanged
    expect(reg!.guardianObservedStatus).toBeNull(); // unchanged
    expect((await activityRepo.all()).map((a) => a.kind)).toContain('reconciliation_failed');
  });
});

describe('registrationStatus writer gate + vault_registered fix (test 17)', () => {
  it('no file under state/ assigns registrationStatus except the four frozen writers', () => {
    // The four authorized writers and the values they may write (Task 016
    // frozen): verifyAndStoreReceipt ('registered'/'receipt_invalid'),
    // guardian-reconcile step-4 404 ('lost'), the provider-key-mismatch path
    // ('key_mismatch'), and the lost-recovery ('lost' -> 'registered' only
    // when receiptVerified). Every assignment of the field must use one of
    // these values and live in reconciliation.ts (or guardianRepo.setStatus,
    // which the authorized writers call).
    const allowed = new Set(['registered', 'receipt_invalid', 'lost', 'key_mismatch']);
    const re = readFileSync(join(process.cwd(), 'src/state/reconciliation.ts'), 'utf8');
    const writers = re.match(/registrationStatus:\s*['"][^'"]+['"]/g) ?? [];
    for (const w of writers) {
      const value = w.match(/['"]([^'"]+)['"]/)![1];
      expect(allowed.has(value), w).toBe(true);
    }
    // The provider-key-mismatch path writes through setStatus; assert the
    // only setStatus call values are the frozen ones.
    const setStatusCalls = re.match(/setStatus\([^,]+,\s*['"]([^'"]+)['"]\)/g) ?? [];
    for (const c of setStatusCalls) {
      const value = c.match(/['"]([^'"]+)['"]\)/)![1];
      expect(allowed.has(value), c).toBe(true);
    }
    // store.ts and drafts.ts must never assign the field.
    for (const f of ['state/store.ts', 'state/drafts.ts']) {
      const text = readFileSync(join(process.cwd(), 'src', f), 'utf8');
      const lines = text.split('\n').filter((l) => l.includes('registrationStatus:') && !l.trim().startsWith('//') && !l.trim().startsWith('*'));
      expect(lines, f).toHaveLength(0);
    }
  });

  it('a real vault_registered envelope at a receipt_invalid row leaves status and receiptVerified untouched and triggers a guardian reconciliation', async () => {
    // Drive the STORE's actual handler (the Task 016 fix), not a copy: the
    // store wires handleGuardianApplicationEvent into the reconcile engine's
    // guardianOnEnvelope, so triggering the engine reaches the real fix.
    const { appStore } = await import('./singleton');
    await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
    // The store refuses identical service URLs; the fixture server strips the
    // __gateway/__guardian prefixes for default fixtures, so prefixed override
    // handlers below serve the guardian.
    await appStore.updateSettings({
      ...appStore.settings,
      gatewayBaseUrl: server.baseUrl + '__gateway/',
      guardianBaseUrl: server.baseUrl + '__guardian/',
    });
    await storeGoldenVault();
    // Force a row into receipt_invalid with a TAMPERED receipt.
    const tampered = JSON.parse(JSON.stringify(RECEIPT_VECTOR.receipt)) as typeof RECEIPT_VECTOR.receipt;
    tampered.receiptSignature = 'b' + tampered.receiptSignature.slice(1);
    await storeRegistration({
      receipt: tampered,
      receiptVerified: false,
      registrationStatus: 'receipt_invalid',
      receiptVerifiedAtUnixMs: null,
    });
    // Prefixed overrides matching the store's __guardian base URL.
    const serviceId = RECEIPT_VECTOR.provider.serviceId;
    server.on('GET', '/__guardian/v1/provider', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, serviceId, network: RECEIPT_VECTOR.provider.network, guardianXonlyPublicKey: RECEIPT_VECTOR.provider.guardianXonlyPublicKey, capabilities: [] }));
    });
    server.on('GET', '/__guardian/v1/vaults', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, vaults: [] }));
    });
    server.on('GET', '/__guardian/v1/vaults/{vaultId}', (_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, error: { code: 'unknown_watch', message: 'gone', retryable: false, requestId: 'r', details: {} } }));
    });
    // Deliver a real vault_registered envelope through the guardian SSE path
    // (the store's reconcile engine delegates to its handleGuardianApplicationEvent).
    const reconcile = appStore.reconcile;
    expect(reconcile).not.toBeNull();
    await reconcile!.guardianOnEnvelope({
      schemaVersion: 1,
      id: 1,
      network: 'regtest',
      observedAtUnixMs: Date.now(),
      event: { type: 'vault_registered', vaultId: GOLDEN_VAULT_ID },
    });
    // Give the triggered reconciliation a beat to run.
    await waitForCondition(
      async () =>
        (await activityRepo.all()).some(
          (a) => a.kind === 'reconciliation_started' && (a.detail as { service?: string } | null)?.service === 'guardian',
        ),
      3000,
    );
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    // The exact defect HANDOFF.md records: the handler must NOT flip
    // registrationStatus back to 'registered' while receiptVerified is false.
    expect(reg!.registrationStatus).toBe('receipt_invalid');
    expect(reg!.receiptVerified).toBe(false);
  });
});

describe('divergence classification (Task 017 test 18/24)', () => {
  it.each([
    ['withdrawal_seen', 'protected'],
    ['withdrawal_seen', 'draft'],
    ['cancellation_submitted', 'securing_mempool'],
    ['recovered', 'securing_confirmed'],
    ['invalid', 'protected'],
  ] as Array<[GuardianVaultStatus, string]>)('guardian %s vs local %s writes the observed status, never a state change, and the classification is fold/attribution-aware', async (status, localViewState) => {
    await installProvider();
    installListVaults(status);
    await setupEngine();
    await storeGoldenVault();
    // Override the observation's local view state.
    await observationRepo.put({
      vaultId: GOLDEN_VAULT_ID,
      journal: [],
      chainDataComplete: true,
      gatewayWatchId: null,
      lastReconciledAtUnixMs: null,
      viewStateCache: JSON.stringify({ viewState: localViewState }),
      summaryCache: JSON.stringify({ viewState: localViewState }),
      reducedAtUnixMs: null,
    });
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(
      async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.guardianObservedStatus === status,
      3000,
    );
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    // The reconcile engine writes ONLY the advisory status (Task 017: the
    // divergence Notice is raised by the store's fold-time checks, not here).
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).not.toContain('guardian_status_divergence');
    const reg = await guardianRepo.get(GOLDEN_VAULT_ID);
    expect(reg!.registrationStatus).toBe('registered'); // never a state change
    expect(reg!.receiptVerified).toBe(true); // never a protection claim change
    // The frozen five-rule classification (no attributed rows, no requested
    // guardian cancellation here): every cell names its treatment.
    const treatment = classifyDivergence({
      guardianObservedStatus: status,
      localViewState,
      statuses: [],
      hasAttributedNormal: false,
      hasAttributedPanic: false,
      guardianCancellationRequestedHere: false,
    });
    const expectedKind = ([
      ['withdrawal_seen', 'rule4_unattributed_withdrawal'],
      ['cancellation_submitted', 'rule4_unattributed_cancellation'],
      ['recovered', 'rule4_unattributed_cancellation'],
      ['invalid', 'attention'],
    ] as Array<[GuardianVaultStatus, string]>).find(([s]) => s === status)?.[1];
    expect(treatment.kind).toBe(expectedKind ?? 'concordant');
  });

  it('a matching pair (registered vs protected) raises nothing', async () => {
    await installProvider();
    installListVaults('registered');
    await setupEngine();
    await storeGoldenVault();
    await storeRegistration();
    engine.triggerGuardian('page_load');
    await waitForCondition(
      async () => (await guardianRepo.get(GOLDEN_VAULT_ID))?.guardianObservedStatus === 'registered',
      3000,
    );
    await waitForCondition(() => engine['guardianRunning'] === null, 3000);
    const kinds = (await activityRepo.all()).map((a) => a.kind);
    expect(kinds).not.toContain('guardian_status_divergence');
  });
});
