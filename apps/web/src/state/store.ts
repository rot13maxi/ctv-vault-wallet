// The application store: the single wiring point for the DB connection, the
// two clients, the two SSE clients, health polling, reconciliation, the key
// session, and the React-visible state. No component, route, hook, or state
// module touches IndexedDB directly (source-level gate); all persistence
// flows through the repositories.

import { EventStreamClient } from '../api/sse';
import { createGatewayClient, type GatewayClient } from '../api/gateway';
import { createGuardianClient, type GuardianClient } from '../api/guardian';
import { makeFetcher } from '../api/fetcher';
import { classifyError } from '../api/errors';
import type { EventEnvelope } from '../api/generated/types';
import { openDatabase, closeDatabase } from '../db/connection';
import { metaRepo } from '../db/metaRepo';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import { activityRepo } from '../db/activityRepo';
import { envelopeRepo } from '../db/envelopeRepo';
import { walletRepo } from '../db/walletRepo';
import { settingsRepo } from '../db/settingsRepo';
import { draftRepo } from '../db/draftRepo';
import type { ActivityKind, ManifestRow, ObservationRow, GuardianRegistrationRow, AppSettings, VaultDraftRow } from '../db/types';
import { loadPersistedNetwork, savePersistedNetwork, type TestNetwork } from '../network';
import { loadSettings, saveSettings, validateSettings, type SettingsValidation } from './settings';
import { NetworkState } from './network';
import { NoticeStore } from './notices';
import { ReconcileEngine } from './reconciliation';
import { applyEnvelopeToAllVaults, foldVault } from './chainApplier';
import { DraftsEngine } from './drafts';
import { FeeReserveEngine } from './feeReserve';
import { WithdrawEngine, type BroadcastResult } from './withdraw';
import { RecoveryEngine } from './recovery';
import type { FeeSelection } from './fees';
import type { TransitionAttemptRow, TransitionKindString } from '../db/types';
import { transitionAttemptRepo } from '../db/transitionAttemptRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { depositRepo } from '../db/depositRepo';
import { navigate } from '../router';
import { wasmPort } from '../wasm/port';
import * as session from '../keys/session';
import { setAutoLockMs, onLock as sessionOnLock } from '../keys/session';
import { DepositsEngine } from './deposits';
import { SpendingEngine, type SpendingUtxo } from './spending';
import { spendingRepo } from '../db/spendingRepo';
import type { DepositSessionRow, SpendingReceiptRow } from '../db/types';

export interface VaultViewModel {
  manifest: ManifestRow;
  observation: ObservationRow | null;
  guardian: GuardianRegistrationRow | null;
  /** The promoted draft that created this vault, if any (for the safety
   * destination display address). */
  draft: VaultDraftRow | null;
  /** Task 018: whether this vault was imported watch-only (manifest
   * `watchOnly === true`; absent reads as false). Signing is structurally
   * unreachable for such a vault. */
  watchOnly: boolean;
  /** The current fold's view state (recomputed through WASM; cached only
   * before WASM has instantiated). */
  viewState: string | null;
  summary: unknown;
  rescanPlanTargets: Array<{ role: string; txid?: string; outpoint?: string }>;
}

export class AppStore {
  network: TestNetwork;
  settings: AppSettings = loadDefaultSettings();
  networkState: NetworkState;
  notices = new NoticeStore();
  gatewayClient: GatewayClient | null = null;
  guardianClient: GuardianClient | null = null;
  gatewaySse: EventStreamClient | null = null;
  guardianSse: EventStreamClient | null = null;
  reconcile: ReconcileEngine | null = null;
  draftsEngine: DraftsEngine | null = null;
  /** Task 017: the fee-reserve engine (single reserve path + liquidity
   * precheck) and the Withdraw/Cancel broadcast engine. */
  feeReserveEngine: FeeReserveEngine | null = null;
  withdrawEngine: WithdrawEngine | null = null;
  /** Task 018: the recovery-kit engine (export, import/restore, reset,
   * watch-only promotion). */
  recoveryEngine: RecoveryEngine | null = null;
  /** Task 020: the deposit-session engine (ingress detection, deposit UX,
   * sweep orchestration). */
  depositsEngine: DepositsEngine | null = null;
  /** Task 025: the Spending engine (receive-to-Spending issuance, balance
   * discovery, and the Send flow). */
  spendingEngine: SpendingEngine | null = null;
  vaults: VaultViewModel[] = [];
  /** Task 016: vault drafts for the Savings list and pending screen, in
   * createdAtUnixMs order. */
  drafts: VaultDraftRow[] = [];
  /** Task 020: open/terminal deposit sessions for the Savings/Home deposit
   * surface, in createdAtUnixMs order. */
  depositSessions: DepositSessionRow[] = [];
  /** Task 025: issued SpendingReceive receipts for the Home/Receive surface,
   * in createdAtUnixMs order. */
  spendingReceipts: SpendingReceiptRow[] = [];
  /** Task 025: the live-verified unspent Spending-balance UTXOs (the union of
   * the three frozen sources), recomputed after every mutation. */
  spendingUtxos: SpendingUtxo[] = [];
  /** Task 025: Home's real Spending total, derived from `spendingUtxos` (null
   * on overflow or while unverified — never an invented number). */
  spendingBalanceSat: number | null = null;
  activityRows: Array<{ seq: number; kind: string; createdAtUnixMs: number; vaultId: string | null; requestId: string | null; detail: unknown }> = [];
  unlocked = false;
  masterFingerprint: string | null = null;
  hasEnvelope = false;
  coreVersion: string | null = null;
  versionCapabilities: string[] = [];
  blockedNewerVersion = false;
  blockedOtherTabs = false;
  storagePersisted: boolean | null = null;
  /** Task 018: whether the current database holds any vault, draft, or
   * fee-source row (the frozen "existing data" predicate that gates whether
   * "Restore from a recovery kit" is offered on the unlock screen). */
  hasVaultData = false;
  /** The last attempted-path to restore after unlock (never in the URL). */
  pendingRouteAfterUnlock: string | null = null;

  private listeners = new Set<() => void>();
  private initialized = false;
  /** Incremented on every emit so `useSyncExternalStore` re-renders. */
  version = 0;

  constructor() {
    this.network = loadPersistedNetwork();
    this.settings = loadDefaultSettings();
    // Notice changes (add/dismiss/clear) must re-render the NoticeRegion,
    // which subscribes through the app store's version counter. Bridge the
    // standalone NoticeStore's emissions into the app store's emit so dismiss
    // (and new notices) actually reflect on screen.
    this.notices.subscribe(() => this.emit());
    this.networkState = new NetworkState({
      getGatewayClient: () => this.gatewayClient,
      getGuardianClient: () => this.guardianClient,
      getNetwork: () => this.network,
      onDangerNotice: (m) => this.notices.danger('Service configuration', m),
      onStateChange: () => this.emit(),
    });
  }

  /** Test-only reset: a clean store state backed by a freshly opened DB. */
  async resetForTest(opts: {
    network?: TestNetwork;
    unlocked?: boolean;
    hasEnvelope?: boolean;
  } = {}): Promise<void> {
    closeDatabase();
    await openDatabase(opts.network ?? 'regtest');
    await metaRepo.ensureSchemaRow(Date.now());
    this.network = opts.network ?? 'regtest';
    savePersistedNetwork(this.network);
    this.unlocked = opts.unlocked ?? false;
    this.hasEnvelope = opts.hasEnvelope ?? false;
    this.vaults = [];
    this.drafts = [];
    this.activityRows = [];
    this.depositSessions = [];
    this.spendingReceipts = [];
    this.spendingUtxos = [];
    this.spendingBalanceSat = null;
    this.masterFingerprint = null;
    this.pendingRouteAfterUnlock = null;
    this.notices.clear();
    this.blockedNewerVersion = false;
    this.blockedOtherTabs = false;
    this.networkState.setConnectivity('online');
    this.emit();
  }

  subscribe(cb: () => void): () => void {
    this.listeners.add(cb);
    return () => this.listeners.delete(cb);
  }
  emit(): void {
    this.version += 1;
    for (const cb of this.listeners) cb();
  }
  /** The store's pure getters trigger no re-render loop; components read
   * fields directly after subscribing. */
  getVersionInfo(): { coreVersion: string | null; capabilities: string[] } {
    return { coreVersion: this.coreVersion, capabilities: this.versionCapabilities };
  }

  // -------------------------------------------------------------------------
  // Lifecycle
  // -------------------------------------------------------------------------

  async init(): Promise<void> {
    if (this.initialized) return;
    this.initialized = true;
    await this.openForNetwork(this.network);
    // Fail closed: a database from a newer version leaves NO database open
    // (openDatabase rejected). Bail out before touching repositories or
    // starting clients — the blocking screen renders instead of a crash.
    if (this.blockedNewerVersion) {
      this.emit();
      return;
    }
    this.wireConnectivity();
    this.wireAutoLock();
    this.networkState.startPolling();
    await this.refreshAll();
    await this.refreshVaults();
    await this.refreshDrafts();
    await this.refreshSessions();
    await this.refreshReceipts();
    await this.refreshHasVaultData();
    // Task 025: load the persisted optimistic-spent set (a reload before the
    // gateway confirms a send's spend must not resurrect a spent UTXO) and
    // recompute the Spending balance from the fresh source rows.
    if (this.spendingEngine) {
      await this.spendingEngine.loadOptimisticSpent();
      await this.refreshSpendingBalance();
    }
    // Establish chain freshness at boot (a frozen `canSign`/`canBroadcast`
    // precondition): a fresh wallet has no vault to trigger the frozen
    // page-load reconciliation, so without this the first successful
    // `GET /v1/network` would never happen and creating a vault would be
    // permanently disabled. The 60 s freshness window is refreshed by later
    // reconciliations exactly as frozen; a failure here leaves freshness
    // `unknown` and creation disabled with the frozen stale/offline sentence.
    if (this.gatewayClient) {
      try {
        await this.gatewayClient.getNetwork();
        this.networkState.recordNetworkQuery(Date.now());
      } catch {
        // Health polling retries; freshness stays unknown until reachable.
      }
    }
    void this.loadVersionInfo();
    // Page load with >= 1 stored vault OR an awaiting-funding draft: full
    // reconciliation (drafts are reconciled after the stream reopens and
    // before vault watches are re-registered).
    const manifests = await manifestRepo.getAll();
    const pendingDrafts = await draftRepo.listByStatus('awaiting_funding');
    if (manifests.length > 0 || pendingDrafts.length > 0) {
      this.reconcile?.triggerGateway('page_load');
      this.reconcile?.triggerGuardian('page_load');
    }
    // Start the SSE clients (first connection of a page session: no cursor).
    this.gatewaySse?.start();
    this.guardianSse?.start();
    this.emit();
  }

  private async openForNetwork(network: TestNetwork): Promise<void> {
    try {
      await openDatabase(network, {
        onBlocked: () => {
          this.blockedOtherTabs = true;
          this.emit();
        },
      });
    } catch (err) {
      if (err instanceof Error && err.name === 'NewerVersionError') {
        this.blockedNewerVersion = true;
        this.emit();
        return;
      }
      throw err;
    }
    this.blockedOtherTabs = false;
    await metaRepo.ensureSchemaRow(Date.now());
    this.hasEnvelope = await envelopeRepo.exists();
    this.settings = await loadSettings(network);
    this.networkState.setConnectivity(navigator.onLine ? 'online' : 'offline');
    this.rebuildClients();
    const persisted = await metaRepo.getStoragePersisted();
    this.storagePersisted = persisted;
    this.emit();
  }

  /** Switch the active network: closes one database and opens the other. */
  /** Switch the active network: closes one database and opens the other, and
   * LOCKS the session — the session's decrypted plaintext came from the
   * previous network's envelope and must never be used for the other
   * network's database (one database per network; the new network's envelope,
   * if any, is a different secret). `session.lock()` zero-fills the retained
   * buffer and redirects to /unlock, which shows the unlock screen when the
   * new network has an envelope and the import screen when it does not. */
  async switchNetwork(network: TestNetwork): Promise<void> {
    if (network === this.network) return;
    session.lock();
    this.destroyClients();
    closeDatabase();
    this.network = network;
    savePersistedNetwork(network);
    await this.openForNetwork(network);
    // Fail closed: a database from a newer version leaves no database open;
    // render the blocking screen instead of touching repositories below.
    if (this.blockedNewerVersion) {
      this.emit();
      return;
    }
    this.networkState.startPolling();
    await this.refreshAll();
    await this.refreshVaults();
    await this.refreshDrafts();
    await this.refreshSessions();
    await this.refreshReceipts();
    await this.refreshHasVaultData();
    // Task 025: load the persisted optimistic-spent set and recompute the
    // Spending balance for the newly active network.
    if (this.spendingEngine) {
      await this.spendingEngine.loadOptimisticSpent();
      await this.refreshSpendingBalance();
    }
    if ((await manifestRepo.getAll()).length > 0 || (await depositRepo.getOpen(network))) {
      this.reconcile?.triggerGateway('network_switch');
      this.reconcile?.triggerGuardian('network_switch');
    }
    this.gatewaySse?.start();
    this.guardianSse?.start();
    this.emit();
  }

  private destroyClients(): void {
    this.gatewaySse?.destroy();
    this.guardianSse?.destroy();
    this.gatewaySse = null;
    this.guardianSse = null;
    this.gatewayClient = null;
    this.guardianClient = null;
    this.reconcile = null;
    this.draftsEngine = null;
    this.feeReserveEngine = null;
    this.withdrawEngine = null;
    this.recoveryEngine = null;
    this.depositsEngine = null;
    this.spendingEngine = null;
  }

  private rebuildClients(): void {
    this.destroyClients();
    const s = this.settings;
    this.gatewayClient = createGatewayClient({
      baseUrl: s.gatewayBaseUrl,
      token: s.gatewayToken,
    });
    this.guardianClient = createGuardianClient({
      baseUrl: s.guardianBaseUrl,
      token: s.guardianToken,
    });
    // The SSE clients are created FIRST; the reconcile engine below receives
    // the actual client references. Their callbacks reference `this.reconcile!`
    // lazily (events only arrive after start()), which is safe. Constructing
    // the reconcile engine with a deps snapshot taken before the SSE clients
    // existed would leave `gatewaySse`/`guardianSse` null and crash every
    // reconciliation on `gatewaySse.stop()`.
    this.gatewaySse = new EventStreamClient({
      fetcher: makeClientFetcher(this.gatewayClient),
      network: this.network,
      onEnvelope: (env) => this.reconcile!.gatewayOnEnvelope(env),
      onReconcile: (trigger, _details) => this.reconcile!.triggerGateway(trigger),
      onState: (s) => this.networkState.setGatewaySseState(s),
      onDangerNotice: (m) => this.notices.danger('Chain service', m),
      onAttentionNotice: (m) => this.notices.attention('Chain service', m),
      logActivity: async (kind, detail) => this.logActivity(kind as ActivityKind, detail, null),
    });
    this.guardianSse = new EventStreamClient({
      fetcher: makeClientFetcher(this.guardianClient),
      network: this.network,
      onEnvelope: (env) => this.reconcile!.guardianOnEnvelope(env),
      onReconcile: (trigger, _details) => this.reconcile!.triggerGuardian(trigger),
      onState: (s) => this.networkState.setGuardianSseState(s),
      onDangerNotice: (m) => this.notices.danger('Guardian service', m),
      onAttentionNotice: (m) => this.notices.attention('Guardian service', m),
      logActivity: async (kind, detail) => this.logActivity(kind as ActivityKind, detail, null),
    });
    this.reconcile = new ReconcileEngine({
      gateway: this.gatewayClient,
      guardian: this.guardianClient,
      gatewaySse: this.gatewaySse,
      guardianSse: this.guardianSse,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      noticeDanger: (m: string, action?: { label: string; run: () => void }) =>
        this.notices.danger('Chain service', m, action),
      noticeAttention: (m: string, action?: { label: string; run: () => void }) =>
        this.notices.attention('Guardian', m, action),
      logActivity: (kind: ActivityKind, detail?: unknown, vaultId?: string | null) =>
        this.logActivity(kind, detail, vaultId ?? null),
      applyChainEnvelope: (env: EventEnvelope) => this.applyChainEnvelope(env),
      handleGuardianApplicationEvent: (env: EventEnvelope) =>
        this.handleGuardianApplicationEvent(env),
      onGatewayReconcileComplete: () => {
        void this.refreshVaults();
        // Task 017: keep the standing fee-reserve watch registered across
        // gateway restarts (idempotent; no-op once registered).
        void this.ensureFeeReserveWatch();
      },
      onGuardianReconcileComplete: () => {
        void this.refreshVaults().then(() => this.runWithdrawChecks());
      },
      reconcileDrafts: () => this.reconcileDrafts(),
    });
    // Task 020: the deposit-session engine — constructed after the reconcile
    // engine so it can reuse `reconcileGatewayVault`/`reRegister` unmodified
    // per bucket (no session-specific branch anywhere in reconciliation.ts).
    this.depositsEngine = new DepositsEngine({
      gateway: this.gatewayClient,
      guardian: this.guardianClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      noticeDanger: (m: string, body?: string) =>
        this.notices.danger('Receive to Savings', body ? `${m} ${body}` : m),
      noticeAttention: (m: string, body?: string) =>
        this.notices.attention('Receive to Savings', body ? `${m} ${body}` : m),
      logActivity: (kind, detail, vaultId, requestId) =>
        this.logActivityWithRequestId(kind as ActivityKind, detail, vaultId ?? null, requestId),
      reconcileGatewayVault: async (vaultId, trigger) => {
        const r = this.reconcile;
        if (!r) return { ok: false };
        return r.reconcileGatewayVault(vaultId, trigger);
      },
      reRegister: (vaultId) => this.reconcile?.reRegister(vaultId) ?? Promise.resolve(),
      refreshSessions: () => this.refreshSessions(),
      refreshVaults: () => this.refreshVaults(),
      canSign: () => this.networkState.canSign(this.unlocked),
      canBroadcast: () => this.networkState.canBroadcast(this.unlocked),
    });
    // Task 025: the Spending engine — constructed after the reconcile engine
    // so it reuses the store's live vault/session/receipt arrays (the frozen
    // balance union of released vaults, IngressChange, and SpendingReceive).
    this.spendingEngine = new SpendingEngine({
      gateway: this.gatewayClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      noticeDanger: (m: string, body?: string) =>
        this.notices.danger('Send', body ? `${m} ${body}` : m),
      noticeAttention: (m: string, body?: string) =>
        this.notices.attention('Receive to Spending', body ? `${m} ${body}` : m),
      logActivity: (kind, detail, vaultId) =>
        this.logActivity(kind as ActivityKind, detail, vaultId ?? null),
      refreshVaults: () => this.refreshVaults(),
      refreshSessions: () => this.refreshSessions(),
      refreshReceipts: () => this.refreshReceipts(),
      canSign: () => this.networkState.canSign(this.unlocked),
      canBroadcast: () => this.networkState.canBroadcast(this.unlocked),
      getVaults: () => this.vaults,
      getSessions: () => this.depositSessions,
      getReceipts: () => this.spendingReceipts,
    });
    this.draftsEngine = new DraftsEngine({
      gateway: this.gatewayClient,
      guardian: this.guardianClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      noticeDanger: (m: string) => this.notices.danger('Protect', m),
      noticeAttention: (m: string, body?: string) =>
        this.notices.attention('Protect', body ? `${m} ${body}` : m),
      logActivity: (kind, detail, vaultId, requestId) =>
        this.logActivityWithRequestId(kind as ActivityKind, detail, vaultId ?? null, requestId),
      reconcileGatewayVault: async (vaultId, trigger) => {
        const r = this.reconcile;
        if (!r) return { ok: false };
        return r.reconcileGatewayVault(vaultId, trigger);
      },
      reRegister: (vaultId) => this.reconcile?.reRegister(vaultId) ?? Promise.resolve(),
      refreshVaults: () => this.refreshVaults(),
      refreshDrafts: () => this.refreshDrafts(),
      canSign: () => this.networkState.canSign(this.unlocked),
      canBroadcast: () => this.networkState.canBroadcast(this.unlocked),
    });
    // Task 017: the fee-reserve engine (constructed first — the withdraw
    // engine depends on it).
    this.feeReserveEngine = new FeeReserveEngine({
      gateway: this.gatewayClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      noticeDanger: (m: string) => this.notices.danger('Fee reserve', m),
      noticeAttention: (m: string, body?: string) =>
        this.notices.attention('Fee reserve', body ? `${m} ${body}` : m),
      logActivity: (kind, detail, vaultId) =>
        this.logActivity(kind as ActivityKind, detail, vaultId ?? null),
      canBroadcast: () => this.networkState.canBroadcast(this.unlocked),
    });
    this.withdrawEngine = new WithdrawEngine({
      gateway: this.gatewayClient,
      guardian: this.guardianClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      feeReserve: this.feeReserveEngine,
      noticeDanger: (heading, body, action) => this.notices.danger(heading, body, action),
      noticeAttention: (heading, body, action) => this.notices.attention(heading, body, action),
      logActivity: (kind, detail, vaultId) =>
        this.logActivity(kind as ActivityKind, detail, vaultId ?? null),
      canSign: () => this.networkState.canSign(this.unlocked),
      canBroadcast: () => this.networkState.canBroadcast(this.unlocked),
      refreshVaults: () => this.refreshVaults(),
      reconcileGatewayVault: async (vaultId, trigger) => {
        const r = this.reconcile;
        if (!r) return { ok: false };
        return r.reconcileGatewayVault(vaultId, trigger);
      },
    });
    // Task 018: the recovery-kit engine — built from the existing bindings
    // (verify_manifest / seedMatchManifest / vault_plan) and existing service
    // calls (createWatch via reconcileGatewayVault, reRegister), never a new
    // binding or endpoint.
    this.recoveryEngine = new RecoveryEngine({
      gateway: this.gatewayClient,
      guardian: this.guardianClient,
      network: this.network,
      getSettings: () => this.settings,
      port: wasmPort,
      networkState: this.networkState,
      logActivity: (kind, detail, vaultId) =>
        this.logActivity(kind as ActivityKind, detail, vaultId ?? null),
      reconcileGatewayVault: async (vaultId, trigger) => {
        const r = this.reconcile;
        if (!r) return { ok: false };
        return r.reconcileGatewayVault(vaultId, trigger);
      },
      reRegister: (vaultId) => this.reconcile?.reRegister(vaultId) ?? Promise.resolve(),
      refreshFeeSources: async () => {
        const e = this.feeReserveEngine;
        if (!e) return;
        await e.refreshCandidates();
      },
    });
  }

  private async logActivityWithRequestId(
    kind: ActivityKind,
    detail?: unknown,
    vaultId?: string | null,
    requestId?: string | null,
  ): Promise<void> {
    await activityRepo.append({
      vaultId: vaultId ?? null,
      kind,
      createdAtUnixMs: Date.now(),
      requestId: requestId ?? null,
      detail: detail ?? null,
    });
    this.emit();
  }

  private wireConnectivity(): void {
    window.addEventListener('online', () => {
      this.networkState.setConnectivity('online');
      this.gatewaySse?.handleOnline();
      this.guardianSse?.handleOnline();
    });
    window.addEventListener('offline', () => {
      this.networkState.setConnectivity('offline');
      this.gatewaySse?.handleOffline();
      this.guardianSse?.handleOffline();
    });
  }

  private wireAutoLock(): void {
    const activity = () => session.resetActivity();
    window.addEventListener('pointerdown', activity);
    window.addEventListener('keydown', activity);
    sessionOnLock(() => {
      this.unlocked = false;
      this.masterFingerprint = null;
      this.pendingRouteAfterUnlock = window.location.pathname;
      void this.logActivity('wallet_locked', undefined, null);
      window.history.pushState({}, '', '/unlock');
      this.emit();
    });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') session.resetActivity();
    });
  }

  private async loadVersionInfo(): Promise<void> {
    try {
      const info = await wasmPort.versionInfo();
      this.coreVersion = info.coreVersion;
      this.versionCapabilities = info.capabilities;
      this.emit();
    } catch {
      // WASM unavailable; About shows a fallback.
    }
  }

  // -------------------------------------------------------------------------
  // Settings
  // -------------------------------------------------------------------------

  async updateSettings(next: typeof this.settings): Promise<SettingsValidation> {
    const validation = validateSettings(next);
    if (!validation.ok) return validation;
    this.settings = next;
    await saveSettings(next);
    setAutoLockMs(next.autoLockMs);
    this.rebuildClients();
    this.networkState.startPolling();
    await this.networkState.pollAll();
    this.gatewaySse?.start();
    this.guardianSse?.start();
    // protectionDepth feeds every vault's view-state fold; recompute the
    // UI-facing rows so the ladder reflects the new depth immediately (no
    // page reload, no chain event required). The fold is a pure function of
    // the stored journal + current settings, so this is safe on any settings
    // change.
    await this.refreshVaults();
    this.emit();
    return validation;
  }

  // -------------------------------------------------------------------------
  // Key session
  // -------------------------------------------------------------------------

  async unlock(password: string): Promise<{ ok: boolean; error?: string; failedAttempts?: number }> {
    try {
      const result = await session.unlock(password);
      this.unlocked = true;
      this.masterFingerprint = result.masterFingerprint;
      await this.logActivity('wallet_unlocked', undefined, null);
      this.emit();
      // Task 017: register the standing fee-reserve watch now that the key
      // session is available (idempotent).
      void this.ensureFeeReserveWatch();
      // Task 025: load the optimistic-spent set and refresh the Spending
      // balance now that the session can derive/receive.
      if (this.spendingEngine) {
        void this.spendingEngine.loadOptimisticSpent().then(() => this.refreshSpendingBalance());
      }
      return { ok: true };
    } catch (err) {
      await session.recordFailedUnlock();
      await this.logActivity('wallet_unlock_failed', { reason: (err as Error).name }, null);
      const attempts = await session.getFailedUnlockAttempts();
      this.emit();
      return { ok: false, error: (err as Error).name, failedAttempts: attempts };
    }
  }

  lock(): void {
    session.lock();
  }

  /** Create the wallet: import a mnemonic, set a password, store the
   * encrypted envelope, and request persistent storage once. The secret-using
   * validation happens inside `session.importWallet` (deriveKeys is callable
   * only from `src/keys/session.ts`, enforced by a source-level gate). */
  async createWallet(input: {
    mnemonic: string;
    password: string;
  }): Promise<{ ok: boolean; error?: string }> {
    try {
      const imported = await session.importWallet({
        mnemonic: input.mnemonic,
        password: input.password,
        network: this.network,
      });
      this.hasEnvelope = true;
      const now = Date.now();
      await walletRepo.create({
        network: this.network,
        label: 'Latch wallet',
        masterFingerprint: imported.masterFingerprint,
        createdAtUnixMs: now,
      });
      await this.logActivity('wallet_created', { masterFingerprint: imported.masterFingerprint }, null);
      // Frozen: navigator.storage.persist() requested once at wallet creation.
      if (navigator.storage?.persist) {
        try {
          const persisted = await navigator.storage.persist();
          await metaRepo.setStoragePersisted(persisted);
          this.storagePersisted = persisted;
        } catch {
          await metaRepo.setStoragePersisted(false);
          this.storagePersisted = false;
        }
      }
      this.emit();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: (err as Error).message };
    }
  }

  /** Register (or re-register) a vault with the guardian — explicit user
   * action; the guardian's refusal renders the frozen string with a Retry
   * action, never an automatic retry. */
  async registerWithGuardian(vaultId: string): Promise<void> {
    await this.reconcile?.reRegister(vaultId);
    await this.refreshVaults();
  }

  // -------------------------------------------------------------------------
  // Manifest import
  // -------------------------------------------------------------------------

  async importManifest(manifestJson: string): Promise<{ ok: boolean; error?: string; stage?: string; detail?: string }> {
    let verified;
    try {
      verified = await wasmPort.verifyManifest(manifestJson);
    } catch (err) {
      await this.logActivity('manifest_rejected', { reason: (err as Error).message }, null);
      return { ok: false, error: 'invalid_manifest', detail: (err as Error).message };
    }
    let parsed: { metadata?: { createdAtUnixMs?: number; birthdayHeight?: number; label?: string } };
    try {
      parsed = JSON.parse(manifestJson);
    } catch {
      await this.logActivity('manifest_rejected', { reason: 'not JSON' }, null);
      return { ok: false, error: 'invalid_manifest', detail: 'manifest is not valid JSON' };
    }
    const now = Date.now();
    await manifestRepo.put({
      vaultId: verified.vaultId,
      policyId: verified.policyId,
      manifestHash: verified.manifestHash,
      manifestJson,
      network: this.network,
      birthdayHeight: parsed.metadata?.birthdayHeight ?? null,
      label: parsed.metadata?.label ?? verified.vaultId.slice(0, 8),
      createdAtUnixMs: parsed.metadata?.createdAtUnixMs ?? now,
      verifiedAtUnixMs: now,
    });
    await observationRepo.put({
      vaultId: verified.vaultId,
      journal: [],
      chainDataComplete: false,
      gatewayWatchId: null,
      lastReconciledAtUnixMs: null,
      viewStateCache: null,
      summaryCache: null,
      reducedAtUnixMs: null,
    });
    await this.logActivity('manifest_imported', { vaultId: verified.vaultId }, verified.vaultId);
    await this.refreshVaults();
    // Register with the guardian (explicit user action in the UI) and
    // reconcile the new vault's chain view.
    this.reconcile?.triggerGateway('manifest_imported');
    this.emit();
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // Event application
  // -------------------------------------------------------------------------

  private async applyChainEnvelope(env: EventEnvelope): Promise<void> {
    await applyEnvelopeToAllVaults(
      {
        port: wasmPort,
        getConfig: () => ({ protectionDepth: this.settings.protectionDepth }),
        onJournalBoundReached: (_vaultId) => this.reconcile?.triggerGateway('journal_bound'),
        logActivity: (kind, detail, vaultId) => this.logActivity(kind as ActivityKind, detail, vaultId ?? null),
      },
      env,
    );
    // Task 016 external funding: a `transaction_confirmed` envelope whose
    // txid is not already known to any vault is probed against every
    // awaiting-funding draft (bounded vout probe; no polling).
    if (env.event.type === 'transaction_confirmed' && this.draftsEngine) {
      await this.draftsEngine.handleTransactionConfirmed(env.event.txid);
    }
    // Task 017 fee reserve: a confirmed txid this watch produced is probed for
    // reserve outputs; an `outpoint_spent` on a recorded reserve outpoint marks
    // it spent. An unconfirmed reserve payment is invisible (no mempool event
    // for a script-pubkey watch).
    if (this.feeReserveEngine) {
      if (env.event.type === 'transaction_confirmed') {
        await this.feeReserveEngine.handleTransactionConfirmed(env.event.txid);
      } else if (env.event.type === 'outpoint_spent') {
        await this.feeReserveEngine.handleOutpointSpent(
          `${env.event.outpoint.txid}:${env.event.outpoint.vout}`,
          env.event.spendingTxid,
        );
      }
    }
    // Task 020 deposit sessions: a mempool/confirmation hint is probed against
    // the open session's ingress script (the frozen detection dispatch); a
    // confirmation of the session's OWN sweep moves it to
    // `confirming_protection`; every envelope re-runs the read-only rollup.
    if (this.depositsEngine) {
      if (env.event.type === 'transaction_mempool_seen') {
        await this.depositsEngine.handleIngressTxidHint(env.event.txid);
      } else if (env.event.type === 'transaction_confirmed') {
        await this.depositsEngine.handleIngressTxidHint(env.event.txid, {
          confirmedHeight: env.event.height,
        });
        await this.depositsEngine.handleSweepConfirmed(env.event.txid);
      }
      await this.depositsEngine.rollupSession();
    }
    // Task 025 Spending: a confirmed txid is probed against every issued
    // SpendingReceive address; a payment to one IS Spending balance directly,
    // the moment it confirms. A vault reaching `released` (or a confirmed
    // IngressChange) feeds the balance automatically through the normal
    // refresh below — no further user action.
    if (this.spendingEngine && env.event.type === 'transaction_confirmed') {
      await this.spendingEngine.handleTransactionConfirmed(env.event.txid, {
        confirmedHeight: env.event.height,
      });
    }
    await this.refreshVaults();
    // Task 025: the Spending balance is live-verified, so every chain event
    // (a vault reaching `released`, a confirmed IngressChange, a confirmed
    // SpendingReceive payment, or a confirmed spend of any of them) refreshes
    // it from the current source arrays.
    await this.refreshSpendingBalance();
    // Task 017: the unattributed-transition alarm runs on every fold.
    await this.runWithdrawChecks();
    // A live chain event is fresh chain data: refresh the network-freshness
    // window (otherwise a long-lived wallet — e.g. the withdraw-live harness
    // creating a second, third, and fourth vault — goes stale 60 s after the
    // last `/v1/network` query even though its view of the chain is current,
    // disabling every `canBroadcast`/`canSign` action).
    this.networkState.recordNetworkQuery(Date.now());
  }

  private async handleGuardianApplicationEvent(env: EventEnvelope): Promise<void> {
    const e = env.event;
    switch (e.type) {
      case 'vault_registered': {
        // Task 016 frozen fix (the defect HANDOFF.md records as found-and-
        // not-fixed): this handler used to write `registrationStatus:
        // 'registered'` unconditionally, so a row sitting at `receipt_invalid`
        // could be flipped back to `registered` while `receiptVerified` stayed
        // `false`. New behavior: re-read the row fresh, update
        // `lastSeenUpstreamAtUnixMs` (the envelope carries no status, so only
        // the fields this handler owns are touched) and TRIGGER a guardian
        // reconciliation; it never writes `registrationStatus` at all.
        const reg = await guardianRepo.get(e.vaultId);
        if (reg) {
          await guardianRepo.put({
            ...reg,
            lastSeenUpstreamAtUnixMs: Date.now(),
          });
        }
        this.reconcile?.triggerGuardian('vault_registered');
        break;
      }
      case 'withdrawal_detected': {
        await this.logActivity('withdrawal_detected', { transitionId: e.transitionId }, e.vaultId);
        this.notices.attention('Withdrawal detected', 'A withdrawal is moving toward your destination.');
        // Refresh the guardian's own view (GET /v1/vaults) so the advisory
        // `guardianObservedStatus` catches up to the withdrawal the guardian
        // just reported. Without this, a vault whose begin the guardian has
        // already seen keeps reading the pre-withdrawal status (e.g.
        // 'monitoring'), the divergence classification treats a settled
        // withdrawal as a disagreement, and the neutral "Guardian has seen
        // this withdrawal" line never renders.
        this.reconcile?.triggerGuardian('withdrawal_detected');
        break;
      }
      case 'cancellation_submitted': {
        await this.logActivity('cancellation_submitted', { txid: e.txid }, e.vaultId);
        this.notices.danger('Cancellation submitted', 'Funds are moving to safety.');
        this.reconcile?.triggerGuardian('cancellation_submitted');
        break;
      }
      case 'guardian_audit': {
        await this.logActivity('guardian_audit', { action: e.action, outcome: e.outcome }, e.vaultId);
        break;
      }
    }
    await this.refreshVaults();
  }

  // -------------------------------------------------------------------------
  // Re-read the UI-facing rows
  // -------------------------------------------------------------------------

  async refreshVaults(): Promise<void> {
    const manifests = await manifestRepo.getAll();
    const observations = await observationRepo.getAll();
    const guardians = await guardianRepo.getAll();
    const drafts = await draftRepo.getAll();
    const obsByVault = new Map(observations.map((o) => [o.vaultId, o]));
    const guByVault = new Map(guardians.map((g) => [g.vaultId, g]));
    const draftByVault = new Map(
      drafts.filter((d) => d.vaultId !== null).map((d) => [d.vaultId as string, d]),
    );

    const models: VaultViewModel[] = [];
    for (const manifest of manifests.sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs)) {
      const observation = obsByVault.get(manifest.vaultId) ?? null;
      let viewState: string | null = null;
      let summary: unknown = null;
      if (observation) {
        if (observation.summaryCache) {
          try {
            const cached = JSON.parse(observation.summaryCache) as { viewState?: string };
            viewState = cached.viewState ?? null;
            summary = observation.summaryCache ? JSON.parse(observation.summaryCache) : null;
          } catch {
            viewState = null;
          }
        }
        // Recompute through WASM when available (cache is never authority).
        try {
          const folded = await foldVault(
            {
              port: wasmPort,
              getConfig: () => ({ protectionDepth: this.settings.protectionDepth }),
              onJournalBoundReached: () => undefined,
              logActivity: async () => undefined,
            },
            manifest.vaultId,
          );
          if (folded) {
            viewState = folded.viewState;
            summary = folded.summary;
          }
        } catch {
          // WASM not yet ready; the cached fold paints first.
        }
      }
      models.push({
        manifest,
        observation,
        guardian: guByVault.get(manifest.vaultId) ?? null,
        draft: draftByVault.get(manifest.vaultId) ?? null,
        watchOnly: manifest.watchOnly === true,
        viewState,
        summary,
        rescanPlanTargets: [],
      });
    }
    this.vaults = models;
    // anyVaultReorging for the capability booleans.
    this.networkState.setAnyVaultReorging(
      models.some((m) => (m.summary as { reorg?: unknown } | null)?.reorg !== null && (m.summary as { reorg?: unknown } | null)?.reorg !== undefined),
    );
    this.emit();
  }

  async refreshActivity(): Promise<void> {
    const rows = await activityRepo.all();
    this.activityRows = rows
      .sort((a, b) => b.createdAtUnixMs - a.createdAtUnixMs)
      .map((r) => ({
        seq: r.seq,
        kind: r.kind,
        createdAtUnixMs: r.createdAtUnixMs,
        vaultId: r.vaultId,
        requestId: r.requestId,
        detail: r.detail,
      }));
    this.emit();
  }

  async refreshDrafts(): Promise<void> {
    this.drafts = (await draftRepo.getAll()).sort(
      (a, b) => a.createdAtUnixMs - b.createdAtUnixMs,
    );
    this.emit();
  }

  /** Task 020: the deposit sessions (open + terminal) for the Savings/Home
   * deposit surface, in createdAtUnixMs order. */
  async refreshSessions(): Promise<void> {
    this.depositSessions = (await depositRepo.getAll()).sort(
      (a, b) => a.createdAtUnixMs - b.createdAtUnixMs,
    );
    this.emit();
  }

  /** Task 025: the issued SpendingReceive receipts for the Home/Receive
   * surface, in createdAtUnixMs order. */
  async refreshReceipts(): Promise<void> {
    this.spendingReceipts = (await spendingRepo.getAll()).sort(
      (a, b) => a.createdAtUnixMs - b.createdAtUnixMs,
    );
    this.emit();
  }

  /** Task 025: recompute Home's real Spending balance (the live-verified
   * unspent union of released vault Spending outputs, IngressChange, and
   * SpendingReceive payments) from the current source arrays. Called after
   * every relevant mutation and after every chain event. */
  async refreshSpendingBalance(): Promise<void> {
    const engine = this.spendingEngine;
    if (!engine) return;
    const result = await engine.refreshSpendingBalance();
    this.spendingUtxos = result.utxos;
    this.spendingBalanceSat = result.balanceSat;
    this.emit();
  }

  /** Task 018: the frozen "existing data" predicate (any vault, draft, or
   * fee-source row) that gates whether "Restore from a recovery kit" is
   * offered on the unlock screen. */
  private async refreshHasVaultData(): Promise<void> {
    const [m, d, f] = await Promise.all([
      manifestRepo.getAll(),
      draftRepo.getAll(),
      feeSourceRepo.getAll(),
    ]);
    this.hasVaultData = m.length > 0 || d.length > 0 || f.length > 0;
  }

  /** Task 016 draft reconciliation (runs on page load and every gateway
   * reconciliation, after the stream reopens and before vault watches are
   * re-registered). Task 020: deposit sessions are reconciled immediately
   * after drafts, before vault watches — the ingress-watch dispatch is
   * structurally parallel to the `fundingWatchId` handling and reuses it
   * unchanged. */
  async reconcileDrafts(): Promise<boolean> {
    let ok = true;
    const draftEngine = this.draftsEngine;
    if (draftEngine) {
      const draftOk = await draftEngine.reconcileAwaitingDrafts();
      ok = ok && draftOk;
      await this.refreshDrafts();
    }
    const depositEngine = this.depositsEngine;
    if (depositEngine) {
      const sessionOk = await depositEngine.reconcileOpenSessions();
      ok = ok && sessionOk;
      await this.refreshSessions();
    }
    const spendingEngine = this.spendingEngine;
    if (spendingEngine) {
      const receiptsOk = await spendingEngine.reconcileSpendingReceipts();
      ok = ok && receiptsOk;
      await this.refreshReceipts();
    }
    return ok;
  }

  // -------------------------------------------------------------------------
  // Task 018 — Recovery kit (export, restore, reset, watch-only promotion)
  // -------------------------------------------------------------------------

  /** Build the `RecoveryKitDocument` for the current wallet (password-protected
   * when `password` is non-null). Records `recovery_kit_exported` and updates
   * the informational "Last exported" marker. */
  async exportRecoveryKit(opts: {
    password: string | null;
  }): Promise<import('./recovery').RecoveryKitDocument> {
    const engine = this.recoveryEngine;
    if (!engine) throw new Error('recovery not available');
    const doc = await engine.exportKit(opts);
    await this.refreshAll();
    return doc;
  }

  /** Parse the kit file and verify its transport checksum without decrypting
   * (lets the import screen show network/fingerprint and offer the password
   * prompt before any decryption). */
  async readKitEnvelope(
    fileText: string,
  ): Promise<import('./recovery').KitEnvelopeInfo> {
    const engine = this.recoveryEngine;
    if (!engine) throw new Error('recovery not available');
    return engine.readEnvelope(fileText);
  }

  /** Task 018 restore step 1: import the phone seed (reuses Task 015's
   * existing seed import) and return the freshly-derived fingerprint for the
   * kit cross-check. */
  async importSeedForRestore(input: {
    mnemonic: string;
    password: string;
  }): Promise<{ ok: boolean; error?: string; masterFingerprint?: string }> {
    const created = await this.createWallet(input);
    if (!created.ok) return created;
    // Unlock the SESSION only — deliberately NOT store.unlocked. The restore
    // flow keeps the Unlock screen mounted through its kit-password and
    // restoring steps, and flipping store.unlocked would make that screen
    // return null / auto-navigate to the app, killing the flow mid-restore.
    // The session must still be unlocked so step 4's seedMatchManifest and
    // step 5's re-registration (withUnlockedMnemonic) can re-derive keys from
    // the freshly imported seed. The store is marked unlocked only after the
    // whole restore completes, via finishRestore().
    try {
      const r = await session.unlock(input.password);
      this.masterFingerprint = r.masterFingerprint;
    } catch {
      return { ok: false, error: 'The password is incorrect' };
    }
    await this.logActivity('recovery_kit_restore_step', { step: 1, status: 'done' }, null);
    return { ok: true, masterFingerprint: this.masterFingerprint ?? undefined };
  }

  /** Mark the session unlocked after a completed restore. Called by the
   * restore flow's success screen: the Unlock screen's `unlocked` effect then
   * navigates to the app. The session is already unlocked (the seed was
   * unlocked at import time); this only promotes the store-level flag. */
  finishRestore(): void {
    this.unlocked = true;
    this.masterFingerprint = session.getMasterFingerprint() ?? this.masterFingerprint;
    // The standing fee-reserve watch is (re)registered through the existing
    // `onGatewayReconcileComplete` path that restore step 5's per-vault
    // reconcileGatewayVault fires: idempotent, at the current gateway tip
    // (the frozen birthday rule — the kit never carries a
    // feeReserveBirthdayHeight). For a watch-only import the session seed may
    // not derive the kit's reserve script; `ensureWatchRegistered` refuses a
    // script disagreement rather than registering a wrong watch.
    this.emit();
  }

  /** The full restore procedure (steps 2-7). Returns the summary or a typed
   * error (KitChecksumMismatch / KitBadPassword / KitFingerprintMismatch /
   * KitImportRefused / KitInvalidDocument / KitUnknownVersion). */
  async restoreFromKit(
    fileText: string,
    opts: {
      kitPassword: string | null;
      hasSession: boolean;
      onStep: (step: import('./recovery').RestoreStepEvent) => void;
    },
  ): Promise<
    | import('./recovery').RestoreSummary
    | { ok: false; error: unknown }
  > {
    const engine = this.recoveryEngine;
    if (!engine) return { ok: false, error: new Error('recovery not available') };
    try {
      const summary = await engine.restore(fileText, opts);
      await this.refreshAll();
      await this.refreshVaults();
      await this.refreshDrafts();
      await this.refreshHasVaultData();
      this.emit();
      return summary;
    } catch (err) {
      return { ok: false, error: err };
    }
  }

  /** The destructive "Reset this device" action: deletes the current network's
   * vault database (preserving the seed envelope and settings), locks the
   * session, and navigates to /unlock. */
  async resetDevice(): Promise<{ ok: boolean; error?: string }> {
    const engine = this.recoveryEngine;
    if (!engine) return { ok: false, error: 'recovery not available' };
    const r = await engine.resetDevice();
    if (!r.ok) return r;
    this.vaults = [];
    this.drafts = [];
    this.depositSessions = [];
    this.spendingReceipts = [];
    this.spendingUtxos = [];
    this.spendingBalanceSat = null;
    this.activityRows = [];
    this.hasVaultData = false;
    this.blockedNewerVersion = false;
    this.blockedOtherTabs = false;
    this.hasEnvelope = await envelopeRepo.exists();
    // Lock so the unlock screen renders (the seed envelope survives, so only
    // the password — never the mnemonic — is needed to unlock and restore).
    session.lock();
    await this.refreshAll();
    await this.refreshVaults();
    await this.refreshDrafts();
    await this.refreshSessions();
    await this.refreshReceipts();
    await this.refreshHasVaultData();
    if (this.spendingEngine) {
      await this.spendingEngine.loadOptimisticSpent();
      await this.refreshSpendingBalance();
    }
    this.emit();
    return { ok: true };
  }

  /** The "Check again" action on a watch-only vault: re-runs the seed-match
   * with the currently unlocked session and, on a match, flips `watchOnly` to
   * `false` and re-includes the staged transitionAttempts rows. */
  async checkAgain(vaultId: string): Promise<{ ok: boolean; error?: string }> {
    const engine = this.recoveryEngine;
    if (!engine) return { ok: false, error: 'recovery not available' };
    const r = await engine.checkAgain(vaultId);
    await this.refreshVaults();
    this.emit();
    return r;
  }


  // -------------------------------------------------------------------------
  // Task 017 — Withdraw / Cancel vertical
  // -------------------------------------------------------------------------

  /** Register the standing fee-reserve watch (idempotent). */
  async ensureFeeReserveWatch(): Promise<{ ok: boolean; error?: string }> {
    const engine = this.feeReserveEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    return engine.ensureWatchRegistered();
  }

  /** The frozen liquidity precheck: the panic transition of the vault's
   * current active state at the Standard rate. `InsufficientLiquidity` /
   * `UneconomicalChange` raise the persistent attention Notice and disable the
   * Withdraw confirm. Returns whether the withdrawal can be afforded. */
  async liquidityPrecheck(vaultId: string): Promise<{ ok: boolean; error?: string }> {
    const engine = this.feeReserveEngine;
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!engine || !vault) return { ok: false, error: 'vault unavailable' };
    const summary = (vault.summary ?? {}) as { activeState?: string | null };
    const activeState = summary.activeState ?? null;
    const r = await engine.liquidityPrecheck(vault.manifest.manifestJson, activeState);
    return r;
  }

  /** The frozen Withdraw/Advance/Phone-cancel broadcast. */
  async broadcastTransition(
    vaultId: string,
    kind: TransitionKindString,
    selection: FeeSelection,
    opts: { isSpeedUp?: boolean } = {},
  ): Promise<BroadcastResult> {
    const engine = this.withdrawEngine;
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!engine || !vault) {
      return { ok: false, status: 'preflight_failed', error: 'vault unavailable', step: 1 };
    }
    await this.logActivity(
      kind === 'begin'
        ? 'withdrawal_begin_requested'
        : kind === 'panic-protected' || kind === 'panic-cooling1' || kind === 'panic-cooling2'
          ? 'cancellation_requested_phone'
          : 'advance_requested',
      { kind },
      vaultId,
    );
    const result = await engine.broadcast(vault, kind, selection, opts);
    await this.refreshVaults();
    await this.runWithdrawChecks();
    return result;
  }

  /** Non-persisting fee preview for the Withdraw / Review-cancellation
   * screens. */
  async previewTransition(
    vaultId: string,
    kind: TransitionKindString,
    selection: FeeSelection,
  ): Promise<Awaited<ReturnType<WithdrawEngine['previewPlan']>>> {
    const engine = this.withdrawEngine;
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!engine || !vault) {
      return { ok: false, error: 'vault unavailable', step: 1 };
    }
    return engine.previewPlan(vault, kind, selection);
  }

  /** Mechanism (B): ask the guardian to cancel. */
  async askGuardianToCancel(
    vaultId: string,
  ): Promise<Awaited<ReturnType<WithdrawEngine['cancelGuardian']>>> {
    const engine = this.withdrawEngine;
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!engine || !vault) {
      return { ok: false, code: 'node_unavailable', message: 'vault unavailable', details: {} };
    }
    const result = await engine.cancelGuardian(vault);
    await this.refreshVaults();
    return result;
  }

  /** Refresh the chain view (GET /v1/network) and refresh the network-
   * freshness window. Screens whose gated actions require a fresh chain view
   * (`canSign`/`canBroadcast`) call this on mount so a long-lived session
   * (multiple vaults, gaps longer than the 60 s freshness window without a
   * chain event) recovers from `stale`/`unknown` instead of leaving the
   * create / withdraw / speed-up / continue actions disabled. A failure leaves
   * freshness as-is — health polling retries, and a later chain event or a
   * retry refreshes it. This is a network action, never a WASM `ensure`, so it
   * does not touch the Task 016 laziness contract. */
  async refreshChainView(): Promise<void> {
    if (!this.gatewayClient) return;
    try {
      await this.gatewayClient.getNetwork();
      this.networkState.recordNetworkQuery(Date.now());
    } catch {
      // Best-effort: freshness stays `stale`/`unknown` until reachable.
    }
  }

  /** Speed up a submitted, still-unconfirmed attempt. */
  async speedUpTransition(
    vaultId: string,
    kind: TransitionKindString,
  ): Promise<BroadcastResult> {
    const engine = this.withdrawEngine;
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!engine || !vault) {
      return { ok: false, status: 'submit_failed', error: 'vault unavailable', step: 1 };
    }
    const result = await engine.speedUp(vault, kind);
    await this.refreshVaults();
    await this.runWithdrawChecks();
    return result;
  }

  /** This vault's `transitionAttempts` rows (newest first). */
  async attemptsFor(vaultId: string): Promise<TransitionAttemptRow[]> {
    const rows = await transitionAttemptRepo.listByVault(vaultId);
    return rows.sort((a, b) => b.createdAtUnixMs - a.createdAtUnixMs);
  }

  /** The frozen capability gating: the guardian-cancel availability rule. */
  guardianCancelEnabled(vaultId: string): boolean {
    const vault = this.vaults.find((v) => v.manifest.vaultId === vaultId);
    if (!vault || !this.withdrawEngine) return false;
    return this.withdrawEngine.guardianCancelEnabled(vault);
  }

  /** Run the per-vault Task 017 fold-time checks (the unattributed-transition
   * alarm and the guardian-status divergence classification; both idempotent). */
  private async runWithdrawChecks(): Promise<void> {
    const engine = this.withdrawEngine;
    if (!engine) return;
    for (const vault of this.vaults) {
      try {
        await engine.detectUnattributed(vault);
        await this.raiseDivergenceNotice(vault);
      } catch {
        // A fold-time check must never break the fold pipeline.
      }
    }
  }

  /** The guardian-status divergence Notice, per the frozen five-rule
   * classification. Raises the Notice and records `guardian_status_divergence`
   * exactly as Task 016 froze; no branch writes `registrationStatus`,
   * `receiptVerified`, or `guardianObservedStatus`. */
  private async raiseDivergenceNotice(vault: VaultViewModel): Promise<void> {
    const engine = this.withdrawEngine;
    if (!engine || !vault.guardian?.guardianObservedStatus || !vault.viewState) return;
    const treatment = await engine.divergenceFor(vault);
    if (!treatment) return;
    const vaultId = vault.manifest.vaultId;
    switch (treatment.kind) {
      case 'rule4_unattributed_withdrawal':
        this.notices.danger(
          'A withdrawal you did not start on this device',
          'The guardian has seen a withdrawal from this vault, but this device has no record of starting one. If you started it on another device, you can let it continue. If not, cancel it now.',
          {
            label: 'Cancel withdrawal',
            run: () => {
              navigate(`/savings/${vaultId}/cancel`);
            },
          },
        );
        await this.logActivity(
          'guardian_status_divergence',
          { guardianStatus: vault.guardian.guardianObservedStatus, localViewState: vault.viewState, rule: 4, kind: 'unattributed_withdrawal' },
          vaultId,
        );
        break;
      case 'rule4_unattributed_cancellation': {
        if (treatment.requestedHere) {
          // Downgraded: this device requested the guardian cancellation.
          break;
        }
        this.notices.attention(
          'The guardian cancelled a withdrawal you did not start',
          'Your funds are moving to this vault\'s safety destination. This is safe, but it was not requested from this device.',
        );
        await this.logActivity(
          'guardian_status_divergence',
          { guardianStatus: vault.guardian.guardianObservedStatus, localViewState: vault.viewState, rule: 4, kind: 'unattributed_cancellation' },
          vaultId,
        );
        break;
      }
      case 'attention':
        this.notices.attention(
          'The guardian\'s view of this vault differs from this device\'s',
          `The guardian reports ${treatment.status}; this device sees ${treatment.viewState}.`,
        );
        await this.logActivity(
          'guardian_status_divergence',
          { guardianStatus: treatment.status, localViewState: treatment.viewState },
          vaultId,
        );
        break;
      default:
        // Concordant / no-opinion / attributed: no Notice, quiet by design.
        break;
    }
  }

  // -------------------------------------------------------------------------
  // Task 016 — Protect vertical (vault creation, funding, promotion)
  // -------------------------------------------------------------------------

  async createVaultDraft(input: {
    label?: string;
    amountSat: number;
    cooling1DelayBlocks: number;
    cooling2DelayBlocks: number;
  }): Promise<{ ok: true; draftId: string } | { ok: false; error: string; stage: string }> {
    const engine = this.draftsEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.createDraft(input);
    await this.refreshDrafts();
    return result;
  }

  async fundFromFaucet(
    draftId: string,
  ): Promise<{ ok: true; vaultId?: string } | { ok: false; error: string; stage: string }> {
    const engine = this.draftsEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.fundFromFaucet(draftId);
    await this.refreshDrafts();
    if (result.ok) await this.seedDemoFeeReserveIfEmpty();
    await this.refreshVaults();
    return result;
  }
  /** Regtest-only convenience. It never reduces the vault's exact protected amount. */
  private async seedDemoFeeReserveIfEmpty(): Promise<void> {
    if (this.network !== 'regtest' || !this.feeReserveEngine) return;
    const registered = await this.feeReserveEngine.ensureWatchRegistered();
    if (!registered.ok) {
      this.notices.attention('Fee reserve', 'Could not prepare the fee reserve: ' + (registered.error ?? 'unknown error'));
      return;
    }
    if ((await this.feeReserveEngine.refreshCandidates()).length > 0) return;
    const address = await metaRepo.getFeeReserveAddress();
    if (!address) {
      this.notices.attention('Fee reserve', 'The fee-reserve address is unavailable.');
      return;
    }
    const seeded = await this.fundAddress(address, 250_000);
    if (!seeded.ok) {
      this.notices.attention('Fee reserve', 'Could not fund the fee reserve: ' + (seeded.error ?? 'unknown error'));
      return;
    }
    this.notices.info(
      'Fee reserve funded',
      'A separate 250,000-sat fee-reserve payment will be available after the next mined block.',
    );
  }

  async promoteDraft(
    draftId: string,
  ): Promise<{ ok: true; vaultId: string } | { ok: false; error: string; stage: string }> {
    const engine = this.draftsEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.promoteDraft(draftId);
    await this.refreshDrafts();
    await this.refreshVaults();
    return result;
  }

  async abandonDraft(draftId: string): Promise<{ ok: true } | { ok: false; error: string }> {
    const engine = this.draftsEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    const result = await engine.abandonDraft(draftId);
    await this.refreshDrafts();
    return result;
  }

  async retryFundingWatch(
    draftId: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const engine = this.draftsEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    const result = await engine.retryFundingWatch(draftId);
    await this.refreshDrafts();
    return result;
  }

  // -------------------------------------------------------------------------
  // Task 020 — Receive to Savings (deposit sessions)
  // -------------------------------------------------------------------------

  /** Start (or resume) the wallet's one open deposit session. Returns the
   * sessionId; an already-open session is returned unchanged (no new index is
   * burned). */
  async startDepositSession(): Promise<
    | { ok: true; sessionId: string }
    | { ok: false; error: string; stage: string }
  > {
    const engine = this.depositsEngine;
    if (!engine) {
      return { ok: false, error: 'service not configured', stage: 'precondition' };
    }
    const result = await engine.startOrResumeSession();
    await this.refreshSessions();
    return result;
  }

  /** Abandon an untouched deposit session (awaiting_payment, no payments). */
  async abandonDepositSession(
    sessionId: string,
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    const engine = this.depositsEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    const result = await engine.abandonSession(sessionId);
    await this.refreshSessions();
    return result;
  }

  /** Re-register an open deposit session's ingress watch (the pending screen's
   * Retry action after a failed watch registration). */
  async retryIngressWatch(
    sessionId: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const engine = this.depositsEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    const result = await engine.retryIngressWatch(sessionId);
    await this.refreshSessions();
    return result;
  }

  // -------------------------------------------------------------------------
  // Task 025 — Receive to Spending and Send
  // -------------------------------------------------------------------------

  /** Issue (or reuse) the current SpendingReceive address: the frozen
   * address-reuse boundary — the same address is returned across visits until
   * a payment to it confirms, at which point the next visit issues a fresh
   * one. Returns the receipt row. */
  async issueSpendingReceive(): Promise<
    | { ok: true; receipt: SpendingReceiptRow }
    | { ok: false; error: string; stage: string }
  > {
    const engine = this.spendingEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.issueReceiveAddress();
    await this.refreshReceipts();
    await this.refreshSpendingBalance();
    return result;
  }

  /** Re-register a receipt's script-pubkey watch (the receive screen's Retry
   * after a failed registration). */
  async retrySpendingReceiveWatch(
    receiptId: string,
  ): Promise<{ ok: boolean; error?: string }> {
    const engine = this.spendingEngine;
    if (!engine) return { ok: false, error: 'service not configured' };
    const result = await engine.retryWatch(receiptId);
    await this.refreshReceipts();
    return result;
  }

  /** The Send flow's plan-only preview (fee estimate + selection) for the
   * review screen. The destination script comes from the live-validated
   * address; the amount is exact or send-max. */
  async previewSend(input: {
    destinationScriptPubKey: string;
    amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
  }): Promise<
    | { ok: true; result: import('../wasm/types').PlanAndSignSpendResult }
    | { ok: false; error: string; stage: string }
  > {
    const engine = this.spendingEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.planSend({ ...input, planOnly: true });
    await this.refreshSpendingBalance();
    return result;
  }

  /** The Send flow's broadcast: plan+sign, the mandatory test pre-check, the
   * broadcast, and optimistic spent-marking. Returns the real txid. */
  async broadcastSend(input: {
    destinationScriptPubKey: string;
    amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
  }): Promise<
    | { ok: true; txid: string; plan: import('../wasm/types').SpendPlanJson }
    | { ok: false; error: string; stage: string }
  > {
    const engine = this.spendingEngine;
    if (!engine) return { ok: false, error: 'service not configured', stage: 'precondition' };
    const result = await engine.broadcastSend(input);
    await this.refreshReceipts();
    await this.refreshSpendingBalance();
    return result;
  }

  async refreshAll(): Promise<void> {
    await this.refreshActivity();
  }

  async logActivity(kind: ActivityKind, detail?: unknown, vaultId?: string | null): Promise<void> {
    await activityRepo.append({
      vaultId: vaultId ?? null,
      kind,
      createdAtUnixMs: Date.now(),
      detail,
    });
    this.emit();
  }

  /** A waiting service worker: show the frozen "Reload to update" action. */
  notifyUpdateAvailable(): void {
    this.notices.add({
      variant: 'info',
      heading: 'An update is ready',
      body: 'Reload to use the newest version of Latch.',
      persistent: true,
      action: {
        label: 'Reload to update',
        run: () => {
          void navigator.serviceWorker.getRegistration().then((reg) => {
            reg?.active?.postMessage({ type: 'SKIP_WAITING' });
          });
          setTimeout(() => window.location.reload(), 300);
        },
      },
    });
    this.emit();
  }

  // -------------------------------------------------------------------------
  // Demo controls (Regtest only)
  // -------------------------------------------------------------------------

  async mineBlocks(blocks: number): Promise<{ ok: boolean; error?: string; response?: unknown }> {
    if (!this.gatewayClient) return { ok: false, error: 'gateway unavailable' };
    try {
      const response = await this.gatewayClient.regtestMine({ blocks });
      await this.logActivity('demo_mined', { startHeight: response.startHeight, endHeight: response.endHeight });
      return { ok: true, response };
    } catch (err) {
      const cls = classifyError(err, this.settings.gatewayBaseUrl);
      return { ok: false, error: cls.message };
    }
  }

  async fundAddress(address: string, amountSat: number): Promise<{ ok: boolean; error?: string; response?: unknown }> {
    if (!this.gatewayClient) return { ok: false, error: 'gateway unavailable' };
    try {
      const response = await this.gatewayClient.regtestFaucet({ address, amountSat });
      await this.logActivity('demo_faucet', { txid: response.txid, amountSat: response.amountSat });
      return { ok: true, response };
    } catch (err) {
      const cls = classifyError(err, this.settings.gatewayBaseUrl);
      return { ok: false, error: cls.message };
    }
  }
}

function loadDefaultSettings() {
  // Imported lazily to avoid a circular import at module scope.
  return {
    gatewayBaseUrl: `${window.location.origin}/__gateway/`,
    gatewayToken: '',
    guardianBaseUrl: `${window.location.origin}/__guardian/`,
    guardianToken: '',
    protectionDepth: 1,
    autoLockMs: 300_000,
    defaultProtectedAmountSat: 250_000,
    defaultCooling1DelayBlocks: 3,
    defaultCooling2DelayBlocks: 3,
    defaultSafetySource: 'guardian_allocation' as const,
  };
}

function makeClientFetcher(client: GatewayClient | GuardianClient | null): typeof fetch {
  // The SSE clients fetch through the owning client's rewritten fetcher.
  if (client) {
    return makeFetcher(client.baseUrl, client.token);
  }
  return async () => {
    throw new Error('client not configured');
  };
}

export { settingsRepo };
