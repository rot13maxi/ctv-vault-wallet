// Reconciliation procedures (Task 015 frozen). There are TWO procedures, one
// per service, and they are independent: a guardian gap never triggers a
// gateway reconciliation and vice versa. This is the browser's transcription
// of Task 014's proven procedure.

import { chainEventFromApi, isApplicationEvent } from '../api/chainEvent';
import type { EventEnvelope, WatchTarget } from '../api/generated/types';
import { EventStreamClient } from '../api/sse';
import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import { classifyError } from '../api/errors';
import { manifestRepo } from '../db/manifestRepo';
import { observationRepo } from '../db/observationRepo';
import { guardianRepo } from '../db/guardianRepo';
import type { ActivityKind } from '../db/types';
import type { JournalEntry, ManifestRow, GuardianRegistrationRow, ObservationRow } from '../db/types';
import type { TestNetwork } from '../network';
import type { WasmPort, ObserveResult } from '../wasm/port';
import type { RescanTarget, ObservationConfigJson } from '../wasm/types';
import type { AppSettings } from '../db/types';
import type { NetworkState } from './network';
import { verifyReceipt } from '../crypto/receipt';
import type { GuardianReceipt as GReceipt } from '../api/generated/types';

export const BUFFER_BOUND = 512;
export const MANIFEST_SCHEMA_TAG = 'latch.vault.manifest';
export const MANIFEST_VERSION = 1;

export interface ReconcileDeps {
  gateway: GatewayClient | null;
  guardian: GuardianClient | null;
  gatewaySse: EventStreamClient;
  guardianSse: EventStreamClient;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  noticeDanger: (message: string, action?: { label: string; run: () => void }) => void;
  noticeAttention: (message: string, action?: { label: string; run: () => void }) => void;
  logActivity: (kind: ActivityKind, detail?: unknown, vaultId?: string | null) => Promise<void>;
  applyChainEnvelope: (env: EventEnvelope) => Promise<void>;
  handleGuardianApplicationEvent: (env: EventEnvelope) => Promise<void>;
  onGatewayReconcileComplete: () => void;
  onGuardianReconcileComplete: () => void;
  /** Task 016: reconcile awaiting-funding drafts after the gateway stream
   * reopens and before vault watches are re-registered. Returns whether all
   * drafts reconciled completely. */
  reconcileDrafts: () => Promise<boolean>;
}

/** A synthetic event builder for the ground-truth sweep. */
type SyntheticEvent = { type: string; [k: string]: unknown };

export class ReconcileEngine {
  private gatewayBuffer = new Map<string, EventEnvelope[]>();
  private gatewayReconciling = false;
  private gatewayRunning: Promise<void> | null = null;
  private gatewayRequeue = false;
  private guardianRunning: Promise<void> | null = null;

  constructor(private readonly deps: ReconcileDeps) {}

  isGatewayReconciling(): boolean {
    return this.gatewayReconciling;
  }

  /**
   * The gateway SSE onEnvelope: buffers live events during a reconciliation
   * (bounded at 512; overflow escalates to another reconciliation); otherwise
   * applies inline. A chain-level variant is expected; an application-level
   * variant on the gateway stream is a contract violation.
   */
  async gatewayOnEnvelope(env: EventEnvelope): Promise<void> {
    if (isApplicationEvent(env.event)) {
      await this.deps.logActivity('contract_violation', {
        service: 'gateway',
        reason: 'application-level event on the gateway stream',
        eventType: env.event.type,
      });
      return;
    }
    if (this.gatewayReconciling) {
      this.bufferEnvelope(this.gatewayBuffer, env);
      return;
    }
    await this.deps.applyChainEnvelope(env);
  }

  /**
   * The guardian SSE onEnvelope: the four application-level variants drive UI
   * only, never the reducer. A chain-level variant on the guardian stream is a
   * contract violation.
   */
  async guardianOnEnvelope(env: EventEnvelope): Promise<void> {
    if (isApplicationEvent(env.event)) {
      await this.deps.handleGuardianApplicationEvent(env);
      return;
    }
    await this.deps.logActivity('contract_violation', {
      service: 'guardian',
      reason: 'chain-level event on the guardian stream',
      eventType: env.event.type,
    });
  }

  private bufferEnvelope(buffer: Map<string, EventEnvelope[]>, env: EventEnvelope): void {
    // Buffer every live event under EVERY vault key (mirroring the apply-all
    // behavior of the live path); the fold ignores unwatched events. Overflow
    // on any vault escalates to another reconciliation after this one.
    for (const [_vaultId, list] of buffer) {
      list.push(env);
      if (list.length > BUFFER_BOUND) {
        this.gatewayRequeue = true;
        this.gatewayBuffer.clear();
        return;
      }
    }
  }

  // -------------------------------------------------------------------------
  // Gateway reconciliation (chain truth)
  // -------------------------------------------------------------------------

  /** Trigger a gateway reconciliation, deduplicating concurrent runs. */
  triggerGateway(trigger: string): void {
    if (this.gatewayRunning) return;
    this.gatewayRunning = this.gatewayReconcile(trigger).finally(() => {
      this.gatewayRunning = null;
    });
  }

  /**
   * Reconcile ONE vault's chain view now (Task 016 promotion step 9, the
   * authoritative funding verification). Runs only when no full gateway
   * reconciliation is in progress (deduplicated), registers the rescan-plan
   * watch, runs the fifteen ground-truth queries, and reports whether the
   * fold completed with `chainDataComplete` true. Returns `{ok: boolean}`.
   */
  async reconcileGatewayVault(vaultId: string, trigger: string): Promise<{ ok: boolean }> {
    const client = this.deps.gateway;
    if (!client) return { ok: false };
    if (this.gatewayRunning) {
      // Never interleave with a full reconciliation; wait for it to settle.
      await this.gatewayRunning;
      if (this.gatewayRunning) await this.gatewayRunning;
    }
    const manifest = await manifestRepo.get(vaultId);
    if (!manifest) return { ok: false };
    await this.deps.logActivity('reconciliation_started', { service: 'gateway', trigger });
    const ok = await this.gatewayReconcileVault(client, manifest, trigger);
    this.deps.onGatewayReconcileComplete();
    return { ok };
  }

  private async gatewayReconcile(trigger: string): Promise<void> {
    const client = this.deps.gateway;
    if (!client) return;
    this.gatewayReconciling = true;
    this.gatewayBuffer.clear();
    // Seed the buffer with every stored vault so chain-wide events buffer
    // under every vault during the reconciliation.
    for (const row of await observationRepo.getAll()) {
      this.gatewayBuffer.set(row.vaultId, []);
    }

    // 1. Close the gateway stream if open. Do not attempt to resume it.
    this.deps.gatewaySse.stop();
    // 2. Reopen with no cursor (the stream opens BEFORE watches are
    //    re-registered, so the gateway's backfill guarantee delivers to an
    //    already-attached subscriber).
    this.deps.gatewaySse.start();
    await this.deps.gatewaySse.whenConnected();
    // 3. Activity row naming the trigger.
    await this.deps.logActivity('reconciliation_started', { service: 'gateway', trigger });

    // 3.5 Task 016: reconcile awaiting-funding DRAFTS before vault watches
    //     are re-registered (the frozen draft-reconciliation ordering — the
    //     gateway's synchronous-rescan guarantee means a payment that arrived
    //     while the browser was closed is backfilled onto the open stream
    //     before the POST returns).
    await this.deps.reconcileDrafts();

    // Per vault in createdAtUnixMs order.
    const manifests = (await manifestRepo.getAll()).sort(
      (a, b) => a.createdAtUnixMs - b.createdAtUnixMs,
    );
    for (const manifest of manifests) {
      await this.gatewayReconcileVault(client, manifest, trigger);
    }

    // Flush buffered live events after the folds complete, in arrival order.
    await this.flushGatewayBuffers();

    this.gatewayReconciling = false;
    this.deps.onGatewayReconcileComplete();

    // A buffer overflow during this run escalates to another reconciliation.
    if (this.gatewayRequeue) {
      this.gatewayRequeue = false;
      this.triggerGateway('buffer_overflow');
    }
  }

  private async flushGatewayBuffers(): Promise<void> {
    for (const [vaultId, list] of this.gatewayBuffer) {
      if (list.length === 0) continue;
      const row = await observationRepo.get(vaultId);
      if (!row) continue;
      for (const env of list) {
        const chainEvent = chainEventFromApi(env.event);
        if (chainEvent === null) continue;
        const entry: JournalEntry = {
          event: chainEvent,
          receivedAtUnixMs: env.observedAtUnixMs,
          source: 'stream',
        };
        await observationRepo.appendJournal(vaultId, entry, 'chain_event_applied', {
          eventType: env.event.type,
          id: env.id,
        });
      }
      await this.refold(vaultId);
    }
    this.gatewayBuffer.clear();
  }

  private async refold(vaultId: string): Promise<void> {
    const [row, manifest] = await Promise.all([
      observationRepo.get(vaultId),
      manifestRepo.get(vaultId),
    ]);
    if (!row || !manifest) return;
    const config: ObservationConfigJson = {
      protectionDepth: this.deps.getSettings().protectionDepth,
      chainDataComplete: row.chainDataComplete,
    };
    const events = row.journal.map((j) => j.event);
    const result = await this.deps.port.observe(manifest.manifestJson, config, events, null);
    await observationRepo.put({
      ...row,
      viewStateCache: JSON.stringify(result.viewState),
      summaryCache: JSON.stringify(result.summary),
      reducedAtUnixMs: Date.now(),
    });
  }

  private async gatewayReconcileVault(
    client: GatewayClient,
    manifest: ManifestRow,
    trigger: string,
  ): Promise<boolean> {
    const vaultId = manifest.vaultId;
    const existing = await observationRepo.get(vaultId);
    const config: ObservationConfigJson = {
      protectionDepth: this.deps.getSettings().protectionDepth,
      chainDataComplete: false,
    };

    // 4. Discard the journal; start a fresh synthetic list. Get the rescan
    //    plan (the ONLY source of watch targets) from a cold observe.
    let plan: ObserveResult['rescanPlan'];
    try {
      plan = (await this.deps.port.observe(manifest.manifestJson, config, [], null)).rescanPlan;
    } catch (err) {
      await this.failGatewayReconcile(vaultId, existing, {
        reason: err instanceof Error ? err.message : String(err),
      });
      return false;
    }

    // 5. Re-register the watch.
    let newWatchId: string | null = null;
    try {
      const oldWatchId = existing?.gatewayWatchId ?? null;
      if (oldWatchId) {
        try {
          await client.deleteWatch({ id: oldWatchId });
        } catch (err) {
          const cls = classifyError(err, client.baseUrl);
          // A 404 unknown_watch is expected and silently tolerated after a
          // gateway restart; any other failure fails this reconciliation.
          if (cls.kind !== 'unknown_watch') {
            await this.failGatewayReconcile(vaultId, existing, {
              stage: 'delete_watch',
              reason: cls.message,
            });
            return false;
          }
        }
      }
      const targets = planTargets(plan.targets);
      const created = await client.createWatch({
        targets,
        birthdayHeight: manifest.birthdayHeight,
      });
      newWatchId = created.id;
      await this.deps.logActivity('watch_registered', {
        vaultId,
        watchId: created.id,
        targetCount: targets.length,
      });
    } catch (err) {
      const cls = classifyError(err, client.baseUrl);
      await this.deps.logActivity('watch_register_failed', { vaultId, reason: cls.message });
      await this.failGatewayReconcile(vaultId, existing, { reason: cls.message });
      return false;
    }

    // 6. Query ground truth — fifteen calls, in the frozen order.
    const synthetic: SyntheticEvent[] = [];
    let complete = true;
    const counts = { network: 0, tx: 0, outpoint: 0, funding: 0 };
    let fundingObservedOutput: { scriptPubKey: string; valueSat: number } | null = null;

    try {
      // 6.1 GET /v1/network, emitted FIRST.
      const net = await client.getNetwork();
      this.deps.networkState.recordNetworkQuery(Date.now());
      counts.network = 1;
      synthetic.push({
        type: 'blockConnected',
        height: net.tipHeight,
        blockHash: net.bestBlockHash,
      });

      // 6.2 The seven watched txids in rescanPlan order.
      for (const target of plan.targets) {
        if (!('txid' in target)) continue;
        const tx = await client.getTransaction({ txid: target.txid });
        counts.tx += 1;
        const mapped = mapTransactionState(tx);
        if (mapped === 'incomplete') {
          complete = false;
        } else if (mapped) {
          synthetic.push(mapped);
        }
      }

      // 6.3 The seven watched outpoints in rescanPlan order.
      for (const target of plan.targets) {
        if (!('outpoint' in target)) continue;
        const [txid, voutStr] = target.outpoint.split(':');
        const vout = Number(voutStr);
        const op = await client.getOutpoint({ txid, vout });
        counts.outpoint += 1;
        const mapped = mapOutpointState(op);
        if (mapped) synthetic.push(mapped);
        // 6.4 For the funding outpoint only.
        if (target.outpoint === plan.fundingOutpoint) {
          counts.funding = 1;
          if (op.state === 'unspent' && op.valueSat !== null && op.valueSat !== undefined && op.scriptPubkeyHex) {
            fundingObservedOutput = { scriptPubKey: op.scriptPubkeyHex, valueSat: op.valueSat };
          }
        }
      }
    } catch (err) {
      const cls = classifyError(err, client.baseUrl);
      await this.failGatewayReconcile(vaultId, existing, {
        reason: `ground-truth sweep interrupted: ${cls.message}`,
      });
      // A partial sweep does NOT replace the journal (event history is
      // preserved) — but it must also NOT leave a previously-confident vault
      // looking confident. failGatewayReconcile resets chainDataComplete to
      // false when this reconcile was refreshing an already-complete
      // observation, so the vault reports unknown rather than silently
      // retaining a stale confident view state. For a fresh vault it is a
      // no-op (chainDataComplete is already false there).
      return false;
    }

    // 7. Fold and set completeness.
    const journal: JournalEntry[] = synthetic.map((e) => ({
      event: e as JournalEntry['event'],
      receivedAtUnixMs: Date.now(),
      source: 'reconcile',
    }));
    const chainDataComplete = complete && counts.network === 1;
    const finalConfig: ObservationConfigJson = {
      protectionDepth: this.deps.getSettings().protectionDepth,
      chainDataComplete,
    };
    let observeResult: ObserveResult;
    try {
      observeResult = await this.deps.port.observe(
        manifest.manifestJson,
        finalConfig,
        synthetic,
        fundingObservedOutput,
      );
    } catch (err) {
      await this.failGatewayReconcile(vaultId, existing, {
        reason: err instanceof Error ? err.message : String(err),
      });
      return false;
    }

    await observationRepo.replaceJournal(
      vaultId,
      journal,
      {
        viewStateCache: JSON.stringify(observeResult.viewState),
        summaryCache: JSON.stringify(observeResult.summary),
        chainDataComplete,
        reducedAtUnixMs: Date.now(),
      },
      'reconciliation_completed',
      {
        trigger,
        queryCounts: counts,
        viewState: observeResult.viewState,
        watchId: newWatchId,
      },
    );
    if (newWatchId) {
      await observationRepo.setWatchId(vaultId, newWatchId, Date.now());
    }
    if (observeResult.fundingOutputError) {
      this.deps.noticeDanger(
        'A funding output mismatch was detected for a vault; it has been marked conflicted.',
      );
    }
    return true;
  }
  /**
   * Fail a per-vault gateway reconciliation at ANY stage (the rescan-plan
   * fold, watch re-registration, the ground-truth sweep, or the final fold).
   * A reconciliation that was refreshing an ALREADY-COMMITTED, confident
   * observation (chainDataComplete was true) must not leave the vault looking
   * confident: the completeness flag is reset to false so the vault reports
   * unknown/unmonitored instead of silently retaining a stale confident view
   * state. The journal/event history is preserved — only the flag flips. For
   * a fresh vault (chainDataComplete already false) this is a no-op.
   */
  private async failGatewayReconcile(
    vaultId: string,
    existing: ObservationRow | null,
    detail: Record<string, unknown>,
  ): Promise<void> {
    if (existing && existing.chainDataComplete) {
      await observationRepo.put({ ...existing, chainDataComplete: false });
    }
    await this.deps.logActivity('reconciliation_failed', { vaultId, ...detail });
  }

  // -------------------------------------------------------------------------
  // Guardian reconciliation (registration truth)
  // -------------------------------------------------------------------------

  /** Trigger a guardian reconciliation, deduplicating concurrent runs. */
  triggerGuardian(trigger: string): void {
    if (this.guardianRunning) return;
    this.guardianRunning = this.guardianReconcile(trigger).finally(() => {
      this.guardianRunning = null;
    });
  }

  private async guardianReconcile(trigger: string): Promise<void> {
    const client = this.deps.guardian;
    if (!client) return;
    await this.deps.logActivity('reconciliation_started', { service: 'guardian', trigger });

    // A failed guardian reconciliation deliberately does NOT reset any
    // per-vault registration state, unlike the gateway's completeness flag
    // above: registrationStatus/receiptVerified record a DURABLE fact (the
    // guardian persisted this vault's registration, proven by the verified
    // receipt), and a fact does not become untrue because a refresh could not
    // run. The gateway's chainDataComplete is the opposite — a completeness
    // claim about a fresh, ephemeral chain view that a failed re-reconciliation
    // invalidates. Only a SUCCESSFUL guardian read changes registration state
    // (present -> refresh, absent -> lost, changed key -> key_mismatch).

    // 1. GET /v1/provider.
    let provider: Awaited<ReturnType<GuardianClient['getProvider']>>;
    try {
      provider = await client.getProvider();
    } catch (err) {
      const cls = classifyError(err, client.baseUrl);
      await this.deps.logActivity('reconciliation_failed', { service: 'guardian', reason: cls.message });
      return;
    }

    // A changed key is a different guardian.
    const registrations = await guardianRepo.getAll();
    const affected = registrations.filter(
      (r) => r.guardianBaseUrl === normalizeBase(client.baseUrl) && r.guardianXonlyPublicKey !== provider.guardianXonlyPublicKey,
    );
    if (affected.length > 0) {
      for (const r of affected) {
        await guardianRepo.setStatus(r.vaultId, 'key_mismatch');
      }
      this.deps.noticeDanger(
        'The guardian at this endpoint changed its identity key. Confirm this is the guardian you trust before re-registering.',
      );
      return;
    }

    // 2. GET /v1/vaults -> the upstream set.
    let upstream: Awaited<ReturnType<GuardianClient['listVaults']>>;
    try {
      upstream = await client.listVaults();
    } catch (err) {
      const cls = classifyError(err, client.baseUrl);
      await this.deps.logActivity('reconciliation_failed', { service: 'guardian', reason: cls.message });
      return;
    }
    const upstreamByVault = new Map(upstream.vaults.map((v) => [v.receipt.vaultId, v]));
    // Timestamp the upstream snapshot: used below to refuse condemning a
    // registration that was re-registered/refreshed AFTER this snapshot was
    // taken (a concurrent re-registration race — see the absent branch).
    const upstreamSnapshotAtUnixMs = Date.now();

    // 3/4. Task 016 frozen guardian-status transition policy. No
    //      `GuardianVaultStatus` value writes `registrationStatus`: the status
    //      is a CHAIN OPINION (`services/guardian/src/state.rs`'s
    //      `VaultEntry::status()` is a pure function of the guardian's own
    //      `VaultViewState`, the same reducer the browser runs for itself),
    //      while `registrationStatus` answers three registration questions
    //      none of which any chain observation can answer. The observed status
    //      is therefore recorded as an advisory `guardianObservedStatus` with
    //      a divergence Notice on disagreement; it never becomes a protection
    //      claim (`receiptVerified` remains the ONLY protection claim).
    //
    //      Step 3 (present upstream): refresh receipt + lastSeen, re-run
    //      receipt verification iff the receipt bytes changed, and record
    //      `guardianObservedStatus`. On the receipt-changed branch
    //      `verifyAndStoreReceipt` is the single final write and the loop
    //      continues immediately; on the receipt-unchanged branch the row is
    //      re-read fresh and only the fields this step owns are merged.
    //
    //      Step 4 (absent upstream): CONFIRM BEFORE CONDEMNING — `GET
    //      /v1/vaults/{vaultId}`. 404 `unknown_watch` ⇒ `'lost'` (fresh read
    //      first); 200 ⇒ treat as present (a race against a concurrent
    //      registration), never `lost`; anything else ⇒ leave unchanged, mark
    //      the reconciliation incomplete, write `reconciliation_failed` — a
    //      network failure must never manufacture a `lost`.
    let reconcileComplete = true;
    for (const reg of registrations) {
      if (reg.guardianBaseUrl !== normalizeBase(client.baseUrl)) continue;
      const found = upstreamByVault.get(reg.vaultId);
      if (found) {
        // Step 3: present upstream.
        const refresh = !reg.receipt || JSON.stringify(reg.receipt) !== JSON.stringify(found.receipt);
        if (refresh) {
          // verifyAndStoreReceipt is the SINGLE, FINAL write for this
          // iteration (the receipt-changed branch); the loop continues
          // immediately. The observed status is recorded by a separate
          // fresh-read merge of ONLY the observed fields, never re-spreading
          // the stale snapshot.
          await this.verifyAndStoreReceipt(reg, found.receipt, provider.guardianXonlyPublicKey);
          await this.recordObservedStatus(reg.vaultId, found.status);
          continue;
        }
        // Receipt bytes unchanged: no re-verification. Touch only the fields
        // this step owns, merged onto the CURRENT row, never onto the stale
        // snapshot.
        const current = await guardianRepo.get(reg.vaultId);
        if (current) {
          await guardianRepo.put({
            ...current,
            lastSeenUpstreamAtUnixMs: Date.now(),
            ...(current.registrationStatus === 'lost' && current.receiptVerified
              ? { registrationStatus: 'registered' }
              : {}),
          });
          await this.recordObservedStatus(reg.vaultId, found.status);
        }
      } else {
        // Step 4: absent upstream — confirm before condemning.
        let perVault: Awaited<ReturnType<GuardianClient['getVault']>>;
        try {
          perVault = await client.getVault({ vaultId: reg.vaultId });
        } catch (err) {
          const cls = classifyError(err, client.baseUrl);
          if (cls.kind === 'unknown_watch') {
            // 404 unknown_watch -> the guardian genuinely does not know this
            // vault: 'lost' (re-reading the row fresh first), observed null.
            const fresh = await guardianRepo.get(reg.vaultId);
            if (fresh) {
              // A stale upstream snapshot must never condemn a registration
              // that was re-registered or refreshed after the snapshot: a
              // concurrent re-registration bumps lastSeenUpstreamAtUnixMs via
              // verifyAndStoreReceipt. If that happened, the vault is no
              // longer absent — skip the 'lost' write and leave the fresh
              // registration untouched (the next reconcile sees it present).
              if ((fresh.lastSeenUpstreamAtUnixMs ?? 0) > upstreamSnapshotAtUnixMs) {
                continue;
              }
              await guardianRepo.put({
                ...fresh,
                registrationStatus: 'lost',
                guardianObservedStatus: null,
                guardianObservedAtUnixMs: null,
                lastSeenUpstreamAtUnixMs: null,
              });
            }
            this.deps.noticeAttention(
              'A vault is no longer registered with the guardian and can be re-registered.',
              {
                label: 'Re-register',
                run: () => void this.reRegister(reg.vaultId),
              },
            );
          } else {
            // Any other outcome (transport failure, 5xx, decode failure):
            // leave the registration unchanged, mark the reconciliation
            // incomplete, and write reconciliation_failed.
            reconcileComplete = false;
            await this.deps.logActivity('reconciliation_failed', {
              service: 'guardian',
              vaultId: reg.vaultId,
              reason: `per-vault check: ${cls.message}`,
            });
          }
          continue;
        }
        // 200 -> the list was inconsistent with the per-vault view (a race
        // against a concurrent registration). Treat it as present: refresh
        // exactly as step 3 does, and do NOT set lost.
        const refresh =
          !reg.receipt || JSON.stringify(reg.receipt) !== JSON.stringify(perVault.receipt);
        if (refresh) {
          await this.verifyAndStoreReceipt(reg, perVault.receipt, provider.guardianXonlyPublicKey);
          await this.recordObservedStatus(reg.vaultId, perVault.status);
          continue;
        }
        const current = await guardianRepo.get(reg.vaultId);
        if (current) {
          await guardianRepo.put({
            ...current,
            lastSeenUpstreamAtUnixMs: Date.now(),
            ...(current.registrationStatus === 'lost' && current.receiptVerified
              ? { registrationStatus: 'registered' }
              : {}),
          });
          await this.recordObservedStatus(reg.vaultId, perVault.status);
        }
      }
    }

    // 5. Re-registration is a normal recovery flow (not automatic).
    void reconcileComplete;
    this.deps.onGuardianReconcileComplete();
  }

  /** Record the advisory `guardianObservedStatus` (Task 016). Never a
   * protection claim — `receiptVerified` is the only protection claim. Writes
   * `guardian_status_observed` when the status changes. The divergence Notice
   * itself is NOT raised here anymore: Task 017's five-rule classification is
   * fold- and attribution-aware, so it runs in the store's fold-time checks
   * (`runWithdrawChecks`) where the full local fold is available. This method
   * remains a pure data write and never touches `registrationStatus` or
   * `receiptVerified`. */
  private async recordObservedStatus(
    vaultId: string,
    status: import('../api/generated/types').GuardianVaultStatus,
  ): Promise<void> {
    const current = await guardianRepo.get(vaultId);
    if (!current) return;
    const now = Date.now();
    if (current.guardianObservedStatus !== status || current.guardianObservedAtUnixMs === null) {
      await guardianRepo.put({
        ...current,
        guardianObservedStatus: status,
        guardianObservedAtUnixMs: now,
      });
      await this.deps.logActivity('guardian_status_observed', { status }, vaultId);
    }
  }

  /** Re-register a vault with the guardian (explicit user action). */
  async reRegister(vaultId: string): Promise<void> {
    const client = this.deps.guardian;
    if (!client) return;
    const manifest = await manifestRepo.get(vaultId);
    if (!manifest) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(manifest.manifestJson);
    } catch {
      await this.deps.logActivity('guardian_register_failed', { vaultId, reason: 'manifest JSON invalid' });
      return;
    }
    // Fetch the guardian's published key BEFORE registering: if it cannot be
    // read, no receipt the guardian returns can be verified, so the
    // registration step is not even attempted (fail closed — no sentinel
    // empty-string pubkey is ever passed to verification).
    const providerKey = await this.getProviderKey(client);
    if (!providerKey) {
      await this.deps.logActivity('guardian_register_failed', {
        vaultId,
        reason: 'provider fetch failed; no receipt can be verified without the published guardian key',
      });
      return;
    }
    let response: Awaited<ReturnType<GuardianClient['registerVault']>>;
    try {
      response = await client.registerVault({
        manifest: parsed,
        manifestSchema: MANIFEST_SCHEMA_TAG,
        manifestVersion: MANIFEST_VERSION,
      });
    } catch (err) {
      const cls = classifyError(err, client.baseUrl);
      const reason = cls.kind === 'guardian_refused' ? (cls.details.reason as string) ?? '' : '';
      // Task 016 step-4 recovery. A restarted guardian's allocation registry
      // is per-process and empty, so re-registering a guardian-allocated
      // vault is refused with `safety_script_not_allocated` even though the
      // safety script came from THIS guardian's deterministic allocation
      // seed. Re-issue the guardian's own allocation (the derived script is a
      // pure function of the seed and the sequential index, so after a
      // restart it reproduces the vault's safety script exactly) and retry
      // the registration exactly once. The allocation's `accountPublicKey` is
      // audit metadata only — it never influences the derived script — so the
      // manifest's own withdrawal key is used.
      if (reason === 'safety_script_not_allocated') {
        const policy = (parsed as { policy?: { withdrawalKey?: string } }).policy;
        const accountPublicKey =
          policy?.withdrawalKey ??
          '0000000000000000000000000000000000000000000000000000000000000000';
        try {
          await client.allocateRecovery({ accountPublicKey });
          response = await client.registerVault({
            manifest: parsed,
            manifestSchema: MANIFEST_SCHEMA_TAG,
            manifestVersion: MANIFEST_VERSION,
          });
        } catch (retryErr) {
          const rcls = classifyError(retryErr, client.baseUrl);
          this.deps.noticeAttention(
            `The guardian refused registration even after its safety allocation was re-issued: ${rcls.message}`,
          );
          await this.deps.logActivity('guardian_register_failed', {
            vaultId,
            reason: rcls.message,
            requestId: rcls.requestId,
          });
          return;
        }
        // Recovery succeeded: fall through to receipt verification below.
      } else if (cls.kind === 'guardian_refused') {
        const human =
          reason === 'monitoring_not_established'
            ? 'The guardian is not connected to the chain service yet'
            : reason === 'not_our_guardian_key'
              ? 'This guardian\'s key changed after this vault was created. This vault can only ever be cancelled by the key committed at creation, so this guardian cannot cancel it. Your phone still can.'
              : cls.message;
        // Frozen error table: `monitoring_not_established` renders the frozen
        // human string with a Retry action (never an automatic retry).
        // `not_our_guardian_key` (a guardian key rotation between draft
        // creation and promotion) is NOT a vault failure — the vault is
        // valid, the phone remains a working cancel authority, and no
        // registration row is written.
        this.deps.noticeAttention(human, {
          label: reason === 'not_our_guardian_key' ? 'Dismiss' : 'Retry',
          run: () => {
            if (reason !== 'not_our_guardian_key') void this.reRegister(vaultId);
          },
        });
        await this.deps.logActivity('guardian_register_failed', {
          vaultId,
          reason: cls.message,
          requestId: cls.requestId,
        });
        return;
      } else if (cls.kind === 'conflict') {
        this.deps.noticeDanger(
          'A different manifest claims this vault on the guardian. The stored manifest was not overwritten.',
        );
        await this.deps.logActivity('guardian_register_failed', {
          vaultId,
          reason: cls.message,
          requestId: cls.requestId,
        });
        return;
      } else {
        this.deps.noticeAttention(`The guardian refused registration: ${cls.message}`);
        await this.deps.logActivity('guardian_register_failed', {
          vaultId,
          reason: cls.message,
          requestId: cls.requestId,
        });
        return;
      }
    }
    await this.deps.logActivity('guardian_registered', { vaultId });
    await this.verifyAndStoreReceipt(
      (await guardianRepo.get(vaultId)) ?? {
        vaultId,
        guardianBaseUrl: normalizeBase(client.baseUrl),
        guardianServiceId: '',
        guardianXonlyPublicKey: '',
        receipt: null,
        receiptVerified: false,
        receiptVerifiedAtUnixMs: null,
        registrationStatus: 'registered',
        lastSeenUpstreamAtUnixMs: null,
        guardianObservedStatus: null,
        guardianObservedAtUnixMs: null,
      },
      response.receipt,
      providerKey,
    );
  }

  private async getProviderKey(client: GuardianClient): Promise<string | null> {
    try {
      const provider = await client.getProvider();
      return provider.guardianXonlyPublicKey;
    } catch {
      return null;
    }
  }

  private async verifyAndStoreReceipt(
    reg: GuardianRegistrationRow,
    receipt: GReceipt,
    guardianXonlyPublicKey: string,
  ): Promise<void> {
    const manifest = await manifestRepo.get(reg.vaultId);
    if (!manifest) return;
    let safetyScriptPubKeyHex: string | undefined;
    try {
      const parsed = JSON.parse(manifest.manifestJson) as { policy?: { safetyScriptPubKey?: string } };
      safetyScriptPubKeyHex = parsed.policy?.safetyScriptPubKey;
    } catch {
      safetyScriptPubKeyHex = undefined;
    }
    if (!safetyScriptPubKeyHex) {
      await guardianRepo.put({ ...reg, receipt, receiptVerified: false, registrationStatus: 'receipt_invalid' });
      return;
    }
    try {
      await verifyReceipt({
        receipt,
        manifest: {
          vaultId: manifest.vaultId,
          manifestHash: manifest.manifestHash,
          safetyScriptPubKeyHex,
        },
        guardianXonlyPublicKey,
        network: this.deps.network,
      });
      await guardianRepo.put({
        ...reg,
        receipt,
        guardianServiceId: receipt.guardianServiceId,
        guardianXonlyPublicKey,
        receiptVerified: true,
        receiptVerifiedAtUnixMs: Date.now(),
        registrationStatus: 'registered',
        lastSeenUpstreamAtUnixMs: Date.now(),
      });
      await this.deps.logActivity('receipt_verified', { vaultId: reg.vaultId });
    } catch (err) {
      await guardianRepo.put({
        ...reg,
        receipt,
        guardianServiceId: receipt.guardianServiceId,
        guardianXonlyPublicKey,
        receiptVerified: false,
        receiptVerifiedAtUnixMs: null,
        registrationStatus: 'receipt_invalid',
        lastSeenUpstreamAtUnixMs: Date.now(),
      });
      await this.deps.logActivity('receipt_rejected', {
        vaultId: reg.vaultId,
        reason: err instanceof Error ? err.message : String(err),
      });
      this.deps.noticeDanger(
        'A guardian receipt failed verification. The vault is not guardian-protected.',
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Pure mapping helpers (exported for tests)
// ---------------------------------------------------------------------------

/** Map rescan targets to the gateway's WatchTarget vocabulary. */
export function planTargets(targets: RescanTarget[]): WatchTarget[] {
  return targets.map((t) => {
    if ('txid' in t) return { kind: 'txid', txid: t.txid };
    const [txid, vout] = t.outpoint.split(':');
    return { kind: 'outpoint', outpoint: { txid, vout: Number(vout) } };
  });
}

type TransactionMapped =
  | SyntheticEvent
  | null
  | 'incomplete';

function mapTransactionState(
  tx: Awaited<ReturnType<GatewayClient['getTransaction']>>,
): TransactionMapped {
  switch (tx.state) {
    case 'confirmed':
      if (tx.confirmationHeight !== null && tx.confirmationHeight !== undefined && tx.blockHash) {
        return {
          type: 'transactionConfirmed',
          txid: tx.txid,
          height: tx.confirmationHeight,
          blockHash: tx.blockHash,
        };
      }
      // confirmed missing either field: no event, reconciliation incomplete.
      return 'incomplete';
    case 'mempool':
      return { type: 'transactionMempoolSeen', txid: tx.txid };
    case 'conflicted':
      if (tx.replacedBy) {
        return { type: 'transactionReplaced', txid: tx.txid, replacedBy: tx.replacedBy };
      }
      return { type: 'transactionRemoved', txid: tx.txid };
    case 'not_found':
      return null;
  }
}

function mapOutpointState(
  op: Awaited<ReturnType<GatewayClient['getOutpoint']>>,
): SyntheticEvent | null {
  switch (op.state) {
    case 'spent':
      if (op.spendingTxid) {
        return {
          type: 'outpointSpent',
          outpoint: `${op.outpoint.txid}:${op.outpoint.vout}`,
          spendingTxid: op.spendingTxid,
        };
      }
      return null;
    case 'unspent':
    case 'unknown':
      return null;
  }
}

function normalizeBase(baseUrl: string): string {
  const u = new URL(baseUrl);
  if (!u.pathname.endsWith('/')) u.pathname += '/';
  return u.toString();
}
