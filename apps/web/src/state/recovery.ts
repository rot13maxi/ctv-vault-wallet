// The recovery-kit engine (Task 018). Owns export, the import/restore
// procedure, the "Reset this device" destructive action, and the watch-only
// "Check again" promotion. Built entirely from existing bindings
// (`verify_manifest`, `seedMatchManifest`, `vault_plan` via the existing
// reconciliation path) and existing service calls (`createWatch` through
// `reconcileGatewayVault`, `reRegister`), per the frozen zero-new-surface
// decision — this module adds no WASM method and no new service endpoint.
//
// Frozen contracts this module enforces:
//   * import is refused into any non-empty database (the frozen scope
//     decision), synchronously, before any file is read;
//   * the seven-store import transaction (walletProfile, derivationCounters,
//     manifests, vaultDrafts, guardianRegistrations, feeSources,
//     transitionAttempts) is ONE readwrite transaction — an abort leaves the
//     database exactly as it was before import began;
//   * the never-decrease derivation-counter rule: the importer only ever
//     RAISES counters, taking the max of (current, exported, max draft
//     keyIndex + 1) — two independent sources must agree, and the importer
//     takes the higher of the two, never the lower;
//   * every manifest is recompiled and reverified through `verify_manifest`
//     before it is trusted; identity fields are read ONLY from the recomputed
//     response, never from the export file's claimed metadata;
//   * the watch-only partition is decided by `seedMatchManifest` per verified
//     manifest (or wholesale for a whole-kit watch-only import), and a
//     watch-only vault never accumulates transitionAttempts (they are staged
//     for the "Check again" promotion instead) and is never registered with
//     the guardian;
//   * every guardianRegistrations row lands at the honest "we have no opinion
//     yet" posture ('lost', receiptVerified false, observed fields null) and
//     self-heals through the existing `reRegister` path.

import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import type { WasmPort, VerifyManifestResult } from '../wasm/port';
import { WasmError } from '../wasm/port';
import type { AppSettings, ActivityKind, ManifestRow, TransitionAttemptRow } from '../db/types';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { guardianRepo } from '../db/guardianRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { transitionAttemptRepo } from '../db/transitionAttemptRepo';
import { walletRepo } from '../db/walletRepo';
import { counterRepo, ALLOCATED_ROLES } from './counters';
import { observationRepo } from '../db/observationRepo';
import { metaRepo } from '../db/metaRepo';
import { inTransaction, requestResult, deleteVaultDatabases, closeDatabase, openDatabase } from '../db/connection';
import { envelopeRepo } from '../db/envelopeRepo';
import { settingsRepo } from '../db/settingsRepo';
import * as session from '../keys/session';
import type { TestNetwork } from '../network';
import type { NetworkState } from './network';
import type { DerivationCounterRow } from '../db/types';
import {
  KitBadPassword,
  KitFingerprintMismatch,
  KitImportRefused,
  KitInvalidDocument,
  RecoveryKitDocument,
  RecoveryKitPayload,
  base64ToBytes,
  decryptKitPayload,
  encryptKitPayload,
  parseDocument,
  sha256Hex,
  stringToPayloadBase64,
  validatePayloadShape,
  verifyDocumentChecksum,
} from '../keys/recoveryKit';
import type { SettingKey } from '../db/settingsRepo';

export interface RecoveryDeps {
  gateway: GatewayClient | null;
  guardian: GuardianClient | null;
  network: TestNetwork;
  getSettings: () => AppSettings;
  port: WasmPort;
  networkState: NetworkState;
  logActivity: (kind: ActivityKind, detail?: unknown, vaultId?: string | null) => Promise<void>;
  /** The single-vault gateway reconciliation (watch re-registration + the
   * fifteen ground-truth queries + fold). */
  reconcileGatewayVault: (vaultId: string, trigger: string) => Promise<{ ok: boolean }>;
  /** The existing guardian re-registration (the ONLY guardian-contact path
   * restore uses). */
  reRegister: (vaultId: string) => Promise<void>;
  /** Task 017's frozen freshness-correction rule, applied to the imported
   * feeSources rows (the unbounded probe). */
  refreshFeeSources: () => Promise<void>;
}

export interface KitEnvelopeInfo {
  network: TestNetwork;
  masterFingerprint: string;
  exportedAtUnixMs: number;
  encrypted: boolean;
}

export interface RestoreStepEvent {
  number: number;
  label: string;
  status: 'running' | 'done';
  detail?: string;
}

export interface RestoreOptions {
  /** The kit's own password (may differ from the seed's). Ignored when the
   * kit is not encrypted. */
  kitPassword: string | null;
  /** True for a full restore (a seed is unlocked, so step 4's seed-match
   * partition runs); false for a whole-kit watch-only import (no seed — every
   * verified manifest lands watch-only). */
  hasSession: boolean;
  onStep: (step: RestoreStepEvent) => void;
}

export interface RestoreSummary {
  restored: string[];
  watchOnly: string[];
  skipped: Array<{ claimedVaultId: string; reason: string }>;
  network: TestNetwork;
  encrypted: boolean;
}

export type { RecoveryKitDocument };

/** A verified manifest: the file's row plus the RECOMPUTED identity. */
interface VerifiedManifest {
  entry: ManifestRow;
  verified: VerifyManifestResult;
}

/** The frozen restore-procedure step labels (DESIGN.md §22.3). */
const RESTORE_STEP_LABELS: Record<number, string> = {
  1: 'Restore or create the phone seed',
  2: 'Import the recovery kit',
  3: 'Validate and recompile every manifest',
  4: 'Report which manifests match the seed',
  5: 'Query funding and descendant transactions',
  6: 'Reduce observations to current states',
  7: 'Recreate gateway and guardian watches',
};

export class RecoveryEngine {
  constructor(private readonly deps: RecoveryDeps) {}

  // -------------------------------------------------------------------------
  // Export
  // -------------------------------------------------------------------------

  /**
   * Build the `RecoveryKitDocument` for the current wallet. Reads exactly the
   * seven included stores and NEVER opens a transaction against `seedEnvelope`
   * or `settings` (frozen kit-contents rule 4). With `password` non-null, the
   * payload is encrypted with the kit's own password (fresh salt/IV, distinct
   * AAD); without, the payload is the base64-encoded plaintext JSON. The
   * checksum is computed last over the as-written payload string.
   */
  async exportKit(opts: { password: string | null }): Promise<RecoveryKitDocument> {
    const profile = await walletRepo.get();
    if (!profile) throw new KitImportRefused('No wallet profile is stored on this device.');
    const [counters, manifests, drafts, regs, feeSources, attempts] = await Promise.all([
      counterRepo.getAll(),
      manifestRepo.getAll(),
      draftRepo.getAll(),
      guardianRepo.getAll(),
      feeSourceRepo.getAll(),
      transitionAttemptRepo.getAll(),
    ]);
    const payload: RecoveryKitPayload = {
      payloadVersion: 1,
      walletProfile: profile,
      derivationCounters: counters,
      manifests,
      vaultDrafts: drafts,
      guardianRegistrations: regs,
      feeSources,
      transitionAttempts: attempts,
    };
    const plaintext = JSON.stringify(payload);
    const network = this.deps.network;
    const masterFingerprint = profile.masterFingerprint;
    let encrypted: RecoveryKitDocument['encrypted'];
    let payloadField: string;
    if (opts.password !== null && opts.password.length > 0) {
      const enc = await encryptKitPayload(plaintext, opts.password, network, masterFingerprint);
      encrypted = enc.encrypted;
      payloadField = enc.payload;
    } else {
      payloadField = stringToPayloadBase64(plaintext);
    }
    const exportedAtUnixMs = Date.now();
    const payloadSha256 = await sha256Hex(payloadField);
    await this.deps.logActivity('recovery_kit_exported', {
      vaultCount: manifests.length,
      draftsCount: drafts.length,
      encrypted: encrypted !== undefined,
      network,
    }, null);
    await metaRepo.setLastRecoveryExportUnixMs(exportedAtUnixMs);
    await metaRepo.setLastRecoveryExportVaultIds(manifests.map((m) => m.vaultId).sort());
    return {
      kitVersion: 1,
      network,
      exportedAtUnixMs,
      masterFingerprint,
      payloadSha256,
      ...(encrypted ? { encrypted } : {}),
      payload: payloadField,
    };
  }

  // -------------------------------------------------------------------------
  // Import preconditions and envelope
  // -------------------------------------------------------------------------

  /**
   * The frozen scope precondition: import is refused into any database holding
   * an existing manifest, draft, or fee-source row. Runs before any file is
   * read (never a wasted decrypt/parse cycle). Throws `KitImportRefused`.
   */
  async assertImportable(): Promise<void> {
    const [manifests, drafts, feeSources] = await Promise.all([
      manifestRepo.getAll(),
      draftRepo.getAll(),
      feeSourceRepo.getAll(),
    ]);
    if (manifests.length > 0 || drafts.length > 0 || feeSources.length > 0) {
      throw new KitImportRefused(
        'This device already holds vault or withdrawal state. Restore from a recovery kit is only offered on a freshly reset device.',
      );
    }
  }

  /**
   * Parse the kit file and verify its transport checksum WITHOUT decrypting:
   * lets the import screen show the network and fingerprint and offer the
   * password prompt before any decryption is attempted (frozen export-format
   * rule 1/2). Throws `KitChecksumMismatch` / `KitInvalidDocument` /
   * `KitUnknownVersion`.
   */
  async readEnvelope(fileText: string): Promise<KitEnvelopeInfo> {
    const doc = parseDocument(fileText);
    await verifyDocumentChecksum(doc);
    return {
      network: doc.network,
      masterFingerprint: doc.masterFingerprint,
      exportedAtUnixMs: doc.exportedAtUnixMs,
      encrypted: doc.encrypted !== undefined,
    };
  }

  /**
   * Decrypt (when encrypted) and validate the payload. The checksum is
   * verified FIRST (before any decrypt/parse). Throws `KitChecksumMismatch`
   * (corruption) or `KitBadPassword` (wrong password) as two distinct error
   * classes, or `KitInvalidDocument`/`KitUnknownVersion`.
   */
  async decodePayload(fileText: string, kitPassword: string | null): Promise<RecoveryKitPayload> {
    const doc = parseDocument(fileText);
    await verifyDocumentChecksum(doc);
    let plaintext: string;
    if (doc.encrypted) {
      if (kitPassword === null || kitPassword.length === 0) {
        throw new KitBadPassword();
      }
      plaintext = await decryptKitPayload(doc, kitPassword);
    } else {
      plaintext = payloadBase64ToPlaintext(doc.payload);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(plaintext);
    } catch {
      throw new KitInvalidDocument('payload is not valid JSON');
    }
    return validatePayloadShape(parsed);
  }

  // -------------------------------------------------------------------------
  // The seven-step restore procedure
  // -------------------------------------------------------------------------

  /**
   * The full restore procedure (DESIGN.md §22.3), driven from the kit file
   * text. The caller has already completed step 1 (restore/create the phone
   * seed, or explicitly declined it for a whole-kit watch-only import) before
   * calling this. Steps 2–4's writes happen in ONE readwrite transaction;
   * steps 5–7 are per-vault network calls after it commits.
   */
  async restore(fileText: string, opts: RestoreOptions): Promise<RestoreSummary> {
    await this.assertImportable();
    const report = (n: number, status: 'running' | 'done', detail?: string) =>
      opts.onStep({ number: n, label: RESTORE_STEP_LABELS[n] ?? `Step ${n}`, status, detail });

    // ---- Step 2: import the kit (parse, checksum, decrypt, validate). ----
    report(2, 'running');
    const doc = parseDocument(fileText);
    await verifyDocumentChecksum(doc);
    // A kit is per-network (one database per network, frozen). Importing a
    // kit for a different network would create an incoherent database, so it
    // is refused before any decryption or write.
    if (doc.network !== this.deps.network) {
      throw new KitInvalidDocument(
        `This kit is for ${doc.network}, but this device is set up for ${this.deps.network}.`,
      );
    }
    // Fingerprint cross-check (frozen restore-procedure step 1's second half,
    // re-run defensively here): a full restore must use a seed that derives
    // the kit's fingerprint.
    if (opts.hasSession) {
      const derived = session.getMasterFingerprint();
      if (derived !== null && derived !== doc.masterFingerprint) {
        throw new KitFingerprintMismatch(doc.masterFingerprint, derived);
      }
    }
    const payload = await this.decodePayload(fileText, opts.kitPassword);
    await this.deps.logActivity('recovery_kit_import_started', {
      network: doc.network,
      vaultCount: payload.manifests.length,
      draftsCount: payload.vaultDrafts.length,
      encrypted: doc.encrypted !== undefined,
    }, null);
    report(2, 'done');

    // ---- Step 3: validate and recompile every manifest. ----
    report(3, 'running');
    const verified: VerifiedManifest[] = [];
    const skipped: Array<{ claimedVaultId: string; reason: string }> = [];
    const disagreements: Array<{ claimed: string; actual: string }> = [];
    for (const entry of payload.manifests) {
      try {
        const v = await this.deps.port.verifyManifest(entry.manifestJson);
        verified.push({ entry, verified: v });
        if (v.vaultId !== entry.vaultId) {
          // Per-manifest disagreement: import using the RECOMPUTED identity,
          // recorded, never the claimed one (required test 6).
          disagreements.push({ claimed: entry.vaultId, actual: v.vaultId });
        }
      } catch (err) {
        const reason = err instanceof WasmError ? err.error : err instanceof Error ? err.message : String(err);
        skipped.push({ claimedVaultId: entry.vaultId, reason });
        await this.deps.logActivity('recovery_kit_manifest_rejected', {
          vaultId: entry.vaultId,
          reason,
        }, null);
      }
    }
    if (verified.length === 0) {
      throw new KitImportRefused(
        'Nothing could be restored: every manifest in this kit failed verification.',
      );
    }
    for (const d of disagreements) {
      await this.deps.logActivity('recovery_kit_restore_step', {
        step: 3,
        note: 'manifest identity recomputed',
        claimedVaultId: d.claimed,
        actualVaultId: d.actual,
      }, null);
    }
    report(3, 'done', `${verified.length} of ${payload.manifests.length} verified`);

    // ---- Step 4: report which manifests match the seed. ----
    report(4, 'running');
    const watchOnlyIds = new Set<string>();
    if (opts.hasSession) {
      for (const m of verified) {
        const matched = await this.manifestMatchesSeed(m.entry.manifestJson);
        if (!matched) watchOnlyIds.add(m.verified.vaultId);
      }
    } else {
      for (const m of verified) watchOnlyIds.add(m.verified.vaultId);
    }
    report(4, 'done', `${verified.length - watchOnlyIds.size} full, ${watchOnlyIds.size} watch-only`);

    // ---- Steps 2–4 writes: ONE readwrite transaction across the seven
    //      stores. ----
    const now = Date.now();
    await this.writeImportTransaction(payload, verified, watchOnlyIds, now);

    // ---- Step 5: query funding and descendant transactions (per vault). ----
    report(5, 'running');
    const gateway = this.deps.gateway;
    for (const m of verified) {
      await observationRepo.put({
        vaultId: m.verified.vaultId,
        journal: [],
        chainDataComplete: false,
        gatewayWatchId: null,
        lastReconciledAtUnixMs: null,
        viewStateCache: null,
        summaryCache: null,
        reducedAtUnixMs: null,
      });
      if (gateway) {
        try {
          await this.deps.reconcileGatewayVault(m.verified.vaultId, 'recovery_kit_restore');
        } catch {
          // A failed watch registration leaves the vault incomplete; the
          // existing reconciliation retry affordance picks it up on the next
          // load (idempotent registration, unchanged from Tasks 015-017).
        }
      }
    }
    // The imported feeSources rows' live state is probed via the frozen
    // freshness-correction rule (the unbounded probe), per the frozen
    // birthday rule — the fresh fee-reserve watch only observes NEW activity
    // from the restore moment forward.
    try {
      await this.deps.refreshFeeSources();
    } catch {
      // Best-effort: a probe failure leaves the rows for a later refresh.
    }
    report(5, 'done');

    // ---- Step 6: reduce observations to current states. ----
    // `reconcileGatewayVault` (step 5) registered each watch at the manifest's
    // birthday and folded the ground-truth sweep through observe_observation,
    // which IS the step-6 reduction; observations started empty and are
    // rebuilt entirely from that live query.
    report(6, 'done');

    // ---- Step 7: recreate guardian watches (reRegister per full vault). ----
    report(7, 'running');
    const restored: string[] = [];
    const watchOnly: string[] = [];
    for (const m of verified) {
      const vaultId = m.verified.vaultId;
      if (watchOnlyIds.has(vaultId)) {
        watchOnly.push(vaultId);
        // Stage the excluded transitionAttempts rows so "Check again" can
        // promote them without a second kit file (frozen watch-only rule 7).
        const excluded = payload.transitionAttempts.filter((t) => t.vaultId === vaultId);
        if (excluded.length > 0) {
          await metaRepo.setWatchOnlyStagedRows(vaultId, {
            transitionAttempts: excluded,
          });
        }
        continue;
      }
      restored.push(vaultId);
      await this.deps.reRegister(vaultId);
    }
    report(7, 'done', `${restored.length} full, ${watchOnly.length} watch-only`);

    await this.deps.logActivity('recovery_kit_imported', {
      vaultsRestored: restored.length,
      watchOnly: watchOnly.length,
      skipped: skipped.length,
      network: doc.network,
      encrypted: doc.encrypted !== undefined,
    }, null);

    return {
      restored,
      watchOnly,
      skipped,
      network: doc.network,
      encrypted: doc.encrypted !== undefined,
    };
  }

  /** Whether a verified manifest's committed keys derive from the currently
   * unlocked seed. The real `seed_match` binding rejects a non-match; the
   * fake port signals it via `report.matches === false`. Either way a
   * non-match is a watch-only partition, never a failure. */
  private async manifestMatchesSeed(manifestJson: string): Promise<boolean> {
    try {
      const sm = await session.seedMatchManifest(manifestJson);
      const report = sm.report as { matches?: boolean } | null;
      if (report && typeof report.matches === 'boolean') return report.matches;
      return true;
    } catch (err) {
      // A lost session is a genuine failure (the unlock prompt expired), not a
      // seed non-match — propagate it rather than silently downgrading a full
      // restore to watch-only. Only a seed-mismatch (the real binding throws
      // WasmError; the fake reports matches:false) is a non-match.
      if (err instanceof Error && err.name === 'WalletLocked') throw err;
      return false;
    }
  }

  /** The one write transaction across the seven included stores. An abort
   * anywhere leaves the database exactly as it was before import began. */
  private async writeImportTransaction(
    payload: RecoveryKitPayload,
    verified: VerifiedManifest[],
    watchOnlyIds: Set<string>,
    nowUnixMs: number,
  ): Promise<void> {
    await inTransaction(
      [
        'walletProfile',
        'derivationCounters',
        'manifests',
        'vaultDrafts',
        'guardianRegistrations',
        'feeSources',
        'transitionAttempts',
      ],
      'readwrite',
      async (tx) => {
        // walletProfile — verbatim (the fingerprint is public; the importer
        // asserts it matches the freshly-unlocked seed on a full restore).
        tx.objectStore('walletProfile').put(payload.walletProfile);

        // derivationCounters — the never-decrease rule with the
        // drafts-vs-counters defense-in-depth.
        const counters = tx.objectStore('derivationCounters');
        const draftMaxIndex = payload.vaultDrafts.reduce(
          (mx, d) => (d.keyIndex > mx ? d.keyIndex : mx),
          -1,
        );
        const counterFloor = draftMaxIndex + 1;
        const roles = new Set<number>();
        for (const r of payload.derivationCounters) roles.add(r.role);
        for (const r of ALLOCATED_ROLES) roles.add(r);
        const current = new Map<number, number>();
        for (const role of roles) {
          const row = (await requestResult(counters.get(role))) as DerivationCounterRow | undefined;
          current.set(role, row?.nextIndex ?? 0);
        }
        for (const role of ALLOCATED_ROLES) {
          const exported =
            payload.derivationCounters.find((r) => r.role === role)?.nextIndex ?? 0;
          const cur = current.get(role) ?? 0;
          const next = Math.max(cur, exported, counterFloor);
          counters.put({ role, nextIndex: next, updatedAtUnixMs: nowUnixMs });
        }
        for (const exportedRow of payload.derivationCounters) {
          if ((ALLOCATED_ROLES as readonly number[]).includes(exportedRow.role)) continue;
          const cur = current.get(exportedRow.role) ?? 0;
          counters.put({
            role: exportedRow.role,
            nextIndex: Math.max(cur, exportedRow.nextIndex),
            updatedAtUnixMs: nowUnixMs,
          });
        }

        // manifests — identity read ONLY from verify_manifest's response.
        for (const m of verified) {
          tx.objectStore('manifests').put({
            vaultId: m.verified.vaultId,
            policyId: m.verified.policyId,
            manifestHash: m.verified.manifestHash,
            manifestJson: m.entry.manifestJson,
            network: this.deps.network,
            birthdayHeight: m.entry.birthdayHeight ?? null,
            label: m.entry.label,
            createdAtUnixMs: m.entry.createdAtUnixMs,
            verifiedAtUnixMs: nowUnixMs,
            watchOnly: watchOnlyIds.has(m.verified.vaultId),
          });
        }

        // vaultDrafts — verbatim, every status.
        for (const draft of payload.vaultDrafts) {
          tx.objectStore('vaultDrafts').put(draft);
        }

        // guardianRegistrations — coordinates carried through, status reset
        // to the honest "we have no opinion yet" posture.
        for (const reg of payload.guardianRegistrations) {
          tx.objectStore('guardianRegistrations').put({
            vaultId: reg.vaultId,
            guardianBaseUrl: reg.guardianBaseUrl,
            guardianServiceId: reg.guardianServiceId,
            guardianXonlyPublicKey: reg.guardianXonlyPublicKey,
            receipt: reg.receipt,
            receiptVerified: false,
            receiptVerifiedAtUnixMs: null,
            registrationStatus: 'lost',
            lastSeenUpstreamAtUnixMs: null,
            guardianObservedStatus: null,
            guardianObservedAtUnixMs: null,
          });
        }

        // feeSources — verbatim. (FeeSourceRow carries no vaultId; the
        // fee reserve is wallet-level shared state, imported unconditionally
        // and re-verified live by step 5's refreshFeeSources.)
        for (const row of payload.feeSources) {
          tx.objectStore('feeSources').put(row);
        }

        // transitionAttempts — filtered to seed-matched vault ids (the frozen
        // watch-only strip); watch-only vaults' rows are staged in step 7.
        const seedMatchedIds = new Set(
          verified.filter((m) => !watchOnlyIds.has(m.verified.vaultId)).map((m) => m.verified.vaultId),
        );
        for (const row of payload.transitionAttempts) {
          if (seedMatchedIds.has(row.vaultId)) {
            tx.objectStore('transitionAttempts').put(row);
          }
        }
      },
    );
  }

  // -------------------------------------------------------------------------
  // Watch-only promotion ("Check again")
  // -------------------------------------------------------------------------

  /**
   * Re-run the seed-match against a watch-only vault's manifest with the
   * currently unlocked session. On a match, flip `watchOnly` to `false` and
   * re-include the staged transitionAttempts rows (whatever the most recent
   * kit supplied; none if none was ever imported). This is the one narrow
   * exception to "restore does not merge state" — a capability promotion of an
   * existing local row, never an import of new rows.
   */
  async checkAgain(vaultId: string): Promise<{ ok: boolean; error?: string }> {
    const manifest = await manifestRepo.get(vaultId);
    if (!manifest) return { ok: false, error: 'unknown vault' };
    if (manifest.watchOnly !== true) return { ok: false, error: 'this vault is not watch-only' };
    const matched = await this.manifestMatchesSeed(manifest.manifestJson);
    if (!matched) {
      return { ok: false, error: 'This vault still does not match the unlocked seed.' };
    }
    const staged = (await metaRepo.getWatchOnlyStagedRows(vaultId)) as
      | { transitionAttempts?: TransitionAttemptRow[] }
      | null;
    await inTransaction(
      ['manifests', 'transitionAttempts', 'activity', 'meta'],
      'readwrite',
      async (tx) => {
        const store = tx.objectStore('manifests');
        const current = (await requestResult(store.get(vaultId))) as ManifestRow | undefined;
        if (!current) return;
        store.put({ ...current, watchOnly: false });
        for (const row of staged?.transitionAttempts ?? []) {
          tx.objectStore('transitionAttempts').put(row);
        }
        tx.objectStore('meta').delete(`watchOnlyStage:${vaultId}`);
        tx.objectStore('activity').add({
          vaultId,
          kind: 'watch_only_promoted',
          createdAtUnixMs: Date.now(),
          requestId: null,
          detail: { stagedAttemptRows: staged?.transitionAttempts?.length ?? 0 },
        });
      },
    );
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // Reset this device
  // -------------------------------------------------------------------------

  /**
   * The destructive reset: deletes the CURRENT network's vault database only,
   * preserving the seed envelope and settings (copy-out, delete, copy-back)
   * so a reset followed by "Restore from a recovery kit" still uses the
   * existing unlocked session. Returns `{ok: true}` after the fresh empty
   * database is open; the caller navigates to /unlock. */
  async resetDevice(): Promise<{ ok: boolean; error?: string }> {
    try {
      // 1. Preserve the seed envelope and settings (device-local secrets and
      //    preferences that survive a reset; the vault database is deleted).
      const envelope = await envelopeRepo.get();
      const settings = await settingsRepo.getAll();
      const profile = await walletRepo.get();
      // 2. Write device_reset immediately before the delete (inside the
      //    pre-reset database, per the frozen activity contract).
      if (profile) {
        await this.deps.logActivity('device_reset', { network: this.deps.network }, null);
      }
      // 3. Close and delete the current network's database only, awaiting the
      //    delete so the reopen below starts from a genuinely empty database.
      closeDatabase();
      await deleteVaultDatabases(this.deps.network);
      // 4. Reopen the fresh empty database and write the preserved rows back.
      await openDatabase(this.deps.network);
      if (envelope) await envelopeRepo.put(envelope);
      if (Object.keys(settings).length > 0) {
        await settingsRepo.setMany(
          Object.entries(settings)
            .filter(([, v]) => v !== null && v !== undefined)
            .map(([k, v]) => ({ key: k as SettingKey, value: v })),
        );
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }
}

function payloadBase64ToPlaintext(payload: string): string {
  // The plaintext export's payload is base64(JSON.stringify(payload)); decode
  // it (the frozen "never btoa" helper lives in the format module).
  return new TextDecoder().decode(base64ToBytes(payload));
}

export type { NetworkState };
