// Chain-event application (Task 015 frozen contract): the gateway SSE client's
// `onEnvelope` adapts and applies each envelope inline — appending to every
// affected vault's journal, atomically with the `chain_event_applied` activity
// row, then re-folding the whole journal through `observe_observation`.
//
// The whole-journal fold is a PURE fold, not a replay (Task 012's documented
// non-idempotence applies to re-applying a SUFFIX of a stream containing
// `BlockDisconnected` to an already-advanced observation). Building a fresh
// `VaultObservation` and folding one ordered list into it exactly once — which
// is precisely what `observe_observation` does on every call — is
// deterministic and correct for any list, disconnects included. Appending a
// live event and re-folding the whole journal is therefore always correct.
//
// The journal is bounded at 4096 entries. Appending beyond the bound does not
// drop the oldest event (which would silently corrupt the fold); it triggers a
// reconciliation, which replaces the journal with a compact synthetic list of
// at most fifteen events.

import { chainEventFromApi, AdapterError } from '../api/chainEvent';
import type { EventEnvelope } from '../api/generated/types';
import { observationRepo, JOURNAL_BOUND } from '../db/observationRepo';
import type { JournalEntry, ObservationRow } from '../db/types';
import type { WasmPort } from '../wasm/port';
import type { ObservationConfigJson } from '../wasm/types';

export interface ChainApplierDeps {
  port: WasmPort;
  getConfig: () => { protectionDepth: number };
  onJournalBoundReached: (vaultId: string) => void;
  logActivity: (kind: string, detail?: unknown, vaultId?: string | null) => Promise<void>;
}

/**
 * Adapt + append + refold one envelope for one vault. Returns the fresh
 * `ObserveResult` (or null when the row does not exist). Throws
 * `AdapterError` for an out-of-range height (a stream we cannot adapt must
 * fail closed — the caller drops the connection).
 */
export async function applyEnvelopeToVault(
  deps: ChainApplierDeps,
  envelope: EventEnvelope,
  vault: ObservationRow,
): Promise<{ viewState: string; summary: unknown } | null> {
  const chainEvent = chainEventFromApi(envelope.event);
  if (chainEvent === null) {
    // Application-level variant on the gateway stream is a contract violation
    // (handled separately); on the guardian stream the consumer never calls
    // this path for them.
    return null;
  }
  const entry: JournalEntry = {
    event: chainEvent,
    receivedAtUnixMs: envelope.observedAtUnixMs,
    source: 'stream',
  };
  const length = await observationRepo.appendJournal(
    vault.vaultId,
    entry,
    'chain_event_applied',
    { eventType: envelope.event.type, id: envelope.id },
  );
  if (length > JOURNAL_BOUND) {
    deps.onJournalBoundReached(vault.vaultId);
  }
  return foldVault(deps, vault.vaultId);
}

/**
 * Fold a vault's whole journal through `observe_observation` from scratch and
 * cache the result. Returns null when the row does not exist or the manifest
 * is missing.
 */
export async function foldVault(
  deps: ChainApplierDeps,
  vaultId: string,
): Promise<{ viewState: string; summary: unknown } | null> {
  const [vault, manifest] = await Promise.all([
    observationRepo.get(vaultId),
    import('../db/manifestRepo').then((m) => m.manifestRepo.get(vaultId)),
  ]);
  if (!vault || !manifest) return null;
  const config: ObservationConfigJson = {
    protectionDepth: deps.getConfig().protectionDepth,
    chainDataComplete: vault.chainDataComplete,
  };
  const events = vault.journal.map((j) => j.event);
  const result = await deps.port.observe(manifest.manifestJson, config, events, null);
  await observationRepo.put({
    ...vault,
    viewStateCache: JSON.stringify(result.viewState),
    summaryCache: JSON.stringify(result.summary),
    reducedAtUnixMs: Date.now(),
  });
  return { viewState: result.viewState, summary: result.summary };
}

/** Apply an envelope to every stored vault (chain-wide or watched events). */
export async function applyEnvelopeToAllVaults(
  deps: ChainApplierDeps,
  envelope: EventEnvelope,
): Promise<void> {
  // Adapt once up front so a height error fails closed before any write.
  const chainEvent = chainEventFromApi(envelope.event);
  if (chainEvent === null) return;
  const vaults = await observationRepo.getAll();
  for (const vault of vaults) {
    // Skip application-level variants (cannot occur on the gateway stream).
    if (envelope.event.type === 'vault_registered' || envelope.event.type === 'withdrawal_detected' ||
        envelope.event.type === 'cancellation_submitted' || envelope.event.type === 'guardian_audit') {
      continue;
    }
    await applyEnvelopeToVault(deps, envelope, vault);
  }
}

export { AdapterError, JOURNAL_BOUND };
