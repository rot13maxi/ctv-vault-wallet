// Vault / withdrawal detail (`/savings/:vaultId`). The existing screen becomes
// the timeline-oriented withdrawal detail once the vault leaves `protected`.
// No new route. It renders, in document order: the divergence/unattributed
// Notices; the chip/heading/action set from the frozen presentation table; the
// block countdown; the stage timeline; the transaction record (this device's
// `transitionAttempts` rows); the Speed-up action when eligible; the policy
// summary; the safety destination card; and the authority card with the new
// neutral "Guardian is watching · <status>" line.

import { useEffect, useState } from 'react';
import { useAppStore, useRoute, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, StatusChip } from '../components/ui/basics';
import { EmptyState } from '../components/ui/basics';
import {
  PolicySummary,
  SafetyDestinationCard,
  AuthorityCard,
  StageTimeline,
  BlockCountdown,
  GuardianDivergenceNotice,
} from '../components/wallet/wallet';
import { VaultIdentityQr } from '../components/wallet/VaultIdentityQr';
import { TransitionRecord, WithdrawTimeline, presentationFor } from '../components/wallet/withdraw';
import { navigate, VAULT_ID_RE } from '../router';
import type { TransitionAttemptRow, TransitionKindString } from '../db/types';
import type { FeeSelection } from '../state/fees';
import { foldStatusName } from '../state/guardianDivergence';

export function SavingsDetail() {
  const store = useAppStore();
  const route = useRoute();
  const vaultId = route.params.vaultId ?? '';
  useDocumentTitle('Vault detail');
  const [attempts, setAttempts] = useState<TransitionAttemptRow[]>([]);
  const [speedUpResult, setSpeedUpResult] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      // A malformed identifier must never reach a repository call (the route
      // renders not-found, but the effect hook still runs first).
      if (!VAULT_ID_RE.test(vaultId)) return;
      const rows = await store.attemptsFor(vaultId);
      if (!cancelled) setAttempts(rows);
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [store.version, vaultId]);

  useEffect(() => {
    // Refresh the chain view on mount so `canBroadcast`/`canSign` recover from
    // a stale chain view in a long-lived session (frozen freshness: fresh iff
    // a successful GET /v1/network within 60 s). This is a plain network
    // query; it never re-folds or reconciles, so the view state is untouched.
    void store.refreshChainView();
  }, [store]);

  if (!VAULT_ID_RE.test(vaultId)) {
    // A malformed identifier must be distinguishable from an unknown one; it
    // renders the not-found screen and never reaches a repository call.
    return (
      <AppShell title="Vault detail">
        <h1 tabIndex={-1}>Vault detail</h1>
        <EmptyState title="Not found" body="This vault address is not well formed." />
      </AppShell>
    );
  }

  const vault = store.vaults.find((v) => v.manifest.vaultId === vaultId);
  if (!vault) {
    return (
      <AppShell title="Vault detail">
        <h1 tabIndex={-1}>Vault detail</h1>
        <EmptyState title="Unknown vault" body="This vault is not in this wallet.">
          <button type="button" className="button button-secondary" onClick={() => navigate('/savings')}>
            Back to Savings
          </button>
        </EmptyState>
      </AppShell>
    );
  }

  const summary = (vault.summary ?? {}) as {
    csv?: { blocksRemaining?: number | null; mature?: boolean } | null;
    activeState?: string | null;
    pendingTransition?: string | null;
    statuses?: Array<import('../state/guardianDivergence').SummaryStatusEntry>;
  };
  const presentation = presentationFor(
    vault.viewState,
    summary.pendingTransition ?? null,
    summary.activeState ?? null,
    summary.csv?.blocksRemaining ?? null,
  );
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const canSign = store.networkState.canSign(store.unlocked);

  // The Speed-up eligibility: a 'submitted' attempt whose parent is still
  // unconfirmed, with speedupCount < MAX_SPEEDUPS.
  const submittedAttempt = attempts.find(
    (a) => a.status === 'submitted' && a.speedupCount < 3,
  );
  const parentConfirmed = submittedAttempt
    ? summary.statuses?.some(
        (s) =>
          s.role === `transition:${submittedAttempt.kind}` &&
          foldStatusName(s) === 'confirmed',
      ) ?? false
    : false;
  const speedUpEligible = submittedAttempt !== undefined && !parentConfirmed;
  // The "Check again" re-match action requires an unlocked session (canSign)
  // and is offered only on a watch-only vault.
  const canCheckAgain = store.networkState.canSign(store.unlocked);
  const [checkAgainResult, setCheckAgainResult] = useState<string | null>(null);

  const onSpeedUp = async () => {
    if (!submittedAttempt) return;
    setBusy(true);
    setSpeedUpResult(null);
    try {
      const r = await store.speedUpTransition(vaultId, submittedAttempt.kind as TransitionKindString);
      if (r.ok) {
        setSpeedUpResult('A higher-fee child has been submitted for this transaction.');
      } else {
        setSpeedUpResult(`Speed up refused: ${r.error}`);
      }
      const rows = await store.attemptsFor(vaultId);
      setAttempts(rows);
    } catch (err) {
      setSpeedUpResult(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const primaryAction = (() => {
    // Task 018: a watch-only vault renders the frozen "Watch-only" chip and
    // sentence in place of the primary action row — the underlying view state
    // is real and WASM-derived, only the capability differs.
    if (vault.watchOnly) {
      return null;
    }
    switch (presentation.primary) {
      case 'withdraw':
        return (
          <Button
            variant="primary"
            disabled={!canSign}
            onClick={() => navigate(`/savings/${vaultId}/withdraw`)}
          >
            Withdraw
          </Button>
        );
      case 'cancel':
        return (
          <Button
            variant="danger"
            disabled={!canSign}
            onClick={() => navigate(`/savings/${vaultId}/cancel`)}
          >
            Cancel withdrawal
          </Button>
        );
      case 'advance': {
        const kind: TransitionKindString =
          summary.activeState === 'cooling1' ? 'advance-cooling1' : 'advance-cooling2';
        const mature = summary.csv?.mature === true;
        const selection: FeeSelection = { speed: 'standard', requestedSatPerVbyte: 0 };
        return (
          <Button
            variant="primary"
            disabled={!canBroadcast || !mature || busy}
            onClick={() =>
              void store.broadcastTransition(vaultId, kind, selection).then((r) => {
                if (!r.ok) setSpeedUpResult(`Continue refused: ${r.error}`);
              })
            }
          >
            Continue withdrawal
          </Button>
        );
      }
      default:
        return null;
    }
  })();

  return (
    <AppShell title="Vault detail">
      <h1 tabIndex={-1}>{vault.manifest.label}</h1>
      <GuardianDivergenceNotice vault={vault} />
      <section className="inset-panel">
        <div className="row-actions">
          {vault.watchOnly ? <StatusChip tone="offline" icon="◷">Watch-only</StatusChip> : null}
          <StatusChip tone={presentation.tone} icon={presentation.tone === 'protected' ? '✓' : presentation.tone === 'danger' ? '✕' : undefined}>
            {presentation.chip}
          </StatusChip>
          <h3 className="presentation-heading">{presentation.heading}</h3>
          {primaryAction}
        </div>
        {vault.watchOnly ? (
          <div className="watch-only-note">
            <p className="field-hint">This device is watching this vault, not signing for it.</p>
            {canCheckAgain ? (
              <Button
                variant="secondary"
                onClick={() =>
                  void store.checkAgain(vaultId).then((r) => {
                    if (!r.ok) setCheckAgainResult(r.error ?? 'Check again failed.');
                  })
                }
              >
                Check again
              </Button>
            ) : null}
            {checkAgainResult ? <p className="field-error" role="alert">{checkAgainResult}</p> : null}
          </div>
        ) : null}
      </section>
      <BlockCountdown vault={vault} />
      <WithdrawTimeline vault={vault} />
      <StageTimeline vault={vault} />
      <TransitionRecord rows={attempts} />
      {speedUpEligible && submittedAttempt ? (
        <section className="inset-panel">
          <h3>Speed up</h3>
          <p className="field-hint">
            This withdrawal is still unconfirmed. Replace its fee-boost with a
            higher-fee child.
          </p>
          {speedUpResult ? <p className="field-hint">{speedUpResult}</p> : null}
          <Button variant="secondary" onClick={() => void onSpeedUp()} disabled={!canBroadcast || busy}>
            Speed up
          </Button>
        </section>
      ) : null}
      <PolicySummary vault={vault} />
      <SafetyDestinationCard vault={vault} />
      <AuthorityCard vault={vault} />
      <VaultIdentityQr manifest={vault.manifest} />
    </AppShell>
  );
}
