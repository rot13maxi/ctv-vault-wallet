// Review cancellation (`/savings/:vaultId/cancel`) — DESIGN.md §21.6, Task 017
// frozen screen contract. Sections in document order. The two cancellation
// mechanisms are structurally separate controls: "Cancel withdrawal" is the
// only red control and runs mechanism (A) (the full packaged phone broadcast);
// "Ask the guardian to cancel" is a separate, non-red control running
// mechanism (B) (one guardian `POST /v1/vaults/{id}/cancel`, standalone). They
// share no code path, no transaction, and no fallback.

import { useEffect, useState } from 'react';
import { useAppStore, useRoute, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice, StatusChip } from '../components/ui/basics';
import { EmptyState } from '../components/ui/basics';
import { navigate, VAULT_ID_RE, replacePath } from '../router';
import { FeeReserveGroup, LiquidityNotice } from '../components/wallet/withdraw';
import type { BroadcastPreview } from '../state/withdraw';
import type { TransitionKindString } from '../db/types';
import { FEE_CONFIRMATION_THRESHOLD_SAT } from '../state/fees';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

/** The panic kind for the vault's active state. */
function panicFor(activeState: string | null): TransitionKindString | null {
  if (activeState === 'protected') return 'panic-protected';
  if (activeState === 'cooling1') return 'panic-cooling1';
  if (activeState === 'cooling2') return 'panic-cooling2';
  return null;
}

export function CancelReview() {
  const store = useAppStore();
  const route = useRoute();
  const vaultId = route.params.vaultId ?? '';
  useDocumentTitle('Review cancellation');

  const [preview, setPreview] = useState<{ ok: true; preview: BroadcastPreview } | { ok: false; error: string; step: number } | null>(null);
  const [recoveryAmount, setRecoveryAmount] = useState<number | null>(null);
  const [liquidityOk, setLiquidityOk] = useState<boolean | null>(null);
  const [busy, setBusy] = useState<'phone' | 'guardian' | null>(null);
  const [result, setResult] = useState<string | null>(null);
  const [guardianResult, setGuardianResult] = useState<string | null>(null);
  const [confirmStep, setConfirmStep] = useState<'first' | 'second'>('first');

  if (!VAULT_ID_RE.test(vaultId)) {
    return (
      <AppShell title="Review cancellation">
        <h1 tabIndex={-1}>Review cancellation</h1>
        <EmptyState title="Not found" body="This vault address is not well formed." />
      </AppShell>
    );
  }
  const vault = store.vaults.find((v) => v.manifest.vaultId === vaultId);
  const summary = (vault?.summary ?? {}) as {
    activeState?: string | null;
    pendingTransition?: string | null;
    statuses?: Array<import('../state/guardianDivergence').SummaryStatusEntry>;
  };
  const activeState = summary.activeState ?? null;
  const panicKind = panicFor(activeState);

  // Frozen redirect: `/savings/:vaultId/cancel` redirects to
  // `/savings/:vaultId` with replaceState when `summary.activeState` is null.
  useEffect(() => {
    if (!vault) return;
    if (activeState === null || panicKind === null) {
      replacePath(`/savings/${vaultId}`);
    }
  }, [vault, vaultId, activeState, panicKind]);

  // Frozen liquidity precheck, split out so it re-runs when the store changes
  // (restoring/spending a fee-reserve source must flip the precheck result and
  // therefore the Review-cancellation confirm, with no page reload). The
  // preview stays keyed on the precheck outcome so its own `transition_signed`
  // activity log (which emits the store) cannot loop this effect back onto
  // itself.
  useEffect(() => {
    if (!vault || !panicKind) return;
    let cancelled = false;
    void (async () => {
      await store.ensureFeeReserveWatch();
      const liquidity = await store.liquidityPrecheck(vaultId);
      if (cancelled) return;
      setLiquidityOk(liquidity.ok);
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vault?.manifest.vaultId, activeState, panicKind, store.version]);

  useEffect(() => {
    if (!vault || !panicKind) return;
    let cancelled = false;
    void (async () => {
      const p = await store.previewTransition(vaultId, panicKind, {
        speed: 'standard',
        requestedSatPerVbyte: 0,
      });
      if (cancelled) return;
      setPreview(p);
      try {
        const plan = await store.withdrawEngine?.vaultPlan(vault.manifest.manifestJson);
        const transitions = (plan?.graph.transitions ?? []) as Array<Record<string, unknown>>;
        const t = transitions.find((x) => x.kind === panicKind);
        const outputs = (t?.outputs ?? []) as Array<Record<string, unknown>>;
        const primary = outputs[0];
        if (!cancelled && primary && typeof primary.valueSat === 'number') {
          setRecoveryAmount(primary.valueSat);
        }
      } catch {
        // recovery amount unavailable
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vault?.manifest.vaultId, activeState, panicKind, liquidityOk]);

  if (!vault) {
    return (
      <AppShell title="Review cancellation">
        <h1 tabIndex={-1}>Review cancellation</h1>
        <EmptyState title="Unknown vault" body="This vault is not in this wallet.">
          <Button variant="secondary" onClick={() => navigate('/savings')}>
            Back to Savings
          </Button>
        </EmptyState>
      </AppShell>
    );
  }

  const draft = vault.draft;
  const manifest = (() => {
    try {
      return JSON.parse(vault.manifest.manifestJson) as {
        policy?: { safetyScriptPubKey?: string };
      };
    } catch {
      return {};
    }
  })();
  const safetyScript = manifest.policy?.safetyScriptPubKey ?? null;
  const safetyAddress = draft?.safetyAddress ?? null;
  const walletControls = draft?.safetySource === 'wallet_derived';
  const previewOk = preview?.ok === true ? preview.preview : null;
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const guardianEnabled = store.guardianCancelEnabled(vaultId) && vault.guardian?.receiptVerified === true;
  const guardianVerified = vault.guardian?.receiptVerified === true;
  const needsSecondConfirm =
    previewOk !== null && previewOk.childFeeSat > FEE_CONFIRMATION_THRESHOLD_SAT;
  const phoneDisabled = !canBroadcast || liquidityOk !== true || busy !== null || !previewOk;

  const onPhoneCancel = async () => {
    if (!panicKind || !previewOk) return;
    if (needsSecondConfirm && confirmStep === 'first') {
      setConfirmStep('second');
      return;
    }
    setBusy('phone');
    setResult(null);
    try {
      const r = await store.broadcastTransition(vaultId, panicKind, {
        speed: 'standard',
        requestedSatPerVbyte: 0,
      });
      if (r.ok) {
        replacePath(`/savings/${vaultId}`);
      } else {
        setResult(`Refused: ${r.error}`);
        setConfirmStep('first');
      }
    } catch (err) {
      setResult(err instanceof Error ? err.message : String(err));
      setConfirmStep('first');
    } finally {
      setBusy(null);
    }
  };

  const onGuardianCancel = async () => {
    if (!guardianEnabled) return;
    setBusy('guardian');
    setGuardianResult(null);
    try {
      const r = await store.askGuardianToCancel(vaultId);
      if (r.ok) {
        setGuardianResult(
          `The guardian accepted your cancellation. Its transaction ${r.txid} is being broadcast.`,
        );
        setConfirmStep('first');
      } else {
        setGuardianResult(renderGuardianRefusal(r.code, r.message));
        setConfirmStep('first');
      }
    } catch (err) {
      setGuardianResult(err instanceof Error ? err.message : String(err));
      setConfirmStep('first');
    } finally {
      setBusy(null);
    }
  };

  return (
    <AppShell title="Review cancellation">
      <h1 tabIndex={-1}>Review cancellation</h1>

      <section className="inset-panel safety-destination">
        <h3>Where the funds go</h3>
        <p>This destination was fixed when this vault was created and cannot be changed.</p>
        {safetyAddress ? <p className="technical">{safetyAddress}</p> : null}
        {safetyScript ? <p className="technical">{safetyScript}</p> : null}
        <p className="field-hint">
          {walletControls
            ? 'These funds remain available in this app.'
            : 'These funds remain available in this app. This wallet does not control that address.'}
        </p>
      </section>

      <section className="inset-panel">
        <h3>Committed recovery amount</h3>
        <p className="amount-line">
          {recoveryAmount === null ? '—' : `${fmtSats(recoveryAmount)} sats`}
        </p>
        <p className="field-hint">
          The panic transaction&apos;s primary output, fixed by this vault&apos;s plan.
        </p>
        <h3>Fee-boost cost, paid from your fee reserve</h3>
        <p className="amount-line">
          {previewOk ? `${fmtSats(previewOk.childFeeSat)} sats` : '—'}
        </p>
        <p className="field-hint">
          {previewOk
            ? `Effective rate: ${previewOk.effectiveSatPerVbyte} sat/vB`
            : 'Fee-boost unavailable.'}
        </p>
      </section>

      <section className="inset-panel">
        <h3>This cannot be undone once it confirms.</h3>
        <p className="field-hint">A guardian can also cancel this independently.</p>
      </section>

      {preview?.ok === false ? (
        <Notice variant="attention" heading="Fee preview unavailable" body={preview.error} />
      ) : null}
      {needsSecondConfirm && confirmStep === 'second' ? (
        <Notice
          variant="danger"
          heading="Confirm this fee"
          body={`The fee-boost for this cancellation is ${fmtSats(previewOk?.childFeeSat ?? 0)} sats. Confirm to continue.`}
        />
      ) : null}
      {result ? <Notice variant="danger" heading="Cancellation not started" body={result} /> : null}
      {guardianResult ? <Notice variant="attention" heading="Guardian cancellation" body={guardianResult} /> : null}

      <LiquidityNotice active={liquidityOk === false} />
      <FeeReserveGroup />

      <div className="row-actions">
        <Button
          variant="danger"
          onClick={() => void onPhoneCancel()}
          disabled={phoneDisabled || (needsSecondConfirm && confirmStep === 'first')}
        >
          {needsSecondConfirm && confirmStep === 'first' ? 'Review fee' : 'Cancel withdrawal'}
        </Button>
      </div>
      <p className="field-hint">
        Cancelling from this phone submits a packaged transaction that can be
        fee-bumped. This is the only cancellation that can replace an
        unconfirmed withdrawal.
      </p>

      <div className="row-actions">
        <Button
          variant="secondary"
          onClick={() => void onGuardianCancel()}
          disabled={!guardianEnabled || busy !== null}
        >
          Ask the guardian to cancel
        </Button>
      </div>
      {guardianEnabled ? (
        <p className="field-hint">
          The guardian broadcasts on its own, with no fee-boost child. It cannot
          replace an unconfirmed withdrawal.
        </p>
      ) : (
        <p className="field-hint">
          While a withdrawal is still unconfirmed, only this phone can cancel it.
          The guardian&apos;s cancellation is broadcast on its own and cannot outbid an
          unconfirmed withdrawal. Cancel from this phone now, or wait for the
          withdrawal to confirm into the next stage and then ask the guardian.
        </p>
      )}
      {!guardianVerified ? (
        <StatusChip tone="waiting" icon="◷">
          Guardian not verified
        </StatusChip>
      ) : null}

      <Button variant="secondary" onClick={() => navigate(`/savings/${vaultId}`)}>
        Back
      </Button>
    </AppShell>
  );
}

/** The frozen `guardian_refused` reason tokens the app renders with specific
 * copy; any other reason renders verbatim. */
const GUARDIAN_REFUSED_COPY: Record<string, string> = {
  no_active_state: 'The guardian has no confirmed stage to cancel from.',
  transition_not_active: 'The guardian sees a different active stage.',
  acceptance_test_failed:
    "The guardian's cancellation failed the node's acceptance test.",
  not_our_guardian_key:
    "This guardian's key changed after this vault was created. This vault can only ever be cancelled by the key committed at creation, so this guardian cannot cancel it. Your phone still can.",
  monitoring_not_established:
    'The guardian is not connected to the chain service yet.',
  safety_script_not_allocated:
    "The guardian's allocation registry was reset; re-register this vault with the guardian.",
};

function renderGuardianRefusal(code: string, message: string): string {
  const human = GUARDIAN_REFUSED_COPY[code];
  return human ? `${human} (${code})` : `${code}: ${message}`;
}
