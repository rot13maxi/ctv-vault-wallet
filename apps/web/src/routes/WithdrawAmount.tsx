// WithdrawAmount (`/savings/withdraw`) — Task 027, DESIGN.md §14.3's amount
// picker. Two steps in one screen (no wizard sub-URLs): amount entry with a
// live nearest-lower/nearest-higher combination display, then confirmation
// and sequential per-vault broadcast. This screen NEVER modifies
// `Withdraw.tsx`/`WithdrawEngine` — every broadcast is the exact same
// `store.broadcastTransition(vaultId, 'begin', selection)` call the
// single-vault flow uses, called once per selected vault. There is no
// cross-vault atomicity: each broadcast is independent and irrevocable once
// submitted, and the batch continues on an individual failure.

import { useMemo, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice, StatusChip } from '../components/ui/basics';
import { EmptyState } from '../components/ui/basics';
import { navigate } from '../router';
import { selectCombination, type WithdrawCandidate } from '../state/withdrawSelection';
import { FeeSelector } from '../components/wallet/withdraw';
import type { FeeSelection } from '../state/fees';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

interface VaultProgress {
  vaultId: string;
  status: 'pending' | 'broadcasting' | 'success' | 'failed';
  error?: string;
}

export function WithdrawAmount() {
  const store = useAppStore();
  useDocumentTitle('Withdraw amount');

  // `ManifestRow` carries no direct amount field; the Protected amount lives
  // in the manifest JSON's `policy.protectedAmountSat` (Task 010's frozen
  // manifest shape), exactly like `Withdraw.tsx`'s own `parseManifest`
  // reads `policy.safetyScriptPubKey` from the same document.
  const candidates: WithdrawCandidate[] = useMemo(
    () =>
      store.vaults
        .filter((v) => v.viewState === 'protected' && !v.watchOnly)
        .map((v) => {
          let amountSat = 0;
          try {
            const parsed = JSON.parse(v.manifest.manifestJson) as {
              policy?: { protectedAmountSat?: number };
            };
            if (typeof parsed.policy?.protectedAmountSat === 'number') {
              amountSat = parsed.policy.protectedAmountSat;
            }
          } catch {
            // Malformed manifest JSON is structurally impossible for a
            // verified manifest; treat as 0 rather than throw.
          }
          return { vaultId: v.manifest.vaultId, protectedAmountSat: amountSat };
        })
        .filter((c) => c.protectedAmountSat > 0),
    [store.vaults],
  );
  const labelFor = (vaultId: string): string =>
    store.vaults.find((v) => v.manifest.vaultId === vaultId)?.manifest.label ?? vaultId.slice(0, 8);

  const [amountText, setAmountText] = useState('');
  const [chosen, setChosen] = useState<WithdrawCandidate[] | null>(null);
  const [step, setStep] = useState<'amount' | 'confirm' | 'broadcasting' | 'done'>('amount');
  const [feeSelection, setFeeSelection] = useState<FeeSelection>({
    speed: 'standard',
    requestedSatPerVbyte: 0,
  });
  const [progress, setProgress] = useState<VaultProgress[]>([]);

  if (candidates.length === 0) {
    return (
      <AppShell title="Withdraw amount">
        <h1 tabIndex={-1}>Withdraw amount</h1>
        <EmptyState
          title="No Protected vaults available"
          body="Withdrawal by amount needs at least one fully Protected vault this device can sign for."
        >
          <Button variant="secondary" onClick={() => navigate('/savings')}>
            Back to Savings
          </Button>
        </EmptyState>
      </AppShell>
    );
  }

  const parsedAmount = /^[0-9]+$/.test(amountText.trim()) ? Number(amountText.trim()) : null;
  const result =
    parsedAmount === null || step !== 'amount' ? null : selectCombination(candidates, parsedAmount);

  const chooseExact = (vaults: WithdrawCandidate[]) => {
    setChosen(vaults);
    setStep('confirm');
  };

  const totalOf = (vaults: WithdrawCandidate[]): number =>
    vaults.reduce((s, v) => s + v.protectedAmountSat, 0);

  const startBroadcast = async () => {
    if (!chosen) return;
    setStep('broadcasting');
    const initial: VaultProgress[] = chosen.map((c) => ({ vaultId: c.vaultId, status: 'pending' }));
    setProgress(initial);
    for (const c of chosen) {
      setProgress((prev) =>
        prev.map((p) => (p.vaultId === c.vaultId ? { ...p, status: 'broadcasting' } : p)),
      );
      let outcome: VaultProgress;
      try {
        const liquidity = await store.liquidityPrecheck(c.vaultId);
        if (!liquidity.ok) {
          outcome = { vaultId: c.vaultId, status: 'failed', error: liquidity.error ?? 'insufficient fee liquidity' };
        } else {
          const r = await store.broadcastTransition(c.vaultId, 'begin', feeSelection);
          outcome = r.ok
            ? { vaultId: c.vaultId, status: 'success' }
            : { vaultId: c.vaultId, status: 'failed', error: r.error };
        }
      } catch (err) {
        outcome = {
          vaultId: c.vaultId,
          status: 'failed',
          error: err instanceof Error ? err.message : String(err),
        };
      }
      setProgress((prev) => prev.map((p) => (p.vaultId === c.vaultId ? outcome : p)));
    }
    setStep('done');
  };

  const canBroadcast = store.networkState.canBroadcast(store.unlocked);

  return (
    <AppShell title="Withdraw amount">
      <h1 tabIndex={-1}>Withdraw amount</h1>

      {step === 'amount' ? (
        <>
          <section className="inset-panel">
            <h3>Requested amount</h3>
            <label>
              Amount in satoshis
              <input
                type="text"
                inputMode="numeric"
                value={amountText}
                placeholder="e.g. 100000"
                onChange={(e) => setAmountText(e.target.value)}
              />
            </label>
            <p className="field-hint">
              Protected savings is divided into discrete vault buckets
              {candidates.length === 1 ? '' : ` (${candidates.length} available)`}. This picker selects
              whole buckets whose total is as close as possible to your requested amount — it never
              splits a single vault.
            </p>
          </section>

          {parsedAmount === null ? null : result?.kind === 'refused' ? (
            <Notice
              variant="attention"
              heading="Cannot compute a combination"
              body={
                result.reason === 'too_many_candidates'
                  ? 'Too many Protected vaults for combination search — narrow the amount or withdraw individually from Savings.'
                  : result.reason === 'invalid_amount'
                    ? 'Enter a whole number of satoshis.'
                    : 'No Protected vaults are available.'
              }
            />
          ) : result?.kind === 'exact' ? (
            <section className="inset-panel">
              <h3>Exact match</h3>
              <p className="amount-line">{fmtSats(result.totalSat)} sats</p>
              <p className="field-hint">
                {result.vaults.length} vault{result.vaults.length === 1 ? '' : 's'}:{' '}
                {result.vaults.map((v) => labelFor(v.vaultId)).join(', ')}
              </p>
              <Button variant="primary" onClick={() => chooseExact(result.vaults)}>
                Use this combination
              </Button>
            </section>
          ) : result?.kind === 'nearest' ? (
            <section className="inset-panel">
              <h3>No exact combination — choose one</h3>
              {result.lower ? (
                <div className="withdraw-choice">
                  <p className="amount-line">{fmtSats(result.lower.totalSat)} sats (lower)</p>
                  <p className="field-hint">
                    {result.lower.vaults.length === 0
                      ? 'The empty combination — no vault meets this amount without going over.'
                      : `${result.lower.vaults.length} vault${result.lower.vaults.length === 1 ? '' : 's'}: ${result.lower.vaults.map((v) => labelFor(v.vaultId)).join(', ')}`}
                  </p>
                  {result.lower.vaults.length > 0 ? (
                    <Button variant="secondary" onClick={() => chooseExact(result.lower!.vaults)}>
                      Use the lower combination
                    </Button>
                  ) : null}
                </div>
              ) : null}
              {result.higher ? (
                <div className="withdraw-choice">
                  <p className="amount-line">{fmtSats(result.higher.totalSat)} sats (higher)</p>
                  <p className="field-hint">
                    {result.higher.vaults.length} vault{result.higher.vaults.length === 1 ? '' : 's'}:{' '}
                    {result.higher.vaults.map((v) => labelFor(v.vaultId)).join(', ')}
                  </p>
                  <Button variant="secondary" onClick={() => chooseExact(result.higher!.vaults)}>
                    Use the higher combination
                  </Button>
                </div>
              ) : (
                <p className="field-hint">No combination reaches this amount or higher.</p>
              )}
            </section>
          ) : null}

          <div className="row-actions">
            <Button variant="quiet" onClick={() => navigate('/savings')}>
              Cancel
            </Button>
          </div>
        </>
      ) : null}

      {step === 'confirm' && chosen ? (
        <>
          <section className="inset-panel">
            <h3>Selected vaults</h3>
            <p className="amount-line">{fmtSats(totalOf(chosen))} sats total</p>
            <ul className="withdraw-vault-list">
              {chosen.map((c) => (
                <li key={c.vaultId}>
                  {labelFor(c.vaultId)} — {fmtSats(c.protectedAmountSat)} sats
                </li>
              ))}
            </ul>
          </section>

          <section className="inset-panel">
            <h3>Fee rate for this batch</h3>
            <FeeSelector
              value={feeSelection}
              onChange={setFeeSelection}
              targetSatPerVbyte={0}
              minimumRelaySatPerVbyte={1}
            />
          </section>

          <Notice
            variant="attention"
            heading="Each vault withdraws independently"
            body="If one fails, vaults that already started keep cooling. This cannot be undone once a vault's withdrawal is broadcast."
          />

          {!canBroadcast ? <p className="field-hint">Broadcasting is disabled in the current state.</p> : null}

          <div className="row-actions">
            <Button
              variant="danger"
              onClick={() => void startBroadcast()}
              disabled={!canBroadcast}
            >
              Start {chosen.length} withdrawal{chosen.length === 1 ? '' : 's'}
            </Button>
            <Button variant="secondary" onClick={() => setStep('amount')}>
              Back
            </Button>
          </div>
        </>
      ) : null}

      {(step === 'broadcasting' || step === 'done') ? (
        <section className="inset-panel">
          <h3>{step === 'broadcasting' ? 'Broadcasting…' : 'Done'}</h3>
          <ul className="withdraw-vault-list">
            {progress.map((p) => (
              <li key={p.vaultId}>
                {labelFor(p.vaultId)} —{' '}
                {p.status === 'pending' ? (
                  <StatusChip tone="waiting" icon="◷">Pending</StatusChip>
                ) : p.status === 'broadcasting' ? (
                  <StatusChip tone="waiting" icon="◷">Broadcasting</StatusChip>
                ) : p.status === 'success' ? (
                  <StatusChip tone="protected" icon="✓">Broadcast</StatusChip>
                ) : (
                  <StatusChip tone="danger" icon="✕">Failed: {p.error}</StatusChip>
                )}
              </li>
            ))}
          </ul>
          {step === 'done' ? (
            <div className="row-actions">
              <Button variant="primary" onClick={() => navigate('/savings')}>
                Back to Savings
              </Button>
            </div>
          ) : null}
        </section>
      ) : null}
    </AppShell>
  );
}

