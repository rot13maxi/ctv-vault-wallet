// Withdraw (`/savings/:vaultId/withdraw`) — DESIGN.md §21.4, Task 017 frozen
// screen contract. One screen, no wizard URLs, sections in document order.
// Every number comes from `vault_plan` or the plan; none is computed here.
//
// Frozen: the Withdraw flow operates on exactly one vault and moves its entire
// Protected amount into the ladder. The screen states the exact amount and the
// exact final Spending amount and never offers a picker (§14.3 deviation,
// deliberate). The fee-boost cost is always a separate line, never added to
// the spending amount.

import { useEffect, useState } from 'react';
import { useAppStore, useRoute, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice, StatusChip } from '../components/ui/basics';
import { EmptyState } from '../components/ui/basics';
import { navigate, VAULT_ID_RE, replacePath } from '../router';
import type { VaultViewModel } from '../state/store';
import type { BroadcastPreview } from '../state/withdraw';
import { FEE_CONFIRMATION_THRESHOLD_SAT, type FeeSelection } from '../state/fees';
import { FeeSelector, FeeReserveGroup, LiquidityNotice } from '../components/wallet/withdraw';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

/** Read the vault's graph from `vault_plan` output (all WASM-provided). */
function graphFacts(plan: BroadcastPreview | null, graph: Record<string, unknown> | null) {
  const request = (graph?.request ?? {}) as Record<string, unknown>;
  const states = (graph?.states ?? []) as Array<Record<string, unknown>>;
  const protectedAmount = typeof request.protectedAmountSat === 'number' ? request.protectedAmountSat : null;
  const spendingAmount = typeof graph?.spendingAmountSat === 'number' ? (graph.spendingAmountSat as number) : null;
  const cooling1 = typeof request.cooling1DelayBlocks === 'number' ? (request.cooling1DelayBlocks as number) : null;
  const cooling2 = typeof request.cooling2DelayBlocks === 'number' ? (request.cooling2DelayBlocks as number) : null;
  const protectedScript =
    states[0] && typeof states[0].scriptPubKey === 'string' ? (states[0].scriptPubKey as string) : null;
  const safetyScript = typeof graph?.safetyScriptPubKey === 'string' ? (graph.safetyScriptPubKey as string) : null;
  void plan;
  return { protectedAmount, spendingAmount, cooling1, cooling2, protectedScript, safetyScript };
}

function parseManifest(vault: VaultViewModel) {
  try {
    return JSON.parse(vault.manifest.manifestJson) as {
      policy?: { safetyScriptPubKey?: string };
      funding?: { protectedOutpoint?: string };
    };
  } catch {
    return {};
  }
}

export function Withdraw() {
  const store = useAppStore();
  const route = useRoute();
  const vaultId = route.params.vaultId ?? '';
  useDocumentTitle('Withdraw');

  const [selection, setSelection] = useState<FeeSelection>({
    speed: 'standard',
    requestedSatPerVbyte: 0,
  });
  const [preview, setPreview] = useState<{ ok: true; preview: BroadcastPreview } | { ok: false; error: string; step: number } | null>(null);
  const [graph, setGraph] = useState<Record<string, unknown> | null>(null);
  const [quoteTarget, setQuoteTarget] = useState<number | null>(null);
  const [minimumRelay, setMinimumRelay] = useState<number | null>(null);
  const [liquidityOk, setLiquidityOk] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [confirmStep, setConfirmStep] = useState<'first' | 'second'>('first');

  if (!VAULT_ID_RE.test(vaultId)) {
    return (
      <AppShell title="Withdraw">
        <h1 tabIndex={-1}>Withdraw</h1>
        <EmptyState title="Not found" body="This vault address is not well formed." />
      </AppShell>
    );
  }
  const vault = store.vaults.find((v) => v.manifest.vaultId === vaultId);

  // Frozen redirect: `/savings/:vaultId/withdraw` redirects to
  // `/savings/:vaultId` with replaceState when the view state is not
  // `protected`. Back never lands on a screen whose action cannot be taken.
  // A watch-only vault is exempt: it stays on this screen so the frozen
  // sentence renders instead of bouncing to the detail screen.
  useEffect(() => {
    if (!vault || vault.watchOnly) return;
    if (vault.viewState !== 'protected') {
      replacePath(`/savings/${vaultId}`);
    }
  }, [vault, vaultId]);

  // Preview at the selected rate; register the fee reserve watch and run the
  // liquidity precheck first. The liquidity precheck is split out so it
  // re-runs whenever the store changes (a fee-reserve source being restored,
  // spent, or corrected must flip the precheck result and therefore the
  // confirm): the frozen clearance behavior — restore the reserve, watch the
  // Notice clear and the confirm enable, with no page reload — depends on it.
  // The preview stays keyed on the precheck outcome so its own
  // `transition_signed` activity log (which emits the store) cannot loop the
  // effect back onto itself.
  useEffect(() => {
    if (!vault || vault.viewState !== 'protected') return;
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
  }, [vault?.manifest.vaultId, vault?.viewState, store.version]);

  useEffect(() => {
    if (!vault || vault.viewState !== 'protected') return;
    let cancelled = false;
    void (async () => {
      const p = await store.previewTransition(vaultId, 'begin', selection);
      if (cancelled) return;
      setPreview(p);
      if (p.ok) {
        setQuoteTarget(p.preview.feeQuoteTarget);
        setMinimumRelay(p.preview.minimumRelaySatPerVbyte);
      }
      try {
        const plan = await store.withdrawEngine?.vaultPlan(vault.manifest.manifestJson);
        if (!cancelled && plan) setGraph(plan.graph);
      } catch {
        // graph unavailable; the preview numbers still render
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vault?.manifest.vaultId, vault?.viewState, selection.speed, selection.requestedSatPerVbyte, liquidityOk]);

  if (!vault) {
    return (
      <AppShell title="Withdraw">
        <h1 tabIndex={-1}>Withdraw</h1>
        <EmptyState title="Unknown vault" body="This vault is not in this wallet.">
          <Button variant="secondary" onClick={() => navigate('/savings')}>
            Back to Savings
          </Button>
        </EmptyState>
      </AppShell>
    );
  }

  // A watch-only vault cannot sign for anything on this device: the frozen
  // sentence renders here up front (the shared precondition also enforces it
  // at the state layer before any signing binding, so this is presentation
  // over a structural gate, never the gate itself). No unlock prompt is ever
  // offered for a watch-only signing action.
  if (vault.watchOnly) {
    return (
      <AppShell title="Withdraw">
        <h1 tabIndex={-1}>Withdraw</h1>
        <Notice
          variant="danger"
          heading="Watch-only vault"
          body="This vault was imported for inspection only; this device cannot sign for it."
        />
        <div className="row-actions">
          <Button variant="secondary" onClick={() => navigate('/savings')}>
            Back to Savings
          </Button>
        </div>
      </AppShell>
    );
  }

  const facts = graphFacts(preview?.ok === true ? preview.preview : null, graph);
  const manifest = parseManifest(vault);
  const safetyScript = facts.safetyScript ?? manifest.policy?.safetyScriptPubKey ?? null;
  const draft = vault.draft;
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const stale = store.networkState.getFreshness() === 'stale';
  const previewOk = preview?.ok === true ? preview.preview : null;
  const sanityRefused = previewOk?.sanityCapRefused ?? false;
  const needsSecondConfirm =
    previewOk !== null && previewOk.childFeeSat > FEE_CONFIRMATION_THRESHOLD_SAT;
  const confirmDisabled =
    !canBroadcast || liquidityOk !== true || sanityRefused || busy || !previewOk;

  const onConfirm = async () => {
    if (!previewOk) return;
    if (needsSecondConfirm && confirmStep === 'first') {
      setConfirmStep('second');
      return;
    }
    setBusy(true);
    setResult(null);
    try {
      const r = await store.broadcastTransition(vaultId, 'begin', selection);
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
      setBusy(false);
    }
  };

  return (
    <AppShell title="Withdraw">
      <h1 tabIndex={-1}>Withdraw</h1>

      <section className="inset-panel">
        <h3>Amount entering the pipeline</h3>
        <p className="amount-line">
          {facts.protectedAmount === null ? '—' : `${fmtSats(facts.protectedAmount)} sats`}
        </p>
        <p className="field-hint">
          Protected savings moves in whole vaults. This withdrawal moves all of this vault.
        </p>
      </section>

      <section className="inset-panel">
        <h3>What you will receive</h3>
        <p className="amount-line">
          {facts.spendingAmount === null ? '—' : `${fmtSats(facts.spendingAmount)} sats`}
        </p>
        <p className="amount-label">Expected final spending amount</p>
        <p className="field-hint">
          The destination of this final payment was fixed when this vault was created.
        </p>
      </section>

      <section className="inset-panel">
        <h3>Fee-boost cost, paid from your fee reserve</h3>
        {previewOk ? (
          <p className="amount-line">{fmtSats(previewOk.childFeeSat)} sats</p>
        ) : (
          <p className="amount-line">—</p>
        )}
        {previewOk ? (
          <p className="field-hint">
            Effective rate: {previewOk.effectiveSatPerVbyte} sat/vB
            {previewOk.effectiveSatPerVbyte !== previewOk.requestedSatPerVbyte
              ? ` (raised from the ${previewOk.requestedSatPerVbyte} sat/vB requested)`
              : ''}
          </p>
        ) : null}
        <FeeSelector
          value={selection}
          onChange={setSelection}
          targetSatPerVbyte={quoteTarget ?? 0}
          minimumRelaySatPerVbyte={minimumRelay ?? 0}
        />
        {store.network === 'regtest' ? (
          <p className="field-hint">
            Regtest has no fee market; this is the gateway&apos;s configured rate.
          </p>
        ) : null}
        {sanityRefused ? (
          <Notice
            variant="danger"
            heading="This fee-boost is larger than this wallet will ever pay for one transaction."
          />
        ) : null}
        {preview?.ok === false ? (
          <Notice variant="attention" heading="Fee preview unavailable" body={preview.error} />
        ) : null}
      </section>

      <section className="inset-panel">
        <h3>The plan</h3>
        <ol className="stage-timeline">
          <li className="stage-step stage-done">
            <span className="stage-marker" aria-hidden="true">1</span>
            <span className="stage-label">Protected → Stage 1</span>
          </li>
          <li className="stage-step stage-todo">
            <span className="stage-marker" aria-hidden="true">2</span>
            <span className="stage-label">
              Stage 1 {facts.cooling1 === null ? '' : `· ${facts.cooling1} blocks`} → Stage 2
            </span>
          </li>
          <li className="stage-step stage-todo">
            <span className="stage-marker" aria-hidden="true">3</span>
            <span className="stage-label">
              Stage 2 {facts.cooling2 === null ? '' : `· ${facts.cooling2} blocks`} → Spending
            </span>
          </li>
        </ol>
        <p className="field-hint">
          Total minimum block delay:{' '}
          {facts.cooling1 === null || facts.cooling2 === null
            ? '—'
            : `${facts.cooling1 + facts.cooling2} blocks`}
        </p>
      </section>

      <section className="inset-panel">
        <h3>Who can cancel</h3>
        <dl className="authority-list">
          <div>
            <dt>This phone</dt>
            <dd>
              <StatusChip tone="protected" icon="✓">
                Available
              </StatusChip>
            </dd>
          </div>
          <div>
            <dt>Guardian</dt>
            <dd>
              <StatusChip tone={vault.guardian?.receiptVerified ? 'protected' : 'waiting'} icon={vault.guardian?.receiptVerified ? '✓' : '◷'}>
                {vault.guardian?.receiptVerified ? 'Available' : 'Not verified'}
              </StatusChip>
            </dd>
          </div>
        </dl>
        <p className="field-hint">
          Either can cancel independently while a withdrawal is cooling. This is not multisig.
        </p>
      </section>

      <section className="inset-panel safety-destination">
        <h3>Safety destination</h3>
        <p>This destination was fixed when this vault was created and cannot be changed.</p>
        {draft?.safetyAddress ? <p className="technical">{draft.safetyAddress}</p> : null}
        {safetyScript ? <p className="technical">{safetyScript}</p> : null}
        {draft ? (
          <p className="field-hint">
            {draft.safetySource === 'wallet_derived'
              ? 'A cancellation sends these funds to an address this wallet controls.'
              : 'A cancellation sends these funds to an address the guardian issued. This wallet does not control it.'}
          </p>
        ) : null}
      </section>

      <LiquidityNotice active={liquidityOk === false} />
      <FeeReserveGroup />

      {stale ? (
        <Notice variant="stale" heading="Last known" body="Chain data may be out of date." />
      ) : null}

      {result ? <Notice variant="danger" heading="Withdrawal not started" body={result} /> : null}

      {needsSecondConfirm && confirmStep === 'second' ? (
        <Notice
          variant="danger"
          heading="Confirm this fee"
          body={`The fee-boost for this withdrawal is ${fmtSats(previewOk?.childFeeSat ?? 0)} sats. Confirm to continue.`}
        />
      ) : null}

      <div className="row-actions">
        <Button
          variant="danger"
          onClick={() => void onConfirm()}
          disabled={confirmDisabled || (needsSecondConfirm && confirmStep === 'first')}
        >
          {needsSecondConfirm && confirmStep === 'first' ? 'Review fee' : 'Start withdrawal'}
        </Button>
        <Button variant="secondary" onClick={() => navigate(`/savings/${vaultId}`)}>
          Cancel
        </Button>
      </div>

      {!canBroadcast ? (
        <p className="field-hint">Broadcasting is disabled in the current state.</p>
      ) : null}
    </AppShell>
  );
}
