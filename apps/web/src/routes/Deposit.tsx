// Receive to Savings (`/savings/deposit`, Task 020). The deposit-session
// surface: shows the wallet's one open session (or starts one), a compact
// route-scoped status card (exact responsibility word + status-specific
// language + accessible progress trail), the ingress address (only while the
// address is still the destination), the compact evidence behind a native
// Technical details disclosure, the below-minimum explanation, the durability
// notice (nonterminal only), the collapsed Regtest demo controls, and the
// collapsed Deposit options with a local abandon confirmation. Structurally
// parallel to VaultPending; the status card replaces the tall six-row ladder.

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, StatusChip, Notice } from '../components/ui/basics';
import { navigate } from '../router';
import type { DepositSessionRow } from '../db/types';

export function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export type DepositStep = { label: string; state: 'done' | 'active' | 'todo' };

/** The compact six-state progress trail shown inside the status card (the
 * tall six-row ladder replaced by a compact accessible trail). */
export function depositProgress(status: DepositSessionRow['status']): DepositStep[] {
  const order: DepositSessionRow['status'][] = [
    'awaiting_payment',
    'payment_detected',
    'preparing_protection',
    'sweep_broadcast',
    'confirming_protection',
    'protected',
  ];
  const labels = [
    'Waiting for payment',
    'Payment detected',
    'Preparing protection',
    'Sweep broadcast',
    'Confirming',
    'Protected',
  ];
  const idx = order.indexOf(status);
  if (status === 'below_minimum') {
    return [
      { label: 'Payment detected', state: 'done' },
      { label: 'Below minimum', state: 'active' },
      { label: 'Preparing protection', state: 'todo' },
      { label: 'Protected', state: 'todo' },
    ];
  }
  if (status === 'abandoned') {
    return [{ label: 'Abandoned', state: 'active' }];
  }
  return labels.map((label, i) => ({
    label,
    state: i < idx ? 'done' : i === idx ? 'active' : 'todo',
  }));
}

/** The frozen DESIGN.md §13.4 explanation for a `below_minimum` session. */
export const BELOW_MINIMUM_BODY =
  'Amounts below the minimum viable bucket remain in this deposit address and are not automatically vaulted. Top up the address and it will be vaulted automatically.';

type DepositTone = 'waiting' | 'info' | 'protected' | 'offline';

interface DepositStatusInfo {
  tone: DepositTone;
  chipLabel: string;
  responsibility: string;
  heading?: string;
  body: string;
}

function pausedSentence(reason: 'offline' | 'reorg' | 'stale' | 'gateway', tail: string): string {
  switch (reason) {
    case 'offline':
      return `Latch is offline. ${tail} Protection resumes when Latch reconnects.`;
    case 'reorg':
      return `Chain history changed — rechecking status. ${tail} Protection resumes after reconciliation.`;
    case 'stale':
      return `The chain view is not current. ${tail} Protection resumes once Latch is back in sync.`;
    default:
      return `The chain service is not available. ${tail} Protection resumes when Latch reconnects.`;
  }
}

/** Status-specific responsibility + language for the compact status card.
 * Responsibilities are the exact vocabulary: Your action / No action needed /
 * Paused (when offline or reorging) / Complete. State semantics are the frozen
 * Task 020 machine; only the presentation is replaced. */
export function depositStatusInfo(
  status: DepositSessionRow['status'],
  pausedReason: 'offline' | 'reorg' | 'stale' | 'gateway' | null,
): DepositStatusInfo {
  const inProgress =
    status === 'awaiting_payment' ||
    status === 'payment_detected' ||
    status === 'preparing_protection' ||
    status === 'sweep_broadcast' ||
    status === 'confirming_protection';
  const paused = inProgress && pausedReason !== null;

  switch (status) {
    case 'awaiting_payment':
      return {
        tone: paused ? 'offline' : 'waiting',
        chipLabel: 'Waiting for payment',
        responsibility: paused ? 'Paused' : 'Your action',
        heading: 'Waiting for a payment to this address',
        body: paused
          ? pausedSentence(pausedReason, 'This temporary ingress address stays live and keeps accepting payments.')
          : 'This is a temporary ingress address. Payments are temporarily controlled by this phone. Latch protects them while open and synchronized, or the next time it reconnects.',
      };
    case 'payment_detected':
      return {
        tone: paused ? 'offline' : 'waiting',
        chipLabel: 'Payment detected',
        responsibility: paused ? 'Paused' : 'No action needed',
        heading: 'Payment detected — not yet protected',
        body: paused
          ? pausedSentence(pausedReason, 'The detected payment waits for confirmation.')
          : 'Payment detected — waiting for confirmation. Not protected yet; still controlled by this phone key.',
      };
    case 'preparing_protection':
      return {
        tone: paused ? 'offline' : 'waiting',
        chipLabel: 'Preparing protection',
        responsibility: paused ? 'Paused' : 'No action needed',
        heading: 'Preparing protection for your funds',
        body: paused
          ? pausedSentence(pausedReason, 'Preparation is mid-flight.')
          : 'Preparing protection — planning buckets, signing the sweep, and checking the chain.',
      };
    case 'sweep_broadcast':
      return {
        tone: paused ? 'offline' : 'waiting',
        chipLabel: 'Sweep broadcast',
        responsibility: paused ? 'Paused' : 'No action needed',
        heading: 'Sweep broadcast — waiting for confirmation',
        body: paused
          ? pausedSentence(pausedReason, 'The broadcast sweep waits for confirmation.')
          : 'Sweep broadcast — waiting for confirmation.',
      };
    case 'confirming_protection':
      return {
        tone: paused ? 'offline' : 'waiting',
        chipLabel: 'Protecting',
        responsibility: paused ? 'Paused' : 'No action needed',
        heading: 'Confirming protection for your funds',
        body: paused
          ? pausedSentence(pausedReason, 'The sweep keeps confirming.')
          : 'Protecting — the sweep is confirming. These funds are not yet in Protected savings.',
      };
    case 'protected':
      return {
        tone: 'protected',
        chipLabel: 'Protected',
        responsibility: 'Complete',
        heading: 'This deposit is complete',
        body: 'This deposit is complete. Its savings are protected.',
      };
    case 'below_minimum':
      return {
        tone: 'info',
        chipLabel: 'Below minimum',
        responsibility: 'Your action',
        heading: 'Top up to continue',
        body: BELOW_MINIMUM_BODY,
      };
    case 'abandoned':
      return {
        tone: 'info',
        chipLabel: 'Abandoned',
        responsibility: 'Complete',
        heading: 'This deposit was abandoned',
        body: 'This deposit was abandoned. This address will not accept funding again and is never reissued.',
      };
  }
}

export function DepositSessionBody({
  session,
  onNavigateAway,
}: {
  session: DepositSessionRow;
  onNavigateAway?: () => void;
}) {
  const store = useAppStore();
  const [copied, setCopied] = useState(false);
  const [confirmAbandon, setConfirmAbandon] = useState(false);
  const [abandonError, setAbandonError] = useState<string | null>(null);
  const [watchError, setWatchError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [fundError, setFundError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const isRegtest = store.network === 'regtest';
  const gatewayRegtest = store.networkState.gatewayHealth === 'ok' && isRegtest;
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const open = session.status !== 'protected' && session.status !== 'abandoned';
  const detectedTotal = session.detectedInputs.reduce((acc, d) => acc + d.valueSat, 0);

  // Paused responsibility applies to in-progress states only while the chain
  // is unavailable (offline, reorging, stale, or a downed chain service).
  const inProgress =
    session.status === 'awaiting_payment' ||
    session.status === 'payment_detected' ||
    session.status === 'preparing_protection' ||
    session.status === 'sweep_broadcast' ||
    session.status === 'confirming_protection';
  const pausedReason: 'offline' | 'reorg' | 'stale' | 'gateway' | null = inProgress
    ? store.networkState.offline()
      ? 'offline'
      : store.networkState.anyVaultReorging
        ? 'reorg'
        : store.networkState.getFreshness() === 'stale'
          ? 'stale'
          : store.networkState.gatewayHealth !== 'ok'
            ? 'gateway'
            : null
    : null;

  const info = depositStatusInfo(session.status, pausedReason);
  const progress = depositProgress(session.status);

  // While the ingress watch is missing, the Retry watch registration action
  // below is what the user must do — it overrides the responsibility (even a
  // paused deposit) until the watch is registered.
  const watchMissing = open && session.ingressWatchId === null;
  const responsibility = watchMissing ? 'Your action' : info.responsibility;
  const activeStep = progress.findIndex((s) => s.state === 'active');

  const planShown = !!session.plan && session.plan.buckets.length > 0;
  const sweepShown =
    session.status === 'sweep_broadcast' ||
    session.status === 'confirming_protection' ||
    session.status === 'protected';
  const hasEvidence = planShown || sweepShown;

  // The address is the live destination only while it can still receive the
  // sweep: awaiting/detected/preparing (the sweep has not left) and
  // below_minimum (the same address stays open for the top-up). After a sweep
  // broadcast, or on a terminal session, there is no funding invitation.
  const showAddress =
    session.status === 'awaiting_payment' ||
    session.status === 'payment_detected' ||
    session.status === 'preparing_protection' ||
    session.status === 'below_minimum';

  async function copyAddress() {
    try {
      await navigator.clipboard.writeText(session.ingressAddress);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  async function fund() {
    setBusy('fund');
    setFundError(null);
    await store.fundAddress(session.ingressAddress, 200_000);
    setBusy(null);
  }

  async function mine() {
    setBusy('mine');
    await store.mineBlocks(1);
    setBusy(null);
  }

  async function retryWatch() {
    setBusy('watch');
    const result = await store.retryIngressWatch(session.sessionId);
    setWatchError(result.ok ? null : (result.error ?? 'watch registration failed'));
    setBusy(null);
  }

  async function abandon() {
    setBusy('abandon');
    const result = await store.abandonDepositSession(session.sessionId);
    setAbandonError(result.ok ? null : result.error);
    if (mountedRef.current && result.ok && onNavigateAway) onNavigateAway();
    setBusy(null);
  }

  return (
    <>
      {/* The compact route-scoped status card */}
      <section className={`deposit-status-card deposit-status-${info.tone}`} aria-label="Deposit status">
        <div className="deposit-status-head">
          <StatusChip tone={info.tone} icon={info.tone === 'protected' ? '✓' : info.tone === 'waiting' ? '◷' : info.tone === 'offline' ? '○' : 'i'}>
            {info.chipLabel}
          </StatusChip>
          <p className="deposit-responsibility">{responsibility}</p>
        </div>
        {info.heading ? <h2 className="deposit-status-heading">{info.heading}</h2> : null}
        <p
          className="deposit-status-body"
          data-testid={session.status === 'below_minimum' ? 'below-minimum' : undefined}
        >
          {info.body}
        </p>
        {session.status === 'protected' ? (
          <div className="deposit-status-actions">
            <Button variant="primary" onClick={() => navigate('/savings')}>
              View Savings
            </Button>
          </div>
        ) : null}
        {/* Compact "Step N of 6" for sighted users; the complete sequence is
            retained (visually hidden) for assistive technology. */}
        <div className="deposit-progress">
          {progress.length > 1 ? (
            <span className="deposit-step-count" aria-hidden="true">
              Step {activeStep + 1} of {progress.length}
            </span>
          ) : null}
          <ol className="deposit-step-sequence visually-hidden" aria-label="Deposit progress">
            {progress.map((s, i) => (
              <li
                key={`${i}-${s.label}`}
                className={`deposit-step deposit-step-${s.state}`}
                aria-current={s.state === 'active' ? 'step' : undefined}
              >
                <span className="deposit-step-dot" aria-hidden="true" />
                <span className="deposit-step-label">{s.label}</span>
              </li>
            ))}
          </ol>
        </div>
        <span className="visually-hidden" role="status" aria-live="polite">
          {`${info.chipLabel}. ${responsibility}.`}
        </span>
      </section>

      {/* Missing ingress-watch attention + retry, directly below the status */}
      {open && session.ingressWatchId === null ? (
        <section className="inset-panel deposit-watch-attention" aria-label="Payment watch">
          <h2>Payment watch</h2>
          <p className="field-hint">
            The payment watch could not be registered. The address is still valid; retry to
            register the watch.
          </p>
          {watchError ? (
            <p className="field-error" role="alert">
              {watchError}
            </p>
          ) : null}
          <Button variant="secondary" disabled={busy !== null} onClick={() => void retryWatch()}>
            {busy === 'watch' ? 'Retrying…' : 'Retry watch registration'}
          </Button>
        </section>
      ) : null}

      {/* The ingress address (only while it is still the destination) */}
      {showAddress ? (
        <section className="inset-panel">
          <h2>Send Savings to this address</h2>
          <p className="field-hint">
            Any amount can be sent here — it is automatically split into protected buckets once it
            is confirmed.
          </p>
          <p className="technical address-text" data-testid="ingress-address">
            {session.ingressAddress}
          </p>
          <button type="button" className="button button-secondary" onClick={() => void copyAddress()}>
            {copied ? 'Copied' : 'Copy address'}
          </button>
          <span className="visually-hidden" role="status" aria-live="polite">
            {copied ? 'Address copied to clipboard.' : ''}
          </span>
          {session.detectedInputs.length > 0 ? (
            <p className="field-hint" data-testid="detected-total">
              {session.detectedInputs.length} payment{session.detectedInputs.length === 1 ? '' : 's'} ·{' '}
              {fmtSats(detectedTotal)} sats detected
            </p>
          ) : (
            <p className="field-hint">This address is live; payments are detected automatically.</p>
          )}
        </section>
      ) : null}

      {/* Compact evidence after detection, with the full technical dump behind
          a native Technical details disclosure. Existing testids retained. */}
      {hasEvidence ? (
        <details className="inset-panel deposit-details" data-testid="deposit-details">
          <summary className="deposit-details-summary">Technical details</summary>
          <div className="deposit-details-body">
            {planShown ? (
              <div className="deposit-evidence">
                <h3>Planned buckets</h3>
                <p data-testid="bucket-plan">
                  {session.plan!.buckets.length} bucket{session.plan!.buckets.length === 1 ? '' : 's'} of{' '}
                  <strong>{fmtSats(session.plan!.buckets[0])} sats</strong>
                  {session.plan!.remainderSat > 0
                    ? ` · ${fmtSats(session.plan!.remainderSat)} sats change`
                    : ''}
                </p>
                {session.bucketVaultIds && session.bucketVaultIds.length > 0 ? (
                  <p className="field-hint" data-testid="bucket-vaults">
                    {session.bucketVaultIds.length} bucket vaults created
                  </p>
                ) : null}
              </div>
            ) : null}
            {sweepShown ? (
              <div className="deposit-evidence">
                <h3>Sweep</h3>
                <p className="technical" data-testid="sweep-txid">
                  {session.sweepTxid ?? '—'}
                </p>
                {session.sweepFeeSat !== null ? (
                  <p className="field-hint">Sweep fee: {fmtSats(session.sweepFeeSat)} sats</p>
                ) : null}
                {session.changeAddress ? (
                  <>
                    <p className="field-hint" data-testid="change-address">
                      Change output: {session.changeAddress}
                    </p>
                    {session.changeScriptPubKey ? (
                      <p className="technical" data-testid="change-script">
                        {session.changeScriptPubKey}
                      </p>
                    ) : null}
                  </>
                ) : (
                  <p className="field-hint">No change output.</p>
                )}
              </div>
            ) : null}
            <div className="deposit-evidence">
              <h3>Full technical details</h3>
              <dl className="deposit-dl technical">
                <div>
                  <dt>Session id</dt>
                  <dd>{session.sessionId}</dd>
                </div>
                <div>
                  <dt>Ingress index</dt>
                  <dd>{session.ingressIndex}</dd>
                </div>
                <div>
                  <dt>Birthday height</dt>
                  <dd>{session.birthdayHeight}</dd>
                </div>
                <div>
                  <dt>Ingress script</dt>
                  <dd>{session.ingressScriptPubKey}</dd>
                </div>
                {session.plan && session.plan.buckets.length > 0 ? (
                  <div>
                    <dt>Buckets</dt>
                    <dd>{session.plan.buckets.map(fmtSats).join(', ')} sats</dd>
                  </div>
                ) : null}
                {session.plan && session.plan.remainderSat > 0 ? (
                  <div>
                    <dt>Change remainder</dt>
                    <dd>{fmtSats(session.plan.remainderSat)} sats</dd>
                  </div>
                ) : null}
                {session.bucketVaultIds && session.bucketVaultIds.length > 0 ? (
                  <div>
                    <dt>Bucket vaults</dt>
                    <dd>{session.bucketVaultIds.join(', ')}</dd>
                  </div>
                ) : null}
                {session.changeIndex !== null ? (
                  <div>
                    <dt>Change index</dt>
                    <dd>{session.changeIndex}</dd>
                  </div>
                ) : null}
                {session.changeAddress ? (
                  <div>
                    <dt>Change address</dt>
                    <dd>{session.changeAddress}</dd>
                  </div>
                ) : null}
                {session.changeScriptPubKey ? (
                  <div>
                    <dt>Change script</dt>
                    <dd>{session.changeScriptPubKey}</dd>
                  </div>
                ) : null}
                {session.sweepFeeSat !== null ? (
                  <div>
                    <dt>Sweep fee</dt>
                    <dd>{fmtSats(session.sweepFeeSat)} sats</dd>
                  </div>
                ) : null}
                {session.sweepTxid ? (
                  <div>
                    <dt>Sweep txid</dt>
                    <dd>{session.sweepTxid}</dd>
                  </div>
                ) : null}
                {session.sweepUnsignedHex ? (
                  <div>
                    <dt>Unsigned sweep</dt>
                    <dd>{session.sweepUnsignedHex}</dd>
                  </div>
                ) : null}
                {session.sweepSignedHex ? (
                  <div>
                    <dt>Signed sweep</dt>
                    <dd>{session.sweepSignedHex}</dd>
                  </div>
                ) : null}
              </dl>
            </div>
          </div>
        </details>
      ) : null}

      {/* Durability warning — only while the deposit is nonterminal */}
      {open ? (
        <Notice
          variant="attention"
          heading="This device holds the only copy of this deposit's plan"
          body="Do not clear this browser's data while a deposit is being protected. Latch cannot yet export a recovery kit, so this device holds the only copy of each bucket's plan."
        />
      ) : null}

      {/* Regtest demo controls, collapsed and absent on Signet */}
      {gatewayRegtest && open ? (
        <details className="inset-panel demo-controls deposit-demo" aria-label="Regtest demo controls">
          <summary className="deposit-details-summary">Regtest demo controls</summary>
          <div className="deposit-details-body">
            <div className="demo-row">
              <Button
                variant="primary"
                disabled={!canBroadcast || busy !== null}
                onClick={() => void fund()}
              >
                {busy === 'fund' ? 'Funding…' : 'Fund from the Regtest faucet'}
              </Button>
              <Button variant="secondary" disabled={!canBroadcast || busy !== null} onClick={() => void mine()}>
                {busy === 'mine' ? 'Mining…' : 'Mine 1 block'}
              </Button>
            </div>
            {fundError ? (
              <p className="field-error" role="alert">
                {fundError}
              </p>
            ) : null}
          </div>
        </details>
      ) : null}

      {/* Abandon in collapsed Deposit options with local confirmation */}
      {open && session.detectedInputs.length === 0 ? (
        <details className="inset-panel deposit-options" aria-label="Deposit options">
          <summary className="deposit-details-summary">Deposit options</summary>
          <div className="deposit-details-body">
            <h3>Abandon this deposit</h3>
            <p className="field-hint">
              Abandoning discards this address. Its ingress index stays burned forever; it is never
              reissued.
            </p>
            {abandonError ? (
              <p className="field-error" role="alert">
                {abandonError}
              </p>
            ) : null}
            {confirmAbandon ? (
              <>
                <p className="field-hint">
                  Confirm locally before abandoning. This cannot be undone.
                </p>
                <div className="demo-row">
                  <Button variant="danger" disabled={busy !== null} onClick={() => void abandon()}>
                    {busy === 'abandon' ? 'Abandoning…' : 'Confirm abandon'}
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={busy !== null}
                    onClick={() => setConfirmAbandon(false)}
                  >
                    Keep this deposit
                  </Button>
                </div>
              </>
            ) : (
              <Button variant="danger" disabled={busy !== null} onClick={() => setConfirmAbandon(true)}>
                Abandon deposit
              </Button>
            )}
          </div>
        </details>
      ) : null}
    </>
  );
}

export function Deposit() {
  const store = useAppStore();
  useDocumentTitle('Receive to Savings');
  const [busy, setBusy] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);

  const open = store.depositSessions.find(
    (s) => s.status !== 'protected' && s.status !== 'abandoned',
  );

  // Session issuance requires `canSign` (unlocked + a fresh chain view + SSE
  // open + no reorging vault), exactly like Create vault's confirm button —
  // the button stays disabled until the first /v1/network poll makes the
  // chain view fresh, so a click can never fail with "cannot sign".
  const canSign = store.networkState.canSign(store.unlocked);

  async function start() {
    setBusy(true);
    setStartError(null);
    const result = await store.startDepositSession();
    if (!result.ok) {
      setStartError(result.error);
    }
    setBusy(false);
  }

  return (
    <AppShell title="Receive to Savings">
      <h1 tabIndex={-1}>Receive to Savings</h1>
      {open ? (
        <DepositSessionBody
          session={open}
          onNavigateAway={() => navigate('/savings')}
        />
      ) : (
        <section className="inset-panel">
          <h2>Receive to Savings</h2>
          <p className="field-hint">
            Get a fresh deposit address. Any amount sent to it is automatically split into
            protected Savings buckets once confirmed.
          </p>
          {startError ? (
            <p className="field-error" role="alert">
              {startError}
            </p>
          ) : null}
          <Button
            variant="primary"
            disabled={busy || !canSign}
            onClick={() => void start()}
          >
            {busy ? 'Preparing address…' : 'Receive to Savings'}
          </Button>
        </section>
      )}
      <Button variant="secondary" onClick={() => navigate('/savings')}>
        Back to Savings
      </Button>
    </AppShell>
  );
}
