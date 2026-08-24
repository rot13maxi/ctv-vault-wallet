// Receive to Spending (`/spending/receive`, Task 025). Issues a fresh
// `SpendingReceive` (role 6) address and shows it (text + copy, matching the
// deposit address screen's presentation). Unlike Savings' ingress flow there
// is no sweep, no bucketization, no session state machine: a confirmed payment
// to this address IS Spending balance directly, the moment it confirms.
//
// The frozen address-reuse boundary: the SAME address is shown across visits
// until a payment to it confirms; after that, the next visit issues a fresh
// one.

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button } from '../components/ui/basics';
import { navigate } from '../router';
import type { SpendingReceiptRow } from '../db/types';

export function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function SpendingReceiveBody({
  receipt,
}: {
  receipt: SpendingReceiptRow;
}) {
  const store = useAppStore();
  const [copied, setCopied] = useState(false);
  const [watchError, setWatchError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [fundError, setFundError] = useState<string | null>(null);

  const isRegtest = store.network === 'regtest';
  const gatewayRegtest = store.networkState.gatewayHealth === 'ok' && isRegtest;
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const receivedTotal = receipt.receivedInputs.reduce((acc, d) => acc + d.valueSat, 0);

  async function copyAddress() {
    try {
      await navigator.clipboard.writeText(receipt.address);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  async function fund() {
    setBusy('fund');
    setFundError(null);
    await store.fundAddress(receipt.address, 200_000);
    setBusy(null);
  }

  async function mine() {
    setBusy('mine');
    await store.mineBlocks(1);
    setBusy(null);
  }

  async function retryWatch() {
    setBusy('watch');
    const result = await store.retrySpendingReceiveWatch(receipt.receiptId);
    setWatchError(result.ok ? null : (result.error ?? 'watch registration failed'));
    setBusy(null);
  }

  return (
    <>
      <section className="inset-panel">
        <h2>Send to this address</h2>
        <p className="field-hint">
          A confirmed payment to this address lands in your Spending balance and can be sent
          anywhere later.
        </p>
        <p className="technical address-text" data-testid="spending-receive-address">
          {receipt.address}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void copyAddress()}>
          {copied ? 'Copied' : 'Copy address'}
        </button>
        {receivedTotal > 0 ? (
          <p className="field-hint" data-testid="spending-received-total">
            {receipt.receivedInputs.length} payment{receipt.receivedInputs.length === 1 ? '' : 's'} ·{' '}
            {fmtSats(receivedTotal)} sats received
          </p>
        ) : (
          <p className="field-hint">This address is live; payments are detected automatically.</p>
        )}
      </section>

      {gatewayRegtest ? (
        <section className="inset-panel demo-controls" aria-label="Regtest demo controls">
          <h2>Regtest demo controls</h2>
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
        </section>
      ) : null}

      {receipt.watchId === null ? (
        <section className="inset-panel">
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
            Retry watch registration
          </Button>
        </section>
      ) : null}

      <Button variant="secondary" onClick={() => navigate('/receive')}>
        Back to Receive
      </Button>
    </>
  );
}

export function SpendingReceive() {
  const store = useAppStore();
  useDocumentTitle('Receive to Spending');
  const [busy, setBusy] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const issuedRef = useRef(false);

  const canSign = store.networkState.canSign(store.unlocked);
  // The current (latest) issued receipt for the network, if any.
  const current = store.spendingReceipts
    .filter((r) => r.network === store.network)
    .sort((a, b) => a.createdAtUnixMs - b.createdAtUnixMs)
    .at(-1);

  // Issue the address once on mount (idempotent: the frozen reuse rule returns
  // the same unused address on every visit; a fresh index is burned only after
  // a payment confirms).
  useEffect(() => {
    if (issuedRef.current) return;
    issuedRef.current = true;
    void (async () => {
      const result = await store.issueSpendingReceive();
      if (!result.ok) setStartError(result.error);
      setBusy(false);
    })();
  }, [store]);

  return (
    <AppShell title="Receive to Spending">
      <h1 tabIndex={-1}>Receive to Spending</h1>
      {current ? (
        <SpendingReceiveBody receipt={current} />
      ) : (
        <section className="inset-panel">
          <h2>Receive to Spending</h2>
          <p className="field-hint">
            Get a normal P2TR address. Any confirmed payment to it is Spending balance directly.
          </p>
          {startError ? (
            <p className="field-error" role="alert">
              {startError}
            </p>
          ) : null}
          <Button
            variant="primary"
            disabled={busy || !canSign}
            onClick={() => {
              setBusy(true);
              void store.issueSpendingReceive().then((r) => {
                if (!r.ok) setStartError(r.error);
                setBusy(false);
              });
            }}
          >
            {busy ? 'Preparing address…' : 'Receive to Spending'}
          </Button>
        </section>
      )}
    </AppShell>
  );
}
