// Send (`/send`, Task 025 — the five-screen flow's send form, review, and
// result). Destination address live-validated via Task 023's
// `address_to_script_pubkey` against the active network (mirroring Settings's
// external-address field exactly: disabled-until-valid, network-switch
// staleness), amount with a "Send max" toggle, a live fee estimate from a
// fresh plan (never cached), then a review/confirm screen matching the
// withdraw/cancel review information density, then the mandatory
// test-before-broadcast and a confirmation screen with the txid.
//
// An empty Spending balance renders a clear empty state with a Receive link
// instead of a dead form (the "never invite an action that cannot succeed"
// pattern).

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button } from '../components/ui/basics';
import { navigate } from '../router';
import { wasmPort } from '../wasm/port';
import { OVER_BALANCE_REFUSAL } from '../state/spending';
import type { SpendPlanJson } from '../wasm/types';

export function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

type Step = 'form' | 'review' | 'result';

export function Send() {
  const store = useAppStore();
  useDocumentTitle('Send');
  const [step, setStep] = useState<Step>('form');
  const [address, setAddress] = useState('');
  const [addressError, setAddressError] = useState<string | null>(null);
  const [addressValid, setAddressValid] = useState(false);
  const [addressValidating, setAddressValidating] = useState(false);
  const [destinationScriptPubKey, setDestinationScriptPubKey] = useState<string | null>(null);
  const addressRequestSeq = useRef(0);
  const [amountStr, setAmountStr] = useState('');
  const [sendMax, setSendMax] = useState(false);
  const [preview, setPreview] = useState<SpendPlanJson | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [broadcastError, setBroadcastError] = useState<string | null>(null);
  const [txid, setTxid] = useState<string | null>(null);
  const previewRequestSeq = useRef(0);

  const balance = store.spendingBalanceSat;
  const hasBalance = balance !== null && balance > 0;

  // Live-validate the destination against the CURRENT active network (the
  // same sequence-guarded pattern as Settings's external-address field).
  useEffect(() => {
    const seq = ++addressRequestSeq.current;
    const trimmed = address.trim();
    if (trimmed.length === 0) {
      setAddressError('Enter a destination address.');
      setAddressValid(false);
      setDestinationScriptPubKey(null);
      return;
    }
    setAddressValidating(true);
    setAddressValid(false);
    setDestinationScriptPubKey(null);
    const t = setTimeout(() => {
      void wasmPort
        .addressToScriptPubKey(JSON.stringify({ address: trimmed, network: store.network }))
        .then((res) => {
          if (seq !== addressRequestSeq.current) return;
          setAddressError(null);
          setAddressValid(true);
          setDestinationScriptPubKey(res.scriptPubKey);
        })
        .catch((err) => {
          if (seq !== addressRequestSeq.current) return;
          setAddressError(err instanceof Error ? err.message : String(err));
          setAddressValid(false);
          setDestinationScriptPubKey(null);
        })
        .finally(() => {
          if (seq === addressRequestSeq.current) setAddressValidating(false);
        });
    }, 120);
    return () => clearTimeout(t);
  }, [address, store.network]);

  const amountSat = sendMax ? null : Number(amountStr);

  // Live fee/plan preview (debounced): a fresh plan through `previewSend`
  // (whose fee comes from a fresh `GET /v1/fees` — never cached). The review
  // screen shows the SAME plan numbers.
  useEffect(() => {
    if (step !== 'form') return;
    if (!addressValid || !destinationScriptPubKey) {
      setPreview(null);
      setPreviewError(null);
      return;
    }
    if (!sendMax && (!amountStr.trim() || !Number.isSafeInteger(amountSat) || (amountSat ?? 0) <= 0)) {
      setPreview(null);
      setPreviewError(null);
      return;
    }
    const seq = ++previewRequestSeq.current;
    setPreviewing(true);
    setPreviewError(null);
    const t = setTimeout(() => {
      void store
        .previewSend({
          destinationScriptPubKey,
          amount: sendMax ? { type: 'sendMax' } : { type: 'exact', sat: amountSat! },
        })
        .then((r) => {
          if (seq !== previewRequestSeq.current) return;
          if (r.ok) {
            setPreview(r.result.plan);
            setPreviewError(null);
          } else {
            setPreview(null);
            setPreviewError(r.error);
          }
        })
        .finally(() => {
          if (seq === previewRequestSeq.current) setPreviewing(false);
        });
    }, 200);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [addressValid, destinationScriptPubKey, sendMax, amountStr, step, store]);

  function review() {
    if (!destinationScriptPubKey) return;
    if (!sendMax && (amountSat === null || amountSat <= 0)) return;
    setStep('review');
  }

  async function confirm() {
    if (!destinationScriptPubKey) return;
    setBusy(true);
    setBroadcastError(null);
    const r = await store.broadcastSend({
      destinationScriptPubKey,
      amount: sendMax ? { type: 'sendMax' } : { type: 'exact', sat: amountSat! },
    });
    setBusy(false);
    if (r.ok) {
      setTxid(r.txid);
      setStep('result');
    } else {
      setBroadcastError(r.error);
    }
  }

  // The frozen empty state: a zero/unknown Spending balance never invites a
  // send that cannot succeed. Only the FORM step is gated: once the user has
  // entered the flow (review/result), a transient zero balance (e.g. right
  // after a successful broadcast, when the change output is not yet confirmed
  // and the spent input is already marked) must not bounce them off the
  // confirmation/result screen.
  if (step === 'form' && !hasBalance) {
    return (
      <AppShell title="Send">
        <h1 tabIndex={-1}>Send</h1>
        <section className="inset-panel" data-testid="send-empty-state">
          <h2>No Spending balance yet</h2>
          <p className="field-hint">
            Send moves money out of your Spending balance. Receive to Spending first to add funds.
          </p>
          <Button variant="primary" onClick={() => navigate('/spending/receive')}>
            Receive to Spending
          </Button>
        </section>
        <Button variant="secondary" onClick={() => navigate('/')}>
          Back to Home
        </Button>
      </AppShell>
    );
  }

  if (step === 'review') {
    return (
      <AppShell title="Review send">
        <h1 tabIndex={-1}>Review send</h1>
        {preview ? (
          <section className="inset-panel" data-testid="send-review">
            <dl className="about-list">
              <div>
                <dt>Destination</dt>
                <dd className="technical">{address.trim()}</dd>
              </div>
              <div>
                <dt>Amount</dt>
                <dd data-testid="review-amount">
                  {sendMax ? 'Send max' : `${fmtSats(amountSat ?? 0)} sats`}
                </dd>
              </div>
              <div>
                <dt>Fee</dt>
                <dd data-testid="review-fee">{fmtSats(preview.feeSat)} sats</dd>
              </div>
              {preview.hasChangeOutput ? (
                <div>
                  <dt>Change back to your wallet</dt>
                  <dd data-testid="review-change">{fmtSats(preview.changeSat)} sats</dd>
                </div>
              ) : (
                <div>
                  <dt>Change</dt>
                  <dd>None (send max / dust folded into the fee)</dd>
                </div>
              )}
              <div>
                <dt>Selected inputs</dt>
                <dd data-testid="review-inputs">{preview.selectedInputs.length}</dd>
              </div>
            </dl>
            {broadcastError ? (
              <p className="field-error" role="alert">
                {broadcastError}
              </p>
            ) : null}
            <div className="demo-row">
              <Button variant="primary" disabled={busy} onClick={() => void confirm()}>
                {busy ? 'Sending…' : 'Confirm and send'}
              </Button>
              <Button variant="secondary" disabled={busy} onClick={() => setStep('form')}>
                Back
              </Button>
            </div>
          </section>
        ) : (
          <section className="inset-panel">
            <p className="field-error" role="alert">
              The plan is unavailable. Go back and re-enter the send details.
            </p>
            <Button variant="secondary" onClick={() => setStep('form')}>
              Back
            </Button>
          </section>
        )}
      </AppShell>
    );
  }

  if (step === 'result') {
    return (
      <AppShell title="Send complete">
        <h1 tabIndex={-1}>Send complete</h1>
        <section className="inset-panel" data-testid="send-result">
          <h2>Your send was broadcast</h2>
          <p className="field-hint">Transaction id</p>
          <p className="technical" data-testid="send-txid">
            {txid ?? '—'}
          </p>
          {preview ? (
            <p className="field-hint">
              {fmtSats(preview.destinationSat)} sats sent · {fmtSats(preview.feeSat)} sats fee
              {preview.hasChangeOutput ? ` · ${fmtSats(preview.changeSat)} sats change back` : ''}
            </p>
          ) : null}
          <Button variant="primary" onClick={() => navigate('/')}>
            Back to Home
          </Button>
        </section>
      </AppShell>
    );
  }

  const amountInvalid = !sendMax && (!amountStr.trim() || !Number.isSafeInteger(amountSat) || (amountSat ?? 0) <= 0);
  const reviewDisabled = !addressValid || addressValidating || amountInvalid || previewing || preview === null || previewError !== null;

  return (
    <AppShell title="Send">
      <h1 tabIndex={-1}>Send</h1>
      <p className="field-hint">
        Spending balance: <strong data-testid="spending-balance">{balance === null ? '—' : fmtSats(balance)} sats</strong>
      </p>

      <section className="inset-panel">
        <h2>Destination</h2>
        <label className="external-address-field">
          Destination address
          <input
            type="text"
            inputMode="text"
            autoComplete="off"
            spellCheck={false}
            value={address}
            placeholder={store.network === 'regtest' ? 'bcrt1…' : 'tb1…'}
            onChange={(e) => setAddress(e.target.value)}
          />
        </label>
        {addressError ? (
          <span className="field-error" role="alert">
            {addressError}
          </span>
        ) : addressValid ? (
          <span className="field-hint" data-testid="destination-valid">
            This address is valid on {store.network}.
          </span>
        ) : addressValidating ? (
          <span className="field-hint">Validating…</span>
        ) : null}
      </section>

      <section className="inset-panel">
        <h2>Amount</h2>
        <label>
          Amount (sats)
          <input
            type="text"
            inputMode="numeric"
            value={amountStr}
            disabled={sendMax}
            placeholder="e.g. 100000"
            onChange={(e) => setAmountStr(e.target.value)}
          />
        </label>
        <label className="radio-line">
          <input type="checkbox" checked={sendMax} onChange={(e) => setSendMax(e.target.checked)} />
          Send max (your entire Spending balance, no change)
        </label>
      </section>

      <section className="inset-panel">
        <h2>Fee estimate</h2>
        {preview ? (
          <p data-testid="fee-estimate">
            ≈ {fmtSats(preview.feeSat)} sats
            {preview.hasChangeOutput ? ` · ${fmtSats(preview.changeSat)} sats change back` : ''}
            {' '}· {preview.selectedInputs.length} input{preview.selectedInputs.length === 1 ? '' : 's'}
          </p>
        ) : previewError ? (
          <p className="field-error" role="alert">
            {previewError === OVER_BALANCE_REFUSAL
              ? OVER_BALANCE_REFUSAL
              : `Fee estimate unavailable: ${previewError}`}
          </p>
        ) : (
          <p className="field-hint">
            {previewing ? 'Estimating…' : 'Enter a destination and amount to estimate the fee.'}
          </p>
        )}
      </section>

      {previewError === OVER_BALANCE_REFUSAL ? (
        <p className="field-error" role="alert" data-testid="over-balance-refusal">
          {OVER_BALANCE_REFUSAL}
        </p>
      ) : null}

      <div className="demo-row">
        <Button variant="primary" disabled={reviewDisabled} onClick={() => void review()}>
          Review and confirm
        </Button>
        <Button variant="secondary" onClick={() => navigate('/')}>
          Back to Home
        </Button>
      </div>
    </AppShell>
  );
}
