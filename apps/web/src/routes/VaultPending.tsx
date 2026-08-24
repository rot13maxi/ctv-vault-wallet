// Vault being funded (`/savings/pending/:draftId`, Task 016). A `:draftId`
// that does not match `^[0-9a-f]{64}$` renders not-found and never reaches a
// repository call. A well-formed but unknown `draftId` renders the
// "unknown draft" empty state. A `draftId` that names a PROMOTED draft
// redirects to `/savings/<its vaultId>` once, with `history.replaceState` (not
// `pushState`), so Back does not bounce the user into a dead pending screen.
//
// Screen order: the state ladder, the exact amount, the Protected address
// (technical family, copy action, textual fallback — no QR), the Regtest
// faucet/mine demo controls (visually separated, absent on Signet), the safety
// destination summary, the durability Notice, the funding-watch Retry action,
// and the Abandon action.

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useRoute, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice } from '../components/ui/basics';
import { navigate, replacePath, DRAFT_ID_RE } from '../router';
import { draftErrorFromString } from '../state/drafts';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function VaultPending() {
  const store = useAppStore();
  const route = useRoute();
  const draftId = route.params.draftId ?? '';
  useDocumentTitle('Vault being funded');

  const [copied, setCopied] = useState(false);
  const [abandonError, setAbandonError] = useState<string | null>(null);
  const [watchError, setWatchError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  // A live ref that flips false on unmount. The faucet-fund and abandon
  // handlers await a long repository/chain operation and then navigate
  // (replacePath/navigate). If the user has already left this screen before
  // that promise resolves (e.g. the promotion redirect fires first), the
  // continuation must NOT navigate: replacePath would rip the CURRENT screen
  // (e.g. Settings) out from under an in-flight interaction. Guard both
  // navigations on the mounted flag so a late resolution is a no-op.
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  if (!DRAFT_ID_RE.test(draftId)) {
    return (
      <AppShell title="Vault being funded">
        <h1 tabIndex={-1}>Vault being funded</h1>
        <p className="empty-state">This draft address is not well formed.</p>
      </AppShell>
    );
  }

  const draft = store.drafts.find((d) => d.draftId === draftId) ?? null;

  // A promoted draft redirects to its vault once, with replaceState.
  useEffect(() => {
    if (draft && draft.status === 'promoted' && draft.vaultId) {
      replacePath(`/savings/${draft.vaultId}`);
    }
  }, [draft]);

  if (!draft) {
    return (
      <AppShell title="Vault being funded">
        <h1 tabIndex={-1}>Vault being funded</h1>
        <p className="empty-state">This draft is not in this wallet.</p>
        <button type="button" className="button button-secondary" onClick={() => navigate('/savings')}>
          Back to Savings
        </button>
      </AppShell>
    );
  }

  // A promoted draft renders its vault through the detail screen (the redirect
  // above fires in an effect); meanwhile show a loading placeholder.
  if (draft.status === 'promoted') {
    return (
      <AppShell title="Vault being funded">
        <h1 tabIndex={-1}>Vault being funded</h1>
        <p>Opening the vault…</p>
      </AppShell>
    );
  }

  // `draft` is now known non-null and non-promoted; alias it so the closures
  // below see the narrowed type.
  const current = draft;

  const isRegtest = store.network === 'regtest';
  const gatewayRegtest =
    store.networkState.gatewayHealth === 'ok' && isRegtest;
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  const funded = current.status === 'funded';

  const ladderSteps = [
    { label: 'Waiting for payment', state: !funded ? 'active' : 'done' },
    { label: 'Payment confirmed', state: funded ? 'active' : 'todo' },
    { label: 'Protecting', state: 'todo' },
    { label: 'Protected', state: 'todo' },
  ];

  const lastError = draftErrorFromString(current.lastError);
  const safetySentence =
    current.safetySource === 'wallet_derived'
      ? 'A cancellation sends these funds to an address this wallet controls.'
      : 'A cancellation sends these funds to an address the guardian issued. This wallet does not control it.';

  function broadcastDisabledReason(): string | null {
    if (!store.unlocked) return 'Unlock your wallet first.';
    if (store.networkState.offline()) return 'You are offline.';
    if (store.networkState.getFreshness() === 'stale') return 'The chain view is stale.';
    if (store.networkState.gatewayHealth !== 'ok') return 'The chain service is not healthy.';
    if (store.networkState.anyVaultReorging) return 'A vault is reorging.';
    return null;
  }
  const broadcastReason = broadcastDisabledReason();

  async function copyAddress() {
    try {
      await navigator.clipboard.writeText(current.protectedAddress);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  async function fund() {
    setBusy('fund');
    setAbandonError(null);
    const result = await store.fundFromFaucet(current.draftId);
    if (mountedRef.current && result.ok && result.vaultId) {
      replacePath(`/savings/${result.vaultId}`);
    }
    setBusy(null);
  }

  async function mine() {
    setBusy('mine');
    await store.mineBlocks(1);
    setBusy(null);
  }

  async function retryWatch() {
    setBusy('watch');
    const result = await store.retryFundingWatch(current.draftId);
    setWatchError(result.ok ? null : (result.error ?? 'watch registration failed'));
    setBusy(null);
  }

  async function abandon() {
    setBusy('abandon');
    const result = await store.abandonDraft(current.draftId);
    setAbandonError(result.ok ? null : result.error);
    if (mountedRef.current && result.ok) navigate('/savings');
    setBusy(null);
  }

  return (
    <AppShell title="Vault being funded">
      <h1 tabIndex={-1}>{current.label}</h1>

      {lastError ? (
        <Notice variant="danger" heading="This draft needs attention" body={lastError.message} />
      ) : null}

      {/* The state ladder */}
      <ol className="state-ladder" aria-label="Funding progress">
        {ladderSteps.map((s, i) => (
          <li key={s.label} className={`ladder-step ladder-${s.state}`}>
            <span className="ladder-marker" aria-hidden="true">
              {s.state === 'done' ? '✓' : i + 1}
            </span>
            <span className="ladder-label">{s.label}</span>
          </li>
        ))}
      </ol>

      {/* Exact amount */}
      <section className="inset-panel">
        <h2>Fund this vault</h2>
        <p>
          Send exactly <strong>{fmtSats(current.protectedAmountSat)} sats</strong>.
        </p>
        <p className="field-hint">
          Send exactly {fmtSats(current.protectedAmountSat)} sats. A different amount cannot be
          protected by this vault's plan, and the funds would have to be recovered another way.
        </p>
        <p className="technical address-text" data-testid="protected-address">
          {current.protectedAddress}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void copyAddress()}>
          {copied ? 'Copied' : 'Copy address'}
        </button>
        <p className="field-hint">
          An external payment is visible only once it confirms; this screen shows
          "Waiting for payment" until then.
        </p>
      </section>

      {/* Regtest demo controls */}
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
          <p className="field-hint">
            If this wallet has no confirmed fee reserve, faucet funding also creates a separate
            fee-reserve payment. It does not reduce this vault&apos;s protected amount.
          </p>
          {!canBroadcast && broadcastReason ? (
            <p className="field-error" role="alert">
              {broadcastReason}
            </p>
          ) : null}
        </section>
      ) : null}

      {/* Safety destination summary */}
      <section className="inset-panel safety-destination">
        <h2>Safety destination</h2>
        <p>
          Source: {current.safetySource === 'guardian_allocation' ? 'Guardian-allocated' : 'Wallet-derived'}
        </p>
        {current.safetyAddress ? <p className="technical">{current.safetyAddress}</p> : <p className="technical">—</p>}
        <p className="field-hint">
          This destination was fixed when this vault was created and cannot be changed.
        </p>
        <p className="field-hint">{safetySentence}</p>
      </section>

      {/* Durability warning */}
      <Notice
        variant="attention"
        heading="This device holds the only copy of this vault's plan"
        body="Do not clear this browser's data while a vault is being funded. Latch cannot yet export a recovery kit, so this device holds the only copy of this vault's plan."
      />

      {/* Funding-watch retry */}
      {current.fundingWatchId === null ? (
        <section className="inset-panel">
          <h2>Funding watch</h2>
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

      {/* Abandon */}
      <section className="inset-panel">
        <h2>Abandon this draft</h2>
        <p className="field-hint">
          Abandoning discards this plan. Its Protected address stays live forever; any later
          payment to it would be stuck.
        </p>
        {abandonError ? (
          <p className="field-error" role="alert">
            {abandonError}
          </p>
        ) : null}
        <Button variant="danger" disabled={busy !== null} onClick={() => void abandon()}>
          Abandon draft
        </Button>
      </section>
    </AppShell>
  );
}
