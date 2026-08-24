// Create a vault (`/savings/new`, Task 016). One screen, no wizard URL steps,
// in the frozen document order: amount, plan, who can cancel, safety
// destination, what is fixed forever, then the confirm action gated on
// `canSign`. Every compiler or service refusal renders inline at the field or
// section that caused it, verbatim, with no retry loop. No value on this
// screen is computed in TypeScript — the derived keys, the guardian identity,
// and the Protected script/address all come from `derive_keys_at`, the
// guardian's provider, or the WASM graph output.

import { useEffect, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice, StatusChip } from '../components/ui/basics';
import { navigate } from '../router';
import { serviceIdFromKey } from '../crypto/receipt';
import { wasmPort } from '../wasm/port';

const AMOUNT_PRESETS = [100_000, 250_000, 1_000_000];

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function CreateVault() {
  const store = useAppStore();
  useDocumentTitle('Create a vault');
  const settings = store.settings;

  const [amount, setAmount] = useState<number>(settings.defaultProtectedAmountSat);
  const [amountText, setAmountText] = useState<string>(String(settings.defaultProtectedAmountSat));
  const [customAmount, setCustomAmount] = useState(false);
  const [cooling1, setCooling1] = useState<number>(settings.defaultCooling1DelayBlocks);
  const [cooling2, setCooling2] = useState<number>(settings.defaultCooling2DelayBlocks);
  const [error, setError] = useState<{ stage: string; error: string } | null>(null);
  const [creating, setCreating] = useState(false);

  // The guardian's published identity (informational; fetched lazily, never a
  // wallet action). Its cancel key is pinned at draft creation, not here.
  const [guardianIdentity, setGuardianIdentity] = useState<{
    serviceId: string;
    keyPrefix: string;
    loaded: boolean;
    error?: string;
  }>({ serviceId: '', keyPrefix: '', loaded: false });

  useEffect(() => {
    let cancelled = false;
    const guardian = store.guardianClient;
    if (!guardian) return;
    void (async () => {
      try {
        const provider = await guardian.getProvider();
        const serviceId = await serviceIdFromKey(provider.guardianXonlyPublicKey);
        if (!cancelled) {
          setGuardianIdentity({
            serviceId,
            keyPrefix: provider.guardianXonlyPublicKey.slice(0, 8),
            loaded: true,
          });
        }
      } catch (err) {
        if (!cancelled) {
          setGuardianIdentity({
            serviceId: '',
            keyPrefix: '',
            loaded: true,
            error: err instanceof Error ? err.message : 'guardian unreachable',
          });
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [store]);

  useEffect(() => {
    // Task 016 frozen laziness contract: opening `/savings/new` performs
    // EXACTLY ONE `ensure()` — this is the gateway to the WASM-heavy
    // vault-creation path, and it pre-instantiates the payload once (the
    // zero-`ensure()` routes remain Home/Savings/Activity/Learn/`/unlock`).
    void wasmPort.ensure();
    // Refresh the chain view so `canSign` recovers from a stale chain view in
    // a long-lived session (frozen freshness: fresh iff a successful
    // GET /v1/network within 60 s; the create confirm is gated on it). This is
    // a plain network query, not a WASM `ensure`, so the laziness contract
    // above is untouched.
    void store.refreshChainView();
  }, [store]);

  const canSign = store.networkState.canSign(store.unlocked);
  const freshness = store.networkState.getFreshness();

  function signDisabledReason(): string | null {
    if (!store.unlocked) return 'Unlock your wallet to create a vault.';
    if (store.networkState.offline())
      return 'You are offline. Creating a vault needs the chain service and the guardian.';
    if (freshness === 'stale' || freshness === 'unknown')
      return 'The chain view is stale. Creating a vault needs a fresh chain view.';
    if (store.networkState.gatewayHealth !== 'ok')
      return 'The chain service is not healthy.';
    if (store.networkState.guardianHealth !== 'ok') return 'The guardian is not healthy.';
    if (store.networkState.anyVaultReorging)
      return 'A vault is reorging. Creating a new vault is paused until it settles.';
    return null;
  }

  function applyAmount(value: number, preset: boolean) {
    setAmount(value);
    setAmountText(String(value));
    setCustomAmount(!preset);
  }

  function onAmountTextChange(text: string) {
    setAmountText(text);
    setCustomAmount(true);
    const n = Number(text);
    if (Number.isSafeInteger(n) && n >= 1) setAmount(n);
  }

  async function confirm() {
    setCreating(true);
    setError(null);
    const result = await store.createVaultDraft({
      amountSat: amount,
      cooling1DelayBlocks: cooling1,
      cooling2DelayBlocks: cooling2,
    });
    setCreating(false);
    if (result.ok) {
      navigate(`/savings/pending/${result.draftId}`);
    } else {
      setError({ stage: result.stage, error: result.error });
    }
  }

  const safetySource = settings.defaultSafetySource;
  // Task 023 three-way label: Guardian-allocated / Wallet-derived /
  // External (<address>). The displayed external address is the EXACT string
  // that was saved (never truncated or reformatted).
  const safetyLabel =
    safetySource === 'guardian_allocation'
      ? 'Guardian-allocated'
      : safetySource === 'external'
        ? `External (${settings.defaultSafetyExternalAddress ?? ''})`
        : 'Wallet-derived';
  const safetySentence =
    safetySource === 'wallet_derived'
      ? 'A cancellation sends these funds to an address this wallet controls.'
      : safetySource === 'external'
        ? 'A cancellation sends these funds to an external address this wallet does not control.'
        : 'A cancellation sends these funds to an address the guardian issued. This wallet does not control it.';

  const reason = signDisabledReason();
  const disabled = !canSign || creating;

  return (
    <AppShell title="Create a vault">
      <h1 tabIndex={-1}>Create a vault</h1>

      {error ? (
        <Notice
          variant="danger"
          heading="The vault could not be created"
          body={`${error.stage}: ${error.error}`}
        />
      ) : null}

      <form
        className="create-vault"
        onSubmit={(e) => {
          e.preventDefault();
          if (!disabled) void confirm();
        }}
      >
        {/* 1. Amount */}
        <section className="inset-panel">
          <h2>Amount</h2>
          <div className="amount-presets" role="group" aria-label="Amount presets">
            {AMOUNT_PRESETS.map((p) => (
              <button
                key={p}
                type="button"
                className={`preset-button ${!customAmount && amount === p ? 'preset-active' : ''}`}
                onClick={() => applyAmount(p, true)}
              >
                {fmtSats(p)}
              </button>
            ))}
          </div>
          <label>
            Custom amount (sats)
            <input
              type="number"
              min={1}
              inputMode="numeric"
              value={amountText}
              onChange={(e) => onAmountTextChange(e.target.value)}
            />
          </label>
          <p className="field-hint">
            The plan protects exactly {fmtSats(amount)} sats. A different amount cannot be
            protected by this vault's plan.
          </p>
        </section>

        {/* 2. The plan */}
        <section className="inset-panel">
          <h2>The plan</h2>
          <p>Two cooling stages, each a delay measured in blocks.</p>
          <div className="plan-delays">
            <label>
              Stage 1 delay (blocks)
              <input
                type="number"
                min={1}
                max={65535}
                value={cooling1}
                onChange={(e) => setCooling1(Math.max(1, Number(e.target.value) || 1))}
              />
            </label>
            <label>
              Stage 2 delay (blocks)
              <input
                type="number"
                min={1}
                max={65535}
                value={cooling2}
                onChange={(e) => setCooling2(Math.max(1, Number(e.target.value) || 1))}
              />
            </label>
          </div>
          <p className="field-hint">Each stage is a delay measured in blocks. Nothing can move faster than the plan.</p>
          <p className="field-hint">Demonstration delays, not a secure recommendation.</p>
          <p className="field-hint">
            Protected after {store.settings.protectionDepth} confirmation
            {store.settings.protectionDepth === 1 ? '' : 's'} (your protection depth setting).
          </p>
        </section>

        {/* 3. Who can cancel */}
        <section className="inset-panel">
          <h2>Who can cancel</h2>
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
                {guardianIdentity.loaded ? (
                  <span className="technical">
                    {guardianIdentity.serviceId} · key {guardianIdentity.keyPrefix}…
                  </span>
                ) : guardianIdentity.error ? (
                  <span className="field-error">{guardianIdentity.error}</span>
                ) : (
                  <span>Loading guardian identity…</span>
                )}
              </dd>
            </div>
          </dl>
          <p className="field-hint">Either can cancel independently while a withdrawal is cooling.</p>
        </section>

        {/* 4. Safety destination */}
        <section className="inset-panel">
          <h2>Safety destination</h2>
          <p>
            Source: {safetyLabel}
          </p>
          <p className="field-hint">This destination was fixed when this vault was created and cannot be changed.</p>
          <p className="field-hint">{safetySentence}</p>
        </section>

        {/* 5. What is fixed forever */}
        <section className="inset-panel">
          <h2>What is fixed forever</h2>
          <ul className="fixed-list">
            <li>The amount</li>
            <li>Both cooling-stage delays</li>
            <li>This phone's cancel key and the guardian's cancel key</li>
            <li>The safety destination</li>
            <li>The final spending destination</li>
          </ul>
          <p className="field-hint">
            These are committed by the transaction plan when the vault is created and can never be
            changed.
          </p>
        </section>

        <div className="create-actions">
          <Button type="submit" variant="primary" disabled={disabled}>
            {creating ? 'Creating…' : 'Create vault'}
          </Button>
          <Button variant="secondary" onClick={() => navigate('/savings')}>
            Cancel
          </Button>
        </div>
        {reason && !creating ? (
          <p className="field-error" role="alert">
            {reason}
          </p>
        ) : null}
      </form>
    </AppShell>
  );
}
