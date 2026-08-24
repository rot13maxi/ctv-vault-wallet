// Settings (frozen IA). Primary wallet actions plus navigation to
// services/diagnostics/demo, the network selector, the persistent
// storage-eviction and recovery-kit Notices, and Settings → About with the
// real WASM-derived core version (criterion (e) moves here because the WASM
// payload must not load on Home).
//
// Task 016: the "Defaults for new savings" group (DESIGN.md §21.1) — delay
// defaults labeled demonstration settings, the immutability rule, and the
// safety-source choice. An out-of-range value is refused at this boundary with
// a field-level message and NOTHING is written.

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Notice, Button } from '../components/ui/basics';
import { FeeReserveGroup } from '../components/wallet/withdraw';
import { navigate } from '../router';
import { wasmPort } from '../wasm/port';
import type { TestNetwork } from '../network';

export function Settings() {
  const store = useAppStore();
  useDocumentTitle('Settings');
  const [draftDefaults, setDraftDefaults] = useState({
    defaultProtectedAmountSat: store.settings.defaultProtectedAmountSat,
    defaultCooling1DelayBlocks: store.settings.defaultCooling1DelayBlocks,
    defaultCooling2DelayBlocks: store.settings.defaultCooling2DelayBlocks,
    defaultSafetySource: store.settings.defaultSafetySource,
    defaultSafetyExternalAddress: store.settings.defaultSafetyExternalAddress ?? '',
  });
  const [defaultErrors, setDefaultErrors] = useState<Record<string, string>>({});
  const [defaultsSaved, setDefaultsSaved] = useState(false);
  // Task 023 — live external-safety-address validation. `externalValidated`
  // is true ONLY while the last completed validation for the CURRENT address
  // string + active network succeeded; a stale in-flight result is discarded
  // by the sequence guard, so a later keystroke can never enable save on an
  // older (now-unvalidated) address.
  const [externalAddressError, setExternalAddressError] = useState<string | null>(null);
  const [externalValidated, setExternalValidated] = useState(false);
  const [externalValidating, setExternalValidating] = useState(false);
  const externalRequestSeq = useRef(0);

  /** Live-validate an external address against the CURRENT active network
   * through the one Rust binding. Invalid, malformed, or network-mismatched
   * input is a typed rejection surfaced inline (never a raw panic string). */
  async function validateExternalAddress(address: string, network: TestNetwork): Promise<void> {
    const seq = ++externalRequestSeq.current;
    setExternalValidating(true);
    try {
      await wasmPort.addressToScriptPubKey(JSON.stringify({ address, network }));
      if (seq !== externalRequestSeq.current) return;
      setExternalAddressError(null);
      setExternalValidated(true);
    } catch (err) {
      if (seq !== externalRequestSeq.current) return;
      setExternalAddressError(err instanceof Error ? err.message : String(err));
      setExternalValidated(false);
    } finally {
      if (seq === externalRequestSeq.current) setExternalValidating(false);
    }
  }

  // Re-validate live on every keystroke and whenever the active network
  // changes (a saved external default is checked against the CURRENT network,
  // not the one it was saved under).
  useEffect(() => {
    if (draftDefaults.defaultSafetySource !== 'external') {
      setExternalAddressError(null);
      setExternalValidated(false);
      return;
    }
    const address = draftDefaults.defaultSafetyExternalAddress.trim();
    if (address.length === 0) {
      setExternalAddressError('Enter an external safety destination address.');
      setExternalValidated(false);
      return;
    }
    // Immediately invalidate any previous result: save must never trust a
    // stale validation for a changed address/network during the debounce+
    // validation window (an unresolvable external destination can never be
    // silently persisted).
    setExternalValidated(false);
    const t = setTimeout(() => void validateExternalAddress(address, store.network), 120);
    return () => clearTimeout(t);
  }, [draftDefaults.defaultSafetySource, draftDefaults.defaultSafetyExternalAddress, store.network]);

  async function selectNetwork(network: TestNetwork) {
    if (network === store.network) return;
    await store.switchNetwork(network);
  }

  async function saveDefaults() {
    setDefaultsSaved(false);
    const next = {
      ...store.settings,
      ...draftDefaults,
      defaultProtectedAmountSat: Number(draftDefaults.defaultProtectedAmountSat),
      defaultCooling1DelayBlocks: Number(draftDefaults.defaultCooling1DelayBlocks),
      defaultCooling2DelayBlocks: Number(draftDefaults.defaultCooling2DelayBlocks),
      // Only an `external` source persists an address; any other source
      // clears it (the stored string is never carried over between modes).
      defaultSafetyExternalAddress:
        draftDefaults.defaultSafetySource === 'external'
          ? draftDefaults.defaultSafetyExternalAddress.trim()
          : null,
    };
    const validation = await store.updateSettings(next);
    setDefaultErrors(validation.errors);
    setDefaultsSaved(validation.ok);
    if (validation.ok) {
      // Reflect the persisted values back into the local draft.
      setDraftDefaults({
        defaultProtectedAmountSat: store.settings.defaultProtectedAmountSat,
        defaultCooling1DelayBlocks: store.settings.defaultCooling1DelayBlocks,
        defaultCooling2DelayBlocks: store.settings.defaultCooling2DelayBlocks,
        defaultSafetySource: store.settings.defaultSafetySource,
        defaultSafetyExternalAddress: store.settings.defaultSafetyExternalAddress ?? '',
      });
    }
  }

  // Task 023: an unresolvable external destination can never be silently
  // persisted as a default — while the `external` source is selected, saving
  // is disabled until the address is live-validated against the active
  // network (and the validation is not in flight).
  const externalSaveDisabled =
    draftDefaults.defaultSafetySource === 'external' &&
    (externalValidating || !externalValidated || externalAddressError !== null);

  return (
    <AppShell title="Settings">
      <h1 tabIndex={-1}>Settings</h1>

      <section className="settings-group">
        <h2>Network</h2>
        <div className="network-selector" role="radiogroup" aria-label="Network">
          {(['regtest', 'signet'] as const).map((n) => (
            <label key={n} className="network-option">
              <input
                type="radio"
                name="network"
                value={n}
                checked={store.network === n}
                onChange={() => void selectNetwork(n)}
              />
              <span>{n === 'regtest' ? 'Regtest' : 'Signet'}</span>
            </label>
          ))}
        </div>
      </section>

      <section className="settings-group" aria-labelledby="defaults-heading">
        <h2 id="defaults-heading">Defaults for new savings</h2>
        {defaultsSaved ? <Notice variant="info" heading="Defaults saved" /> : null}
        <form
          className="settings-form"
          onSubmit={(e) => {
            e.preventDefault();
            void saveDefaults();
          }}
        >
          <label>
            Default amount (sats)
            <input
              type="number"
              min={1}
              value={draftDefaults.defaultProtectedAmountSat}
              onChange={(e) =>
                setDraftDefaults({ ...draftDefaults, defaultProtectedAmountSat: Number(e.target.value) })
              }
            />
            {defaultErrors.defaultProtectedAmountSat ? (
              <span className="field-error">{defaultErrors.defaultProtectedAmountSat}</span>
            ) : null}
          </label>
          <label>
            Cooling stage 1 delay (blocks)
            <input
              type="number"
              min={1}
              max={65535}
              value={draftDefaults.defaultCooling1DelayBlocks}
              onChange={(e) =>
                setDraftDefaults({ ...draftDefaults, defaultCooling1DelayBlocks: Number(e.target.value) })
              }
            />
            {defaultErrors.defaultCooling1DelayBlocks ? (
              <span className="field-error">{defaultErrors.defaultCooling1DelayBlocks}</span>
            ) : null}
          </label>
          <label>
            Cooling stage 2 delay (blocks)
            <input
              type="number"
              min={1}
              max={65535}
              value={draftDefaults.defaultCooling2DelayBlocks}
              onChange={(e) =>
                setDraftDefaults({ ...draftDefaults, defaultCooling2DelayBlocks: Number(e.target.value) })
              }
            />
            {defaultErrors.defaultCooling2DelayBlocks ? (
              <span className="field-error">{defaultErrors.defaultCooling2DelayBlocks}</span>
            ) : null}
          </label>
          <fieldset>
            <legend>Safety destination source</legend>
            <label className="radio-line">
              <input
                type="radio"
                name="safetySource"
                value="guardian_allocation"
                checked={draftDefaults.defaultSafetySource === 'guardian_allocation'}
                onChange={() => setDraftDefaults({ ...draftDefaults, defaultSafetySource: 'guardian_allocation' })}
              />
              Guardian-allocated
            </label>
            <label className="radio-line">
              <input
                type="radio"
                name="safetySource"
                value="wallet_derived"
                checked={draftDefaults.defaultSafetySource === 'wallet_derived'}
                onChange={() => setDraftDefaults({ ...draftDefaults, defaultSafetySource: 'wallet_derived' })}
              />
              Wallet-derived
            </label>
            {/* Task 023: the third safety-source option — an external address
            this wallet's seed does not control (a hardware wallet, a
            cold-storage multisig, an exchange withdrawal address, anything). */}
            <label className="radio-line">
              <input
                type="radio"
                name="safetySource"
                value="external"
                checked={draftDefaults.defaultSafetySource === 'external'}
                onChange={() => setDraftDefaults({ ...draftDefaults, defaultSafetySource: 'external' })}
              />
              External address
            </label>
            {draftDefaults.defaultSafetySource === 'external' ? (
              <label className="external-address-field">
                External safety destination address
                <input
                  type="text"
                  inputMode="text"
                  autoComplete="off"
                  spellCheck={false}
                  value={draftDefaults.defaultSafetyExternalAddress}
                  placeholder={store.network === 'regtest' ? 'bcrt1p…' : 'tb1p…'}
                  onChange={(e) =>
                    setDraftDefaults({ ...draftDefaults, defaultSafetyExternalAddress: e.target.value })
                  }
                  onBlur={() => {
                    const address = draftDefaults.defaultSafetyExternalAddress.trim();
                    if (address.length > 0) void validateExternalAddress(address, store.network);
                  }}
                />
                {externalAddressError ? (
                  <span className="field-error" role="alert">
                    {externalAddressError}
                  </span>
                ) : externalValidated ? (
                  <span className="field-hint">This address is valid on {store.network}.</span>
                ) : null}
              </label>
            ) : null}
            {defaultErrors.defaultSafetySource ? (
              <span className="field-error">{defaultErrors.defaultSafetySource}</span>
            ) : null}
          </fieldset>
          <p className="field-hint">Demonstration delays, not a secure recommendation.</p>
          <p className="field-hint">
            These apply to new savings only. Safety destination, guardian key, delays, and cancel
            authorities are fixed when each vault is created and can never be changed for a vault
            that already exists.
          </p>
          <Button type="submit" variant="primary" disabled={externalSaveDisabled}>
            Save defaults
          </Button>
        </form>
      </section>

      {/* Task 017: the Fee reserve group (no new settings route). */}
      <section className="settings-group" aria-labelledby="fee-reserve-heading">
        <h2 id="fee-reserve-heading">Fee reserve</h2>
        <FeeReserveGroup />
      </section>

      <nav className="settings-nav" aria-label="Settings">
        <button type="button" className="settings-link" onClick={() => navigate('/settings/services')}>
          Service endpoints and tokens →
        </button>
        <button type="button" className="settings-link" onClick={() => navigate('/settings/diagnostics')}>
          Diagnostics and manifest import →
        </button>
        <button type="button" className="settings-link" onClick={() => navigate('/settings/recovery')}>
          Recovery kit →
        </button>
        {store.network === 'regtest' ? (
          <button type="button" className="settings-link" onClick={() => navigate('/settings/demo')}>
            Regtest demo controls →
          </button>
        ) : null}
      </nav>

      <section className="settings-group" aria-labelledby="about-heading">
        <h2 id="about-heading">About</h2>
        <dl className="about-list">
          <div>
            <dt>Master fingerprint</dt>
            <dd data-testid="master-fingerprint">
              {store.unlocked && store.masterFingerprint ? store.masterFingerprint : '—'}
            </dd>
          </div>
          <div>
            <dt>Core version</dt>
            <dd data-testid="wasm-core-version">{store.coreVersion ?? 'loading…'}</dd>
          </div>
          <div>
            <dt>Capabilities</dt>
            <dd data-testid="wasm-capabilities">
              {store.versionCapabilities.join(', ')}
            </dd>
          </div>
        </dl>
      </section>

      {store.storagePersisted === false ? (
        <Notice
          variant="attention"
          heading="Your data may be evicted"
          body="This browser may clear Latch's data. Export a recovery kit to back it up."
        />
      ) : null}
    </AppShell>
  );
}
