// Unlock / import wallet / create a new wallet / restore from a recovery kit
// (frozen locked-screen model, extended by Tasks 018 and 024). A pasted
// mnemonic is validated through `wasmPort.deriveKeys`; a brand-new wallet is
// generated through `wasmPort.generateMnemonic` (Task 024 — the only randomness
// in the stack, the browser's Web Crypto CSPRNG, surfaced through the one new
// `vault-wasm` binding). Failed-unlock policy: after 10 consecutive failures
// an attention Notice appears and nothing else changes — no auto-wipe, no
// lockout, no exponential delay. After a successful unlock the attempted
// pre-lock path is restored (component state, never in the URL or storage).
// The prototype password/PIN envelope is explicitly not hardware-grade key
// protection (DESIGN.md §19.1) — surfaced here.
//
// Task 024: the "not yet set up" state gains a third entry point alongside
// "Import your wallet" and "Restore from a recovery kit" — "Create a new
// wallet", hosted as a sibling flow at the `Unlock()` top level (like
// `RestoreFlow`, never a route). Four frozen screens: Reveal (generate once,
// held in memory only), Confirm (3 randomly-chosen word positions, generic
// rejection), Password (identical to the import form), Submit (byte-identical
// `createWallet`/`unlock` body). Leaving mid-flow discards the generated
// mnemonic with no trace.
//
// Task 018: the "not yet set up" state gains a second entry point alongside
// "Import your wallet" — "Restore from a recovery kit", visible only when no
// database is currently open with existing data (the frozen scope decision).
// The restore flow: pick the kit file, read its unencrypted top-level fields,
// then prompt for the seed (full restore) or proceed watch-only-for-everything,
// then prompt for the kit's own password if the kit is encrypted, then run the
// frozen seven-step restore procedure rendered as a checklist.

import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { useAppStore } from '../hooks/useAppStore';
import { Button, Notice } from '../components/ui/basics';
import { navigate } from '../router';
import { useDocumentTitle } from '../hooks/useAppStore';
import type { KitEnvelopeInfo, RestoreStepEvent, RestoreSummary } from '../state/recovery';
import { wasmPort } from '../wasm/port';
import { confirmMismatch, displayWords, pickConfirmPositions } from './createNewWallet';

export function Unlock() {
  const store = useAppStore();
  useDocumentTitle('Unlock wallet');
  const unlocked = store.unlocked;
  const pending = store.pendingRouteAfterUnlock;
  // The restore flow is hosted here (see the note below); state lives at this
  // level so importing a seed (which flips store.hasEnvelope) cannot unmount
  // the flow.
  const [restoring, setRestoring] = useState(false);
  // Task 024: the create-new-wallet flow is entered as a sibling flow exactly
  // like the restore flow — local component state at the Unlock() top level,
  // never a new route.
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (unlocked) {
      // Restore the attempted path after a successful unlock (component
      // state, never in the URL or storage).
      store.pendingRouteAfterUnlock = null;
      navigate(pending && pending !== '/unlock' ? pending : '/');
    }
  }, [unlocked, pending, store]);

  if (unlocked) return null;
  if (restoring) {
    // The restore flow lives at the Unlock level, NOT inside the create/
    // unlock forms: importing a seed flips store.hasEnvelope, which would
    // otherwise switch the rendered form and unmount the flow mid-restore.
    return <RestoreFlow store={store} onBack={() => setRestoring(false)} />;
  }
  if (creating) {
    // The create-new-wallet flow also lives at the Unlock level: creating a
    // wallet flips store.hasEnvelope, which would otherwise switch the
    // rendered form and unmount the flow mid-creation.
    return <CreateNewWalletFlow store={store} onBack={() => setCreating(false)} />;
  }
  if (store.hasEnvelope) {
    return <UnlockForm store={store} onRestore={() => setRestoring(true)} />;
  }
  return <CreateWalletForm store={store} onRestore={() => setRestoring(true)} onCreate={() => setCreating(true)} />;
}

function UnlockForm({
  store,
  onRestore,
}: {
  store: ReturnType<typeof useAppStore>;
  onRestore: () => void;
}) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(0);

  async function submit() {
    setBusy(true);
    setError(null);
    const result = await store.unlock(password);
    setBusy(false);
    if (!result.ok) {
      setError('The password is incorrect');
      setFailed(result.failedAttempts ?? 0);
    }
  }

  return (
    <div className="unlock-screen">
      <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
      <h1 tabIndex={-1}>Unlock Latch</h1>
      <p className="unlock-subtitle">This prototype password/PIN envelope is not hardware-grade key protection.</p>

      {failed >= 10 ? (
        <Notice variant="attention" heading="10 failed attempts" body="The envelope is not locked or wiped; keep trying your password." />
      ) : null}

      <form
        className="unlock-form"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
          />
        </label>
        {error ? <p className="field-error" role="alert">{error}</p> : null}
        <Button type="submit" variant="primary" disabled={busy || !password}>
          {busy ? 'Unlocking…' : 'Unlock'}
        </Button>
      </form>

      {!store.hasVaultData ? (
        <div className="unlock-alt">
          <p className="field-hint">This device has no vault state yet.</p>
          <Button variant="secondary" onClick={onRestore}>
            Restore from a recovery kit
          </Button>
        </div>
      ) : null}
    </div>
  );
}

function CreateWalletForm({
  store,
  onRestore,
  onCreate,
}: {
  store: ReturnType<typeof useAppStore>;
  onRestore: () => void;
  onCreate: () => void;
}) {
  const [mnemonic, setMnemonic] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError(null);
    const words = mnemonic.trim().split(/\s+/).filter(Boolean);
    if (words.length < 12) {
      setError('Paste a BIP-39 mnemonic of at least 12 words.');
      setBusy(false);
      return;
    }
    if (password.length < 8) {
      setError('The password must be at least 8 characters.');
      setBusy(false);
      return;
    }
    if (password !== confirm) {
      setError('The passwords do not match.');
      setBusy(false);
      return;
    }
    const result = await store.createWallet({ mnemonic: words.join(' '), password });
    setBusy(false);
    if (!result.ok) {
      setError(result.error ?? 'Could not create the wallet.');
      return;
    }
    // Envelope created; now unlock with the same password.
    const unlock = await store.unlock(password);
    if (unlock.ok) navigate('/');
  }

  return (
    <div className="unlock-screen">
      <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
      <h1 tabIndex={-1}>Import your wallet</h1>
      <p className="unlock-subtitle">
        This prototype supports import only; mnemonic generation arrives with onboarding. Your
        mnemonic is encrypted in this browser; the envelope is not hardware-grade key protection.
      </p>

      <form
        className="unlock-form"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <label>
          Mnemonic (12+ words)
          <textarea
            rows={3}
            value={mnemonic}
            onChange={(e) => setMnemonic(e.target.value)}
            placeholder="paste your recovery phrase here"
          />
        </label>
        <label>
          Password (8+ characters)
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        <label>
          Confirm password
          <input
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        {error ? <p className="field-error" role="alert">{error}</p> : null}
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? 'Creating…' : 'Import and unlock'}
        </Button>
      </form>

      {!store.hasVaultData ? (
        <div className="unlock-alt">
          <p className="field-hint">Start fresh with a brand-new recovery phrase.</p>
          <Button variant="secondary" onClick={onCreate}>
            Create a new wallet
          </Button>
          <p className="field-hint">Restore this wallet from a recovery kit file instead.</p>
          <Button variant="secondary" onClick={onRestore}>
            Restore from a recovery kit
          </Button>
        </div>
      ) : null}
    </div>
  );
}

type CreatePhase = 'reveal' | 'confirm' | 'password';

/** Task 024 — the create-new-wallet flow, entered as a sibling flow from the
 * entry choice (mirroring `RestoreFlow`), never a route. Four frozen screens
 * in sequence:
 *
 *   1. **Reveal.** Calls `wasmPort.generateMnemonic` once (the only call),
 *      holding the result in component state ONLY — never written to
 *      IndexedDB, never logged, never included in an error message — and
 *      shows the frozen security copy with a single "I've written it down"
 *      continue action.
 *   2. **Confirm.** Three randomly-chosen distinct word positions
 *      (re-randomized per generation attempt) each rendered as a blank the
 *      user must fill in from memory; all three must match exactly
 *      (case-insensitive, trimmed). A wrong entry shows the generic inline
 *      error with no per-position hint.
 *   3. **Password.** The identical password/confirm-password form
 *      `CreateWalletForm` renders (8+ characters, confirm-match), with the
 *      same validation.
 *   4. **Submit.** Calls `store.createWallet({ mnemonic, password })` then
 *      `store.unlock(password)` then navigates to `/` — byte-identical to
 *      `CreateWalletForm`'s `submit()` body; the mnemonic is already known
 *      from step 1 instead of typed.
 *
 * Going back from any step returns to the entry choice; leaving mid-flow
 * discards the generated mnemonic from memory with no trace (no autosave, no
 * draft persistence). */
function CreateNewWalletFlow({
  store,
  onBack,
}: {
  store: ReturnType<typeof useAppStore>;
  onBack: () => void;
}) {
  const [phase, setPhase] = useState<CreatePhase>('reveal');
  const [mnemonic, setMnemonic] = useState<string | null>(null);
  const [words, setWords] = useState<string[]>([]);
  const [positions, setPositions] = useState<number[]>([]);
  const [answers, setAnswers] = useState<string[]>(['', '', '']);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const generated = useRef(false);

  // Step 1 — Reveal. Generate exactly once per flow entry; the result lives
  // only in this component's state (discarded on unmount with no trace).
  async function generate() {
    setBusy(true);
    setError(null);
    try {
      const result = await wasmPort.generateMnemonic();
      const ws = displayWords(result.mnemonic);
      if (ws.length !== 24) {
        setError('The generated phrase is not 24 words.');
        setBusy(false);
        return;
      }
      setMnemonic(result.mnemonic);
      setWords(ws);
      // The 3 confirm positions are drawn fresh per generation attempt.
      setPositions(pickConfirmPositions(24, 3));
      setBusy(false);
    } catch {
      // A generation failure is rendered as a plain retryable message —
      // never includes the mnemonic and never leaks the internal error string.
      setError('Could not generate a recovery phrase. Please try again.');
      setBusy(false);
    }
  }

  useEffect(() => {
    if (generated.current) return;
    generated.current = true;
    void generate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Step 4 — Submit. Byte-identical to `CreateWalletForm`'s existing
  // `submit()` body element-for-element; this flow adds a second SOURCE of
  // the `mnemonic` string, never a second envelope-creation code path.
  async function submitCreate() {
    setBusy(true);
    setError(null);
    const submitMnemonic = mnemonic ? mnemonic.trim().split(/\s+/).filter(Boolean) : [];
    if (submitMnemonic.length < 12) {
      setError('Paste a BIP-39 mnemonic of at least 12 words.');
      setBusy(false);
      return;
    }
    if (password.length < 8) {
      setError('The password must be at least 8 characters.');
      setBusy(false);
      return;
    }
    if (password !== confirm) {
      setError('The passwords do not match.');
      setBusy(false);
      return;
    }
    const result = await store.createWallet({ mnemonic: submitMnemonic.join(' '), password });
    setBusy(false);
    if (!result.ok) {
      setError(result.error ?? 'Could not create the wallet.');
      return;
    }
    // Envelope created; now unlock with the same password.
    const unlock = await store.unlock(password);
    if (unlock.ok) navigate('/');
  }

  // Step 2 — Confirm. Plain string comparison (case-insensitive, trimmed); a
  // wrong entry fails generically with no per-position hint.
  function submitConfirm() {
    if (!mnemonic) return;
    const mismatch = confirmMismatch(mnemonic, positions, answers);
    if (mismatch) {
      setError(mismatch);
      return;
    }
    setError(null);
    setPhase('password');
  }

  if (phase === 'reveal') {
    return (
      <div className="unlock-screen">
        <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
        <h1 tabIndex={-1}>Create a new wallet</h1>
        <p className="unlock-subtitle">
          This phrase is shown once and there is no cloud backup: anyone who has it can
          spend these funds. Write it down and store it somewhere safe.
        </p>
        {busy ? <p className="field-hint">Generating your recovery phrase…</p> : null}
        {!busy && words.length === 24 ? (
          <>
            <ol className="word-grid" style={wordGridStyle}>
              {words.map((w, i) => (
                <li key={i} className="word-grid-item" style={wordItemStyle} data-word-index={i + 1}>
                  <span className="word-grid-index" style={wordIndexStyle}>
                    {i + 1}
                  </span>
                  <span className="word-grid-word">{w}</span>
                </li>
              ))}
            </ol>
            <Button variant="primary" onClick={() => setPhase('confirm')}>
              I&apos;ve written it down
            </Button>
          </>
        ) : null}
        {error ? <p className="field-error" role="alert">{error}</p> : null}
        <div className="row-actions">
          <Button variant="secondary" onClick={onBack}>
            Back
          </Button>
          {error ? (
            <Button
              variant="primary"
              onClick={() => {
                // A fresh generation call (never re-displaying the abandoned
                // phrase).
                generated.current = true;
                setWords([]);
                setMnemonic(null);
                void generate();
              }}
            >
              Try again
            </Button>
          ) : null}
        </div>
      </div>
    );
  }

  if (phase === 'confirm') {
    return (
      <div className="unlock-screen">
        <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
        <h1 tabIndex={-1}>Confirm your recovery phrase</h1>
        <p className="unlock-subtitle">
          Fill in the 3 words below from memory (or from the copy you wrote down) to
          confirm you recorded this phrase.
        </p>
        <form
          className="unlock-form"
          onSubmit={(e) => {
            e.preventDefault();
            submitConfirm();
          }}
        >
          {positions.map((pos, i) => (
            <label key={pos}>
              Word {pos + 1}
              <input
                type="text"
                value={answers[i] ?? ''}
                onChange={(e) =>
                  setAnswers((prev) => {
                    const next = [...prev];
                    next[i] = e.target.value;
                    return next;
                  })
                }
                autoComplete="off"
                spellCheck={false}
                autoCapitalize="none"
              />
            </label>
          ))}
          {error ? <p className="field-error" role="alert">{error}</p> : null}
          <Button type="submit" variant="primary" disabled={busy}>
            Confirm
          </Button>
        </form>
        <Button variant="secondary" onClick={onBack}>
          Back
        </Button>
      </div>
    );
  }

  // phase === 'password'
  return (
    <div className="unlock-screen">
      <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
      <h1 tabIndex={-1}>Create a new wallet</h1>
      <p className="unlock-subtitle">
        Your recovery phrase is ready. Choose a password to encrypt this wallet in this
        browser.
      </p>
      <form
        className="unlock-form"
        onSubmit={(e) => {
          e.preventDefault();
          void submitCreate();
        }}
      >
        <label>
          Password (8+ characters)
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        <label>
          Confirm password
          <input
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
          />
        </label>
        {error ? <p className="field-error" role="alert">{error}</p> : null}
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? 'Creating…' : 'Create and unlock'}
        </Button>
      </form>
      <Button variant="secondary" onClick={onBack}>
        Back
      </Button>
    </div>
  );
}

/** The word grid for the reveal screen (inline styles so no existing stylesheet
 * file is touched). */
const wordGridStyle: CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'repeat(3, 1fr)',
  gap: '8px 12px',
  listStyle: 'none',
  margin: 0,
  padding: 0,
};
const wordItemStyle: CSSProperties = {
  display: 'flex',
  gap: 6,
  fontSize: 14,
};
const wordIndexStyle: CSSProperties = {
  color: 'var(--color-ink-muted)',
  minWidth: '1.4em',
  fontVariantNumeric: 'tabular-nums',
};

type RestorePhase =
  | 'pick'
  | 'kit-info'
  | 'seed'
  | 'seed-mismatch'
  | 'kit-password'
  | 'restoring'
  | 'done'
  | 'error';

const RESTORE_STEP_ORDER = [1, 2, 3, 4, 5, 6, 7];

/** The restore-from-kit flow (Task 018). */
function RestoreFlow({
  store,
  onBack,
}: {
  store: ReturnType<typeof useAppStore>;
  onBack: () => void;
}) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [phase, setPhase] = useState<RestorePhase>('pick');
  const [fileText, setFileText] = useState('');
  const [info, setInfo] = useState<KitEnvelopeInfo | null>(null);
  const [mnemonic, setMnemonic] = useState('');
  const [seedPassword, setSeedPassword] = useState('');
  const [seedConfirm, setSeedConfirm] = useState('');
  const [kitPassword, setKitPassword] = useState('');
  const [derivedFingerprint, setDerivedFingerprint] = useState('');
  const [hasSession, setHasSession] = useState(false);
  const [steps, setSteps] = useState<Record<number, { status: 'running' | 'done'; detail?: string }>>({});
  const [busy, setBusy] = useState(false);
  const [errorText, setErrorText] = useState('');
  const [summary, setSummary] = useState<RestoreSummary | null>(null);
  const restoringStarted = useRef(false);

  // Entering the `restoring` phase (the non-encrypted paths: "Import as
  // watch-only" / a matching seed) starts the procedure exactly once. The
  // encrypted path calls `runRestore` directly from the password form.
  useEffect(() => {
    if (phase === 'restoring' && !busy && fileText && !restoringStarted.current) {
      restoringStarted.current = true;
      void runRestore();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase]);

  async function onFile(file: File) {
    const text = await file.text();
    setFileText(text);
    try {
      const envelope = await store.readKitEnvelope(text);
      setInfo(envelope);
      setPhase('kit-info');
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
      setPhase('error');
    }
  }

  function proceedWatchOnly() {
    setHasSession(false);
    setPhase(info?.encrypted ? 'kit-password' : 'restoring');
  }

  async function submitSeed() {
    setBusy(true);
    setErrorText('');
    const words = mnemonic.trim().split(/\s+/).filter(Boolean);
    if (words.length < 12) {
      setErrorText('Paste a BIP-39 mnemonic of at least 12 words.');
      setBusy(false);
      return;
    }
    if (seedPassword.length < 8) {
      setErrorText('The password must be at least 8 characters.');
      setBusy(false);
      return;
    }
    if (seedPassword !== seedConfirm) {
      setErrorText('The passwords do not match.');
      setBusy(false);
      return;
    }
    const r = await store.importSeedForRestore({ mnemonic: words.join(' '), password: seedPassword });
    setBusy(false);
    if (!r.ok) {
      setErrorText(r.error ?? 'Could not import the seed.');
      return;
    }
    if (info && r.masterFingerprint !== info.masterFingerprint) {
      setDerivedFingerprint(r.masterFingerprint ?? '');
      setPhase('seed-mismatch');
      return;
    }
    setHasSession(true);
    setPhase(info?.encrypted ? 'kit-password' : 'restoring');
  }

  async function runRestore() {
    setBusy(true);
    setSteps({});
    setErrorText('');
    const result = await store.restoreFromKit(fileText, {
      kitPassword: kitPassword.length > 0 ? kitPassword : null,
      hasSession,
      onStep: (step: RestoreStepEvent) => {
        setSteps((prev) => ({ ...prev, [step.number]: { status: step.status, detail: step.detail } }));
      },
    });
    setBusy(false);
    if ('ok' in result) {
      const name = (result.error as Error)?.name ?? '';
      setErrorText(result.error instanceof Error ? result.error.message : String(result.error));
      // A wrong kit password stays on the password form so the user can retry
      // it; any other failure is a full error screen.
      if (name === 'KitBadPassword' && phase === 'kit-password') {
        return;
      }
      setPhase('error');
      return;
    }
    setSummary(result);
    setPhase('done');
  }

  function phaseInvalidKit() {
    return info !== null && info.network !== store.network;
  }

  if (phase === 'pick') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Restore from a recovery kit</h1>
        <p className="unlock-subtitle">
          Pick the recovery kit file you exported from this wallet. The file does not contain your
          recovery phrase — it restores this wallet&apos;s vaults and withdrawal state.
        </p>
        <input
          ref={fileRef}
          type="file"
          accept=".json,application/json"
          style={{ display: 'none' }}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void onFile(f);
            e.target.value = '';
          }}
        />
        <div className="row-actions">
          <Button variant="secondary" onClick={onBack}>
            Back
          </Button>
          <Button variant="primary" onClick={() => fileRef.current?.click()}>
            Choose a kit file
          </Button>
        </div>
      </div>
    );
  }

  if (phase === 'kit-info') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Restore from a recovery kit</h1>
        <dl className="policy-list">
          <div>
            <dt>Network</dt>
            <dd>{info?.network}</dd>
          </div>
          <div>
            <dt>Wallet</dt>
            <dd className="technical">{info?.masterFingerprint}</dd>
          </div>
          <div>
            <dt>Protected</dt>
            <dd>{info?.encrypted ? 'Password-protected' : 'Not password-protected'}</dd>
          </div>
        </dl>
        {phaseInvalidKit() ? (
          <>
            <Notice
              variant="danger"
              heading="This kit is for a different network"
              body={`This kit is for ${info?.network}, but this device is set up for ${store.network}.`}
            />
            <Button variant="secondary" onClick={onBack}>
              Back
            </Button>
          </>
        ) : (
          <>
            <p className="field-hint">
              To restore this wallet fully, enter its recovery phrase. Without it, everything is
              imported for inspection only and nothing can be signed.
            </p>
            <div className="row-actions">
              <Button variant="secondary" onClick={() => setPhase('seed')}>
                Enter recovery phrase
              </Button>
              <Button variant="primary" onClick={proceedWatchOnly}>
                Import as watch-only
              </Button>
            </div>
          </>
        )}
      </div>
    );
  }

  if (phase === 'seed') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Enter this wallet&apos;s recovery phrase</h1>
        <p className="unlock-subtitle">
          The kit is from wallet {info?.masterFingerprint}. This device&apos;s phrase must derive the
          same fingerprint to restore it fully.
        </p>
        <form
          className="unlock-form"
          onSubmit={(e) => {
            e.preventDefault();
            void submitSeed();
          }}
        >
          <label>
            Mnemonic (12+ words)
            <textarea
              rows={3}
              value={mnemonic}
              onChange={(e) => setMnemonic(e.target.value)}
              placeholder="paste your recovery phrase here"
            />
          </label>
          <label>
            Password (8+ characters)
            <input
              type="password"
              value={seedPassword}
              onChange={(e) => setSeedPassword(e.target.value)}
              autoComplete="new-password"
            />
          </label>
          <label>
            Confirm password
            <input
              type="password"
              value={seedConfirm}
              onChange={(e) => setSeedConfirm(e.target.value)}
              autoComplete="new-password"
            />
          </label>
          {errorText ? <p className="field-error" role="alert">{errorText}</p> : null}
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Checking…' : 'Continue'}
          </Button>
        </form>
        <Button variant="secondary" onClick={() => setPhase('kit-info')}>
          Back
        </Button>
      </div>
    );
  }

  if (phase === 'seed-mismatch') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Different wallet</h1>
        <Notice
          variant="danger"
          heading="This kit belongs to a different wallet"
          body={`This kit belongs to a different wallet (fingerprint ${info?.masterFingerprint}); this device's seed derives ${derivedFingerprint}.`}
        />
        <div className="row-actions">
          <Button variant="secondary" onClick={() => setPhase('seed')}>
            Enter a different phrase
          </Button>
          <Button variant="primary" onClick={proceedWatchOnly}>
            Import anyway, as watch-only
          </Button>
        </div>
      </div>
    );
  }

  if (phase === 'kit-password') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Enter the kit password</h1>
        <p className="unlock-subtitle">
          This kit is password-protected. The kit&apos;s password may differ from the wallet&apos;s
          own password.
        </p>
        <form
          className="unlock-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runRestore();
          }}
        >
          <label>
            Kit password
            <input
              type="password"
              value={kitPassword}
              onChange={(e) => setKitPassword(e.target.value)}
              autoFocus
            />
          </label>
          {errorText ? <p className="field-error" role="alert">{errorText}</p> : null}
          <Button type="submit" variant="primary" disabled={busy || !kitPassword}>
            {busy ? 'Restoring…' : 'Restore'}
          </Button>
        </form>
        <Button variant="secondary" onClick={() => setPhase('kit-info')}>
          Back
        </Button>
      </div>
    );
  }

  if (phase === 'restoring') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Restoring</h1>
        <ol className="restore-steps">
          {RESTORE_STEP_ORDER.map((n) => {
            const s = steps[n];
            return (
              <li key={n} className={`restore-step restore-step-${s?.status ?? 'pending'}`}>
                <span className="stage-marker" aria-hidden="true">
                  {s?.status === 'done' ? '✓' : s?.status === 'running' ? '◐' : n}
                </span>
                <span className="stage-label">{stepLabel(n)}</span>
                {s?.detail ? <span className="restore-step-detail">{s.detail}</span> : null}
              </li>
            );
          })}
        </ol>
        {busy ? <p className="field-hint">The import screen stays open until every vault is restored.</p> : null}
        {!busy ? (
          <Button variant="primary" onClick={() => void runRestore()}>
            Retry
          </Button>
        ) : null}
      </div>
    );
  }

  if (phase === 'done') {
    return (
      <div className="unlock-screen">
        <h1 tabIndex={-1}>Restored</h1>
        <Notice
          variant="info"
          heading="Recovery complete"
          body={`${summary?.restored.length ?? 0} vaults restored, ${summary?.watchOnly.length ?? 0} watch-only, ${summary?.skipped.length ?? 0} skipped.`}
        />
        {summary && summary.skipped.length > 0 ? (
          <p className="field-hint">
            {summary.skipped.map((s) => `${s.claimedVaultId.slice(0, 8)}…`).join(', ')} could not be
            verified and were skipped.
          </p>
        ) : null}
        <Button
          variant="primary"
          onClick={() => {
            store.finishRestore();
            navigate('/');
          }}
        >
          Continue
        </Button>
      </div>
    );
  }

  // phase === 'error'
  return (
    <div className="unlock-screen">
      <h1 tabIndex={-1}>Could not restore</h1>
      <Notice
        variant="danger"
        heading="The recovery kit could not be restored"
        body={errorText}
      />
      <div className="row-actions">
        <Button variant="secondary" onClick={onBack}>
          Back
        </Button>
        <Button variant="primary" onClick={() => setPhase('kit-info')}>
          Choose a different file
        </Button>
      </div>
    </div>
  );
}

function stepLabel(n: number): string {
  switch (n) {
    case 1: return 'Restore or create the phone seed';
    case 2: return 'Import the recovery kit';
    case 3: return 'Validate and recompile every manifest';
    case 4: return 'Report which manifests match the seed';
    case 5: return 'Query funding and descendant transactions';
    case 6: return 'Reduce observations to current states';
    case 7: return 'Recreate gateway and guardian watches';
    default: return `Step ${n}`;
  }
}
