// Recovery kit (`/settings/recovery`) — Task 018 frozen screen contract.
// Sections in document order: (1) What this exports (the frozen sentence plus
// a live count sourced from the same repositories the export itself reads);
// (2) password protection (toggle default on, reusing the seed envelope's
// MIN_PASSWORD_LENGTH = 8 rule), with the frozen plaintext warning as the
// blocking confirmation the Export action itself raises; (3) Export (real
// browser save flow, named `latch-recovery-kit-<network>-<YYYY-MM-DD>.json`,
// records `recovery_kit_exported`, updates the informational "Last exported"
// line); (4) Reset this device (two-step destructive flow with the explicit
// acknowledgment, one red confirm).
//
// Task 028: the "Recovery kit update needed" Notice -- a persistent,
// store-reactive, never-blocking indicator that fires when a manifest exists
// locally that was not present at the most recent export (DESIGN.md's own
// stated staleness trigger). Cleared by a full wipe along with the export
// history it is computed from.

import { useEffect, useRef, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice } from '../components/ui/basics';
import { navigate } from '../router';
import { manifestRepo } from '../db/manifestRepo';
import { draftRepo } from '../db/draftRepo';
import { metaRepo } from '../db/metaRepo';
import { MIN_PASSWORD_LENGTH } from '../keys/envelope';
import { computeRecoveryStaleness, type RecoveryStaleness } from '../state/recoveryStaleness';

/** The frozen plaintext-export warning (DESIGN.md §22.2, verbatim). */
const PLAINTEXT_WARNING_HEADING = 'This file is not encrypted';
const PLAINTEXT_WARNING_BODY =
  "Anyone who can read this file can see this wallet's vault addresses, balances, and planned destinations — but not its funds; recovering funds also needs the seed, which is never in this file. Only export without a password if you understand this risk.";
/** The frozen "What this exports" sentence. */
const WHAT_EXPORTS =
  "A recovery kit lets you rebuild this wallet's vaults on another device or after resetting this one. It does not include your recovery phrase — store the kit and your recovery phrase separately.";
/** The frozen reset acknowledgment (separately worded, never pre-checked). */
const RESET_ACK =
  'I understand this device holds vault and withdrawal state that has never been exported, and resetting will make it unrecoverable on this device.';

function todayStamp(d: Date): string {
  const y = d.getFullYear();
  const m = `${d.getMonth() + 1}`.padStart(2, '0');
  const day = `${d.getDate()}`.padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function formatDate(ms: number): string {
  return new Date(ms).toLocaleString();
}

export function SettingsRecovery() {
  const store = useAppStore();
  useDocumentTitle('Recovery kit');
  const [passwordOn, setPasswordOn] = useState(true);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exported, setExported] = useState(false);
  const [lastExport, setLastExport] = useState<string | null>(null);
  const [staleness, setStaleness] = useState<RecoveryStaleness>({ stale: false });
  const [vaultCount, setVaultCount] = useState(0);
  const [draftCount, setDraftCount] = useState(0);
  // Plaintext-export blocking confirmation (a modal gate, not a toast).
  const [plaintextConfirm, setPlaintextConfirm] = useState(false);
  // Reset flow: idle -> armed (two-step), the final confirm is the only red
  // control. Disabled until an export completed in this flow OR the explicit
  // acknowledgment is checked.
  const [resetStep, setResetStep] = useState<'idle' | 'armed'>('idle');
  const [exportedThisFlow, setExportedThisFlow] = useState(false);
  const [ack, setAck] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        // Live counts from the same repositories the export itself reads.
        const [manifests, drafts] = await Promise.all([
          manifestRepo.getAll(),
          draftRepo.getAll(),
        ]);
        if (cancelled) return;
        setVaultCount(manifests.length);
        setDraftCount(drafts.filter((d) => d.status !== 'promoted').length);
        const last = await metaRepo.getLastRecoveryExportUnixMs();
        if (cancelled) return;
        setLastExport(last === null ? null : formatDate(last));
        const exportedVaultIds = await metaRepo.getLastRecoveryExportVaultIds();
        if (!cancelled) {
          setStaleness(
            computeRecoveryStaleness(
              manifests.map((m) => m.vaultId),
              exportedVaultIds,
            ),
          );
        }
      } catch {
        // A stale background refresh racing an unmount/database-close (e.g.
        // in a test's own teardown) is not actionable; the effect's own
        // `cancelled` guard already best-effort avoids setting state after
        // unmount, this only prevents the database race from surfacing as
        // an unhandled rejection.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [store.version]);

  async function doExport(usePassword: boolean): Promise<boolean> {
    setBusy(true);
    setExportError(null);
    try {
      const doc = await store.exportRecoveryKit({
        password: usePassword ? password : null,
      });
      const filename = `latch-recovery-kit-${store.network}-${todayStamp(new Date())}.json`;
      const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      if (mounted.current) {
        setExported(true);
        setExportedThisFlow(true);
        setLastExport(formatDate(doc.exportedAtUnixMs));
        setStaleness({ stale: false });
      }
      return true;
    } catch (err) {
      if (mounted.current) setExportError(err instanceof Error ? err.message : String(err));
      return false;
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function onExport() {
    setExportError(null);
    setExported(false);
    if (passwordOn) {
      if ([...password].length < MIN_PASSWORD_LENGTH) {
        setExportError(`The password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
        return;
      }
      if (password !== confirm) {
        setExportError('The passwords do not match.');
        return;
      }
      await doExport(true);
      return;
    }
    // Plaintext export: the frozen warning is a blocking confirmation the
    // Export action raises, and the choice is not remembered (every export
    // re-asks). The confirmation holds the pending plaintext export.
    setPlaintextConfirm(true);
  }

  async function confirmPlaintext() {
    setPlaintextConfirm(false);
    await doExport(false);
  }

  async function onReset() {
    setResetBusy(true);
    setResetError(null);
    try {
      const r = await store.resetDevice();
      if (!r.ok) {
        if (mounted.current) setResetError(r.error ?? 'Reset failed.');
        setResetBusy(false);
        return;
      }
      // The store's reset locks the session (the onLock handler navigates to
      // /unlock); navigate explicitly for the same effect.
      navigate('/unlock');
    } catch (err) {
      if (mounted.current) setResetError(err instanceof Error ? err.message : String(err));
      setResetBusy(false);
    }
  }

  const resetEnabled = exportedThisFlow || ack;

  return (
    <AppShell title="Recovery kit">
      <h1 tabIndex={-1}>Recovery kit</h1>

      {/* 1. What this exports */}
      <section className="settings-group">
        <h2>What this exports</h2>
        <p>{WHAT_EXPORTS}</p>
        <p className="field-hint">
          {vaultCount} vaults, {draftCount} pending drafts
        </p>
        {exported ? (
          <Notice variant="info" heading="Recovery kit exported" body="Download the file and store it separately from your recovery phrase." />
        ) : null}
        {exportError ? <p className="field-error" role="alert">{exportError}</p> : null}
      </section>

      {/* 2. Password protection */}
      <section className="settings-group">
        <h2>Password protection</h2>
        <label className="toggle-line">
          <input
            type="checkbox"
            checked={passwordOn}
            onChange={(e) => setPasswordOn(e.target.checked)}
          />
          Protect this kit with a password
        </label>
        {passwordOn ? (
          <div className="settings-form">
            <label>
              Password (8+ characters)
              <input
                type="password"
                value={password}
                autoComplete="new-password"
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>
            <label>
              Confirm password
              <input
                type="password"
                value={confirm}
                autoComplete="new-password"
                onChange={(e) => setConfirm(e.target.value)}
              />
            </label>
          </div>
        ) : (
          <p className="field-hint">An unencrypted kit can be read by anyone who sees the file.</p>
        )}
      </section>

      {/* 3. Export */}
      <section className="settings-group">
        <h2>Export</h2>
        {lastExport ? <p className="field-hint">Last exported {lastExport}</p> : null}
        {staleness.stale ? (
          <Notice
            variant="attention"
            heading="Recovery kit update needed"
            body={
              staleness.reason === 'never_exported'
                ? 'Export your first recovery kit to be able to restore this wallet.'
                : `${staleness.newVaultIds.length} new vault${staleness.newVaultIds.length === 1 ? '' : 's'} since your last export.`
            }
          />
        ) : null}
        <Button variant="primary" onClick={() => void onExport()} disabled={busy}>
          {busy ? 'Preparing export…' : 'Export recovery kit'}
        </Button>
      </section>

      {/* 4. Reset this device */}
      <section className="settings-group">
        <h2>Reset this device</h2>
        <p className="field-hint">
          This cannot be undone. Make sure you have exported a recovery kit first.
        </p>
        {resetStep === 'idle' ? (
          <Button variant="secondary" onClick={() => setResetStep('armed')}>
            Reset this device
          </Button>
        ) : (
          <div className="settings-group">
            <label className="toggle-line">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
              {RESET_ACK}
            </label>
            {exportedThisFlow ? (
              <Notice variant="info" heading="Exported in this flow" body="A recovery kit was exported here before resetting." />
            ) : null}
            {resetError ? <p className="field-error" role="alert">{resetError}</p> : null}
            <div className="row-actions">
              <Button variant="secondary" onClick={() => setResetStep('idle')}>
                Back
              </Button>
              <Button
                variant="danger"
                onClick={() => void onReset()}
                disabled={!resetEnabled || resetBusy}
              >
                {resetBusy ? 'Resetting…' : 'Reset this device'}
              </Button>
            </div>
          </div>
        )}
      </section>

      {plaintextConfirm ? (
        <div className="blocking-screen" role="alertdialog" aria-modal="true">
          <div className="blocking-card">
            <h2>{PLAINTEXT_WARNING_HEADING}</h2>
            <p>{PLAINTEXT_WARNING_BODY}</p>
            <div className="row-actions">
              <Button variant="secondary" onClick={() => setPlaintextConfirm(false)}>
                Keep it encrypted
              </Button>
              <Button variant="danger" onClick={() => void confirmPlaintext()}>
                Export without password
              </Button>
            </div>
          </div>
        </div>
      ) : null}
    </AppShell>
  );
}
