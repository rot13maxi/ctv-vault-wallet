// Settings → Diagnostics (frozen): in-app state, the manifest importer, and
// the activity/violation log. No diagnostics bundle download (DESIGN.md §25).

import { useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice } from '../components/ui/basics';

export function SettingsDiagnostics() {
  const store = useAppStore();
  useDocumentTitle('Diagnostics');
  const [manifestText, setManifestText] = useState('');
  const [importResult, setImportResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function importManifest() {
    setBusy(true);
    const result = await store.importManifest(manifestText);
    if (result.ok) {
      setImportResult({ ok: true, message: 'Manifest verified and imported.' });
    } else {
      setImportResult({
        ok: false,
        message: result.stage
          ? `${result.stage}: ${result.detail ?? ''}`
          : (result.detail ?? result.error ?? 'rejected'),
      });
    }
    setBusy(false);
  }

  return (
    <AppShell title="Diagnostics">
      <h1 tabIndex={-1}>Diagnostics</h1>

      <section className="settings-group">
        <h2>Import a manifest</h2>
        <p>
          Paste a Task 010 manifest JSON document. It is verified through the shared core (WASM)
          before anything is written to storage.
        </p>
        <textarea
          className="manifest-input"
          rows={6}
          value={manifestText}
          onChange={(e) => setManifestText(e.target.value)}
          placeholder='{"schema":"latch.vault.manifest", ...}'
        />
        <Button type="button" variant="primary" onClick={() => void importManifest()} disabled={busy || !manifestText.trim()}>
          {busy ? 'Verifying…' : 'Import and verify'}
        </Button>
        {importResult ? (
          <Notice variant={importResult.ok ? 'info' : 'danger'} heading={importResult.ok ? 'Imported' : 'Rejected'} body={importResult.message} />
        ) : null}
      </section>

      <section className="settings-group">
        <h2>In-app state</h2>
        <dl className="about-list">
          <div>
            <dt>Network</dt>
            <dd>{store.network}</dd>
          </div>
          <div>
            <dt>Gateway health</dt>
            <dd>{store.networkState.gatewayHealth}</dd>
          </div>
          <div>
            <dt>Guardian health</dt>
            <dd>{store.networkState.guardianHealth}</dd>
          </div>
          <div>
            <dt>Chain freshness</dt>
            <dd>{store.networkState.getFreshness()}</dd>
          </div>
          <div>
            <dt>Vaults</dt>
            <dd>{store.vaults.length}</dd>
          </div>
        </dl>
      </section>

      <section className="settings-group">
        <h2>Activity log</h2>
        {store.activityRows.length === 0 ? (
          <p>No activity yet.</p>
        ) : (
          <ul className="activity-list">
            {store.activityRows.slice(0, 50).map((row) => (
              <li key={row.seq} className="activity-row">
                <span className="activity-kind">{row.kind}</span>
                <span className="technical">{row.requestId ?? ''}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </AppShell>
  );
}
