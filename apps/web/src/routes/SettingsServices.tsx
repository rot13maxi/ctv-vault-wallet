// Settings → Services (frozen): the two base URLs and tokens, plus
// protectionDepth and autoLockMs. Both base URLs identical is refused BEFORE
// any request is issued; an `unauthorized` answer on one service shows a
// persistent notice naming which service rejected the token.

import { useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice } from '../components/ui/basics';

export function SettingsServices() {
  const store = useAppStore();
  useDocumentTitle('Service endpoints and tokens');
  const [draft, setDraft] = useState({
    gatewayBaseUrl: store.settings.gatewayBaseUrl,
    gatewayToken: store.settings.gatewayToken,
    guardianBaseUrl: store.settings.guardianBaseUrl,
    guardianToken: store.settings.guardianToken,
    protectionDepth: store.settings.protectionDepth,
    autoLockMs: store.settings.autoLockMs,
    defaultProtectedAmountSat: store.settings.defaultProtectedAmountSat,
    defaultCooling1DelayBlocks: store.settings.defaultCooling1DelayBlocks,
    defaultCooling2DelayBlocks: store.settings.defaultCooling2DelayBlocks,
    defaultSafetySource: store.settings.defaultSafetySource,
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saved, setSaved] = useState(false);

  async function save() {
    const validation = await store.updateSettings({
      ...draft,
      protectionDepth: Number(draft.protectionDepth),
      autoLockMs: Number(draft.autoLockMs),
    });
    setErrors(validation.errors);
    setSaved(validation.ok);
  }

  const identical = draft.gatewayBaseUrl === draft.guardianBaseUrl;

  return (
    <AppShell title="Services">
      <h1 tabIndex={-1}>Service endpoints and tokens</h1>

      {identical ? (
        <Notice
          variant="danger"
          heading="Both service URLs are identical"
          body="The chain service and the guardian must be different origins."
        />
      ) : null}
      {saved ? (
        <Notice variant="info" heading="Settings saved" />
      ) : null}

      <form
        className="settings-form"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <fieldset>
          <legend>Chain service (node gateway)</legend>
          <label>
            Base URL
            <input
              type="url"
              value={draft.gatewayBaseUrl}
              onChange={(e) => setDraft({ ...draft, gatewayBaseUrl: e.target.value })}
            />
            {errors.gatewayBaseUrl ? <span className="field-error">{errors.gatewayBaseUrl}</span> : null}
          </label>
          <label>
            Bearer token
            <input
              type="password"
              value={draft.gatewayToken}
              onChange={(e) => setDraft({ ...draft, gatewayToken: e.target.value })}
              autoComplete="off"
            />
          </label>
        </fieldset>

        <fieldset>
          <legend>Guardian</legend>
          <label>
            Base URL
            <input
              type="url"
              value={draft.guardianBaseUrl}
              onChange={(e) => setDraft({ ...draft, guardianBaseUrl: e.target.value })}
            />
            {errors.guardianBaseUrl ? <span className="field-error">{errors.guardianBaseUrl}</span> : null}
          </label>
          <label>
            Bearer token
            <input
              type="password"
              value={draft.guardianToken}
              onChange={(e) => setDraft({ ...draft, guardianToken: e.target.value })}
              autoComplete="off"
            />
          </label>
        </fieldset>

        <fieldset>
          <legend>Policy</legend>
          <label>
            Protection depth (blocks, 1..=100)
            <input
              type="number"
              min={1}
              max={100}
              value={draft.protectionDepth}
              onChange={(e) => setDraft({ ...draft, protectionDepth: Number(e.target.value) })}
            />
            {errors.protectionDepth ? <span className="field-error">{errors.protectionDepth}</span> : null}
          </label>
          <label>
            Auto-lock (ms, 60000..=3600000)
            <input
              type="number"
              min={60000}
              max={3600000}
              step={1000}
              value={draft.autoLockMs}
              onChange={(e) => setDraft({ ...draft, autoLockMs: Number(e.target.value) })}
            />
            {errors.autoLockMs ? <span className="field-error">{errors.autoLockMs}</span> : null}
          </label>
        </fieldset>

        <Button type="submit" variant="primary">
          Save settings
        </Button>
      </form>
    </AppShell>
  );
}
