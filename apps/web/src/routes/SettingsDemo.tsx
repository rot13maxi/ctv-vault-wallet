// Settings → Demo (Regtest only, frozen scope): Mine 1 block, Mine 6 blocks,
// and Fund an address. Each renders its exact response in the technical type
// family and writes a demo_mined / demo_faucet activity row. The route
// redirects to /settings on Signet (defense against a typed URL; the nav
// entry is not rendered there).

import { useEffect, useState } from 'react';
import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, Notice } from '../components/ui/basics';
import { navigate } from '../router';

export function SettingsDemo() {
  const store = useAppStore();
  useDocumentTitle('Regtest demo controls');
  const isRegtest = store.network === 'regtest';
  // Demo controls are disabled while offline (DESIGN_SYSTEM.md §8 / frozen
  // network-state UI consequences): a mining or funding request must not be
  // fired into the void.
  const offline = store.networkState.connectivity === 'offline';
  const [address, setAddress] = useState('');
  const [amountSat, setAmountSat] = useState('');
  const [result, setResult] = useState<{ kind: 'mine' | 'faucet'; body: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // All hooks are declared before any early return so the hook count stays
  // stable when the route mounts on Signet (it redirects and unmounts).
  useEffect(() => {
    // On Signet the route redirects to /settings (defense against a typed
    // URL; the nav entry is not rendered there).
    if (!isRegtest) navigate('/settings');
  }, [isRegtest]);

  if (!isRegtest) return null;

  async function mine(blocks: number) {
    setBusy(true);
    setError(null);
    const r = await store.mineBlocks(blocks);
    setBusy(false);
    if (r.ok) {
      const resp = r.response as { startHeight: number; endHeight: number; blockHashes: string[] };
      setResult({ kind: 'mine', body: JSON.stringify(resp, null, 2) });
    } else {
      setError(r.error ?? 'mining failed');
    }
  }

  async function fund() {
    setBusy(true);
    setError(null);
    const sat = Number(amountSat);
    if (!address.trim() || !Number.isSafeInteger(sat) || sat <= 0) {
      setError('Enter an address and a positive integer amount of sats.');
      setBusy(false);
      return;
    }
    const r = await store.fundAddress(address.trim(), sat);
    setBusy(false);
    if (r.ok) {
      setResult({ kind: 'faucet', body: JSON.stringify(r.response, null, 2) });
    } else {
      setError(r.error ?? 'faucet failed');
    }
  }

  return (
    <AppShell title="Demo">
      <h1 tabIndex={-1}>Regtest demo controls</h1>

      <section className="demo-controls">
        {offline ? (
          <Notice variant="stale" heading="Offline — demo controls are disabled" body="Go back online to mine or fund." />
        ) : null}
        <div className="demo-actions">
          <Button type="button" variant="primary" onClick={() => void mine(1)} disabled={busy || offline}>
            Mine 1 block
          </Button>
          <Button type="button" variant="secondary" onClick={() => void mine(6)} disabled={busy || offline}>
            Mine 6 blocks
          </Button>
        </div>

        <div className="demo-faucet">
          <label>
            Address
            <input value={address} onChange={(e) => setAddress(e.target.value)} />
          </label>
          <label>
            Amount (sats)
            <input
              type="number"
              min={1}
              value={amountSat}
              onChange={(e) => setAmountSat(e.target.value)}
            />
          </label>
          <Button type="button" variant="primary" onClick={() => void fund()} disabled={busy || offline}>
            Fund an address
          </Button>
        </div>
      </section>

      {error ? <Notice variant="danger" heading="Demo request failed" body={error} /> : null}
      {result ? (
        <pre className="technical demo-result">{result.body}</pre>
      ) : null}
    </AppShell>
  );
}
