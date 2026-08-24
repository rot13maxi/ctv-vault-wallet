// Offline ribbon and reorg banner (DESIGN_SYSTEM.md §8). The offline ribbon is
// full-width charcoal above the app bar; the reorg banner reads exactly
// "Chain history changed — rechecking withdrawal status".

import { useAppStore } from '../../hooks/useAppStore';

export function OfflineBanner() {
  const store = useAppStore();
  if (store.networkState.connectivity !== 'offline') return null;
  return (
    <div className="offline-ribbon" role="status">
      Offline — showing the last known state
    </div>
  );
}

export function ReorgBanner() {
  const store = useAppStore();
  const reorging = store.vaults.some((v) => {
    const s = v.summary as { reorg?: unknown } | null;
    return s?.reorg != null;
  });
  if (!reorging) return null;
  return (
    <div className="reorg-banner" role="alert">
      Chain history changed — rechecking withdrawal status
    </div>
  );
}
