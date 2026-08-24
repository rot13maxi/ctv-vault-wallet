// App chrome (DESIGN_SYSTEM.md §5.1): mark/back button, editorial title,
// NetworkBadge, SettingsButton, the persistent PROTOTYPE badge, and the
// bottom navigation.

import type { ReactNode } from 'react';
import { useAppStore } from '../../hooks/useAppStore';
import { navigate, currentRoute } from '../../router';

/** A labeled top-bar action; never an icon-only control. */
export function SettingsButton() {
  return (
    <button
      type="button"
      className="settings-button"
      onClick={() => navigate('/settings')}
      aria-label="Open Settings"
    >
      Settings
    </button>
  );
}

/** Back button (quiet text action) used on detail/secondary screens. */
export function BackButton({ to = '/savings' }: { to?: string }) {
  return (
    <button type="button" className="back-button" onClick={() => navigate(to)}>
      ← Back
    </button>
  );
}

/** The persistent prototype badge; visible on every wallet route. */
export function PrototypeBadge() {
  return <div className="prototype-badge">PROTOTYPE</div>;
}

function freshnessLabel(
  freshness: 'fresh' | 'stale' | 'unknown',
  tipHeight: number | null,
): string {
  if (freshness === 'fresh') {
    return tipHeight === null ? '● REGTEST' : `● REGTEST · ${tipHeight}`;
  }
  if (freshness === 'stale') {
    return tipHeight === null ? '● REGTEST · last known' : `● REGTEST · last known ${tipHeight}`;
  }
  return '● REGTEST · syncing';
}

/** NetworkBadge: a height is never rendered without a freshness qualifier. */
export function NetworkBadge() {
  const store = useAppStore();
  const net = store.network.toUpperCase();
  if (store.networkState.connectivity === 'offline') {
    return <span className="network-badge network-offline">○ Offline</span>;
  }
  const freshness = store.networkState.getFreshness();
  const tipHeight = (store.vaults[0]?.summary as { tipHeight?: number | null } | undefined)?.tipHeight ?? null;
  const label =
    net === 'SIGNET'
      ? freshness === 'fresh'
        ? '● SIGNET · synced'
        : freshness === 'stale'
          ? '● SIGNET · stale'
          : '● SIGNET · syncing'
      : freshnessLabel(freshness, tipHeight);
  return <span className="network-badge">{label}</span>;
}

const TABS: Array<{ path: string; label: string }> = [
  { path: '/', label: 'Home' },
  { path: '/savings', label: 'Savings' },
  { path: '/activity', label: 'Activity' },
  { path: '/learn', label: 'Learn' },
];

/** Bottom navigation: four equally sized >= 48px targets with icon and text. */
export function BottomTabs() {
  const route = currentRoute();
  const path = window.location.pathname;
  return (
    <nav className="bottom-tabs safe-bottom" aria-label="Primary navigation">
      {TABS.map((tab) => {
        const active =
          tab.path === '/'
            ? path === '/'
            : path === tab.path || path.startsWith(tab.path + '/');
        return (
          <button
            key={tab.path}
            type="button"
            className={`bottom-tab${active ? ' active' : ''}`}
            aria-current={active ? 'page' : undefined}
            onClick={() => navigate(tab.path)}
          >
            <span className="bottom-tab-icon" aria-hidden="true">
              {tabIcon(tab.path)}
            </span>
            <span>{tab.label}</span>
          </button>
        );
      })}
      {route.def?.tab ? null : null}
    </nav>
  );
}

function tabIcon(path: string): string {
  switch (path) {
    case '/':
      return '⌂';
    case '/savings':
      return '◈';
    case '/activity':
      return '≣';
    case '/learn':
      return '?';
    default:
      return '';
  }
}

/** TopBar: mark or back button, editorial title, network badge, settings. */
export function TopBar({ title }: { title: string }) {
  return (
    <header className="top-bar">
      <span className="top-bar-title" role="heading" aria-level={2}>
        {title}
      </span>
      <NetworkBadge />
      <SettingsButton />
    </header>
  );
}

export type { ReactNode };
