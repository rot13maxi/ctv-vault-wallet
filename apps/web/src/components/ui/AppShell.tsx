// AppShell (DESIGN_SYSTEM.md §5.1, frozen shell rules): in document order —
// the offline ribbon, the reorg banner, the TopBar, the persistent PROTOTYPE
// badge, the routed `<main>`, and BottomTabs. A polite live region announces
// the screen title on navigation.

import type { ReactNode } from 'react';
import { OfflineBanner, ReorgBanner } from './banners';
import { TopBar, PrototypeBadge, BottomTabs } from './chrome';
import { Notice } from './basics';
import { useAppStore } from '../../hooks/useAppStore';

/**
 * The persistent notice region (DESIGN_SYSTEM.md §5.5): every danger/attention
 * Notice raised by the state layer renders here on every routed screen. They
 * are never toasts and never auto-dismissed; the frozen error table's
 * "persistent danger/attention Notice" requirements are satisfied by this
 * surface, and a Notice's action (e.g. the guardian "Re-register"/"Retry"
 * action) is wired to its button.
 */
function NoticeRegion() {
  const store = useAppStore();
  const notices = store.notices.get();
  if (notices.length === 0) return null;
  return (
    <div className="notice-region" aria-label="Alerts">
      {notices.map((n) => (
        <Notice
          key={n.id}
          variant={n.variant}
          heading={n.heading}
          body={n.body}
          actionLabel={n.action?.label}
          onAction={n.action?.run}
          onDismiss={() => store.notices.dismiss(n.id)}
          role={n.variant === 'danger' ? 'alert' : 'status'}
        />
      ))}
    </div>
  );
}

export function AppShell({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="app-shell">
      <div className="visually-hidden" aria-live="polite" id="screen-announcer" />
      <OfflineBanner />
      <ReorgBanner />
      <TopBar title={title} />
      <PrototypeBadge />
      <p className="shell-warning">Prototype — test networks only</p>
      <NoticeRegion />
      <main className="app-main">{children}</main>
      <BottomTabs />
    </div>
  );
}
