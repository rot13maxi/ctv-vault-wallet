// The hand-written history router (Task 015 frozen product IA and route
// table). The route set is frozen, flat, and closed: ten routes plus the
// hidden `/specimens` route, one path parameter in total, no nesting beyond
// the shared AppShell.
//
// Rules:
// 1. `:vaultId` must match `^[0-9a-f]{64}$`; anything else renders the
//    not-found screen and never reaches a repository call.
// 2. Any unmatched path renders the not-found screen inside the shell with
//    working navigation. It never redirects silently and never renders a
//    blank page.
// 3. The `unlocked` guard: when no seed envelope exists, or one exists and the
//    session is locked, every `unlocked` route redirects to `/unlock` with the
//    attempted path preserved in component state (never in the URL, never in
//    storage) and restored after a successful unlock. `/learn` and `/unlock`
//    are reachable while locked; nothing else is.
// 4. `/settings/demo` on Signet redirects to `/settings`.
// 5. Navigation uses `history.pushState`; Back/Forward work; a `popstate`
//    listener drives the same reducer.
// 6. On every navigation: `window.scrollTo(0, 0)`, focus moves to the
//    screen's `<h1>`, and `document.title` = `<screen title> · Latch`.
// 7. The router performs no I/O; route components read from repositories
//    through hooks.

import type { ComponentType } from 'react';

export interface RouteDef {
  path: string;
  title: string;
  guard: 'unlocked' | 'none';
  tab: 'home' | 'savings' | 'activity' | 'learn' | null;
  render: ComponentType;
}

export const ROUTE_TABLE: RouteDef[] = [
  { path: '/', title: 'Home', guard: 'unlocked', tab: 'home', render: Home },
  // Task 025: the two-way receive chooser and the Send/Spending-receive
  // routes (the `home` tab, matching the actions they launch from).
  { path: '/receive', title: 'Receive', guard: 'unlocked', tab: 'home', render: Receive },
  { path: '/spending/receive', title: 'Receive to Spending', guard: 'unlocked', tab: 'home', render: SpendingReceive },
  { path: '/send', title: 'Send', guard: 'unlocked', tab: 'home', render: Send },
  { path: '/savings', title: 'Savings', guard: 'unlocked', tab: 'savings', render: Savings },
  // Task 016: the literal `/savings/new` entry PRECEDES `/savings/:vaultId` —
  // the route table is ordered and `matchRoute` returns the first match.
  { path: '/savings/new', title: 'Create a vault', guard: 'unlocked', tab: 'savings', render: CreateVault },
  // Task 020: the literal `/savings/deposit` entries PRECEDE `/savings/:vaultId`.
  { path: '/savings/deposit', title: 'Receive to Savings', guard: 'unlocked', tab: 'savings', render: Deposit },
  { path: '/savings/deposit/:sessionId', title: 'Deposit', guard: 'unlocked', tab: 'savings', render: DepositSession },
  { path: '/savings/pending/:draftId', title: 'Vault being funded', guard: 'unlocked', tab: 'savings', render: VaultPending },
  // Task 027: the literal `/savings/withdraw` entry PRECEDES `/savings/:vaultId`,
  // matching the `/savings/new` and `/savings/deposit` precedent above.
  { path: '/savings/withdraw', title: 'Withdraw amount', guard: 'unlocked', tab: 'savings', render: WithdrawAmount },
  { path: '/savings/:vaultId', title: 'Vault detail', guard: 'unlocked', tab: 'savings', render: SavingsDetail },
  // Task 017: the two three-segment Withdraw/Cancel entries are matched AFTER
  // the two-segment `/savings/:vaultId` (the matcher is segment-count exact,
  // so there is no ordering hazard between them).
  { path: '/savings/:vaultId/withdraw', title: 'Withdraw', guard: 'unlocked', tab: 'savings', render: Withdraw },
  { path: '/savings/:vaultId/cancel', title: 'Review cancellation', guard: 'unlocked', tab: 'savings', render: CancelReview },
  { path: '/activity', title: 'Activity', guard: 'unlocked', tab: 'activity', render: Activity },
  { path: '/learn', title: 'How it works', guard: 'none', tab: 'learn', render: Learn },
  { path: '/settings', title: 'Settings', guard: 'unlocked', tab: null, render: Settings },
  { path: '/settings/services', title: 'Service endpoints and tokens', guard: 'unlocked', tab: null, render: SettingsServices },
  { path: '/settings/diagnostics', title: 'Diagnostics', guard: 'unlocked', tab: null, render: SettingsDiagnostics },
  { path: '/settings/recovery', title: 'Recovery kit', guard: 'unlocked', tab: null, render: SettingsRecovery },
  { path: '/settings/demo', title: 'Regtest demo controls', guard: 'unlocked', tab: null, render: SettingsDemo },
  { path: '/unlock', title: 'Unlock wallet', guard: 'none', tab: null, render: Unlock },
  { path: '/specimens', title: 'Specimens', guard: 'none', tab: null, render: Specimens },
];

// Route components are imported lazily here to keep this module's dependency
// graph light (the router itself performs no I/O; components read hooks).
import { Home } from '../routes/Home';
import { Receive } from '../routes/Receive';
import { SpendingReceive } from '../routes/SpendingReceive';
import { Send } from '../routes/Send';
import { Savings } from '../routes/Savings';
import { CreateVault } from '../routes/CreateVault';
import { Deposit } from '../routes/Deposit';
import { DepositSession } from '../routes/DepositSession';
import { VaultPending } from '../routes/VaultPending';
import { SavingsDetail } from '../routes/SavingsDetail';
import { Withdraw } from '../routes/Withdraw';
import { WithdrawAmount } from '../routes/WithdrawAmount';
import { CancelReview } from '../routes/CancelReview';
import { Activity } from '../routes/Activity';
import { Learn } from '../routes/Learn';
import { Settings } from '../routes/Settings';
import { SettingsServices } from '../routes/SettingsServices';
import { SettingsDiagnostics } from '../routes/SettingsDiagnostics';
import { SettingsRecovery } from '../routes/SettingsRecovery';
import { SettingsDemo } from '../routes/SettingsDemo';
import { Unlock } from '../routes/Unlock';
import { Specimens } from '../specimens/Specimens';

export const VAULT_ID_RE = /^[0-9a-f]{64}$/;
/** Task 016: `:draftId` must match `^[0-9a-f]{64}$` identically to `:vaultId`. */
export const DRAFT_ID_RE = /^[0-9a-f]{64}$/;
/** Task 020: `:sessionId` must match `^[0-9a-f]{64}$` identically to
 * `:vaultId`/`:draftId` (the same `randomDraftId()` row-key convention). */
export const SESSION_ID_RE = /^[0-9a-f]{64}$/;

export interface RouteMatch {
  def: RouteDef | null;
  params: Record<string, string>;
  notFound: boolean;
}

/** Match a pathname against the frozen route table. */
export function matchRoute(pathname: string): RouteMatch {
  for (const def of ROUTE_TABLE) {
    const params = matchPath(def.path, pathname);
    if (params !== null) {
      return { def, params, notFound: false };
    }
  }
  return { def: null, params: {}, notFound: true };
}

/** Match `/savings/:vaultId` etc.; returns null when not a match. */
function matchPath(pattern: string, pathname: string): Record<string, string> | null {
  const p = pattern.split('/');
  const r = pathname.split('/');
  if (p.length !== r.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    if (p[i].startsWith(':')) {
      params[p[i].slice(1)] = decodeURIComponent(r[i]);
    } else if (p[i] !== r[i]) {
      return null;
    }
  }
  return params;
}

export function isWalletRoute(pathname: string): boolean {
  const m = matchRoute(pathname);
  if (m.notFound || !m.def) return false;
  return m.def.path !== '/unlock' && m.def.path !== '/specimens';
}

export function navigate(to: string): void {
  window.history.pushState({}, '', to);
  emit();
}

/** Navigate with `history.replaceState` (Task 016: the promoted-draft
 * redirect and the promotion navigation, so Back does not bounce into a dead
 * pending screen). */
export function replacePath(to: string): void {
  window.history.replaceState({}, '', to);
  emit();
}

function emit(): void {
  cachedMatch = null;
  for (const cb of listeners) cb();
}

const listeners = new Set<() => void>();
let cachedMatch: RouteMatch | null = null;
let cachedPath = '';

export function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

window.addEventListener('popstate', () => emit());

/** The current route resolution, recomputed on every change (cached so the
 * snapshot is stable between navigations). */
export function currentRoute(): RouteMatch {
  const path = window.location.pathname;
  if (cachedMatch === null || cachedPath !== path) {
    cachedPath = path;
    cachedMatch = matchRoute(path);
  }
  return cachedMatch;
}
