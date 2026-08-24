// Deposit session detail (`/savings/deposit/:sessionId`, Task 020). A
// `:sessionId` that does not match `^[0-9a-f]{64}$` renders not-found and never
// reaches a repository call; a well-formed but unknown session renders the
// "unknown session" empty state. Mirrors VaultPending's handling.

import { useAppStore, useRoute, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button } from '../components/ui/basics';
import { navigate, SESSION_ID_RE } from '../router';
import { DepositSessionBody } from './Deposit';

export function DepositSession() {
  const store = useAppStore();
  const route = useRoute();
  const sessionId = route.params.sessionId ?? '';
  useDocumentTitle('Deposit');

  if (!SESSION_ID_RE.test(sessionId)) {
    return (
      <AppShell title="Deposit">
        <h1 tabIndex={-1}>Deposit</h1>
        <p className="empty-state">This deposit session id is not well formed.</p>
      </AppShell>
    );
  }

  const session = store.depositSessions.find((s) => s.sessionId === sessionId) ?? null;

  if (!session) {
    return (
      <AppShell title="Deposit">
        <h1 tabIndex={-1}>Deposit</h1>
        <p className="empty-state">This deposit session is not in this wallet.</p>
        <Button variant="secondary" onClick={() => navigate('/savings')}>
          Back to Savings
        </Button>
      </AppShell>
    );
  }

  return (
    <AppShell title="Deposit">
      <h1 tabIndex={-1}>Deposit</h1>
      <DepositSessionBody session={session} onNavigateAway={() => navigate('/savings')} />
      <Button variant="secondary" onClick={() => navigate('/savings')}>
        Back to Savings
      </Button>
    </AppShell>
  );
}
