// Receive (Task 025 — the two-way receive chooser DESIGN.md §21.3 describes).
//
// Replaces Home's Receive tile's direct navigation to `/savings/deposit` with
// a two-option screen: "Receive to Spending" (a fresh P2TR `SpendingReceive`
// address; a confirmed payment IS Spending balance directly) and "Receive to
// Savings" (the existing Task 020 ingress flow, unchanged, now reached through
// this chooser instead of directly).

import { useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { navigate } from '../router';

const SPENDING_HELP =
  'A normal P2TR address. Payments confirm into your Spending balance you can later send.';
const SAVINGS_HELP =
  'A fresh ingress address. Payments are automatically split into protected Savings buckets once confirmed.';

export function Receive() {
  useDocumentTitle('Receive');
  return (
    <AppShell title="Receive">
      <h1 tabIndex={-1}>Receive</h1>
      <p className="field-hint">Choose where this payment should go.</p>
      <div className="action-grid" role="group" aria-label="Receive options">
        <button
          type="button"
          className="action-tile"
          title={SPENDING_HELP}
          aria-describedby="spending-receive-help"
          onClick={() => navigate('/spending/receive')}
        >
          <span aria-hidden="true">↓</span> Spending
        </button>
        <button
          type="button"
          className="action-tile"
          title={SAVINGS_HELP}
          aria-describedby="savings-receive-help"
          onClick={() => navigate('/savings/deposit')}
        >
          <span aria-hidden="true">◈</span> Savings
        </button>
      </div>
      <span id="spending-receive-help" className="visually-hidden">
        {SPENDING_HELP}
      </span>
      <span id="savings-receive-help" className="visually-hidden">
        {SAVINGS_HELP}
      </span>
      <button type="button" className="button button-secondary" onClick={() => navigate('/')}>
        Back to Home
      </button>
    </AppShell>
  );
}
