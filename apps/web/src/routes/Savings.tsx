// Savings: the vault list (Task 016). A primary "Protect savings" action at
// the top navigates to `/savings/new`, present in both the empty state and the
// populated state. The list renders, in createdAtUnixMs order: pending drafts
// first (chip Protecting for `funded`, Waiting for payment for
// `awaiting_funding`, Needs attention for a draft with `lastError`), then
// vaults with the existing chip mapping. Abandoned drafts are hidden behind a
// "Show abandoned" disclosure.

import { useState } from 'react';
import { useAppStore } from '../hooks/useAppStore';
import { useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { AccountCard } from '../components/wallet/wallet';
import { StatusChip } from '../components/ui/basics';
import { EmptyState } from '../components/ui/basics';
import { Button } from '../components/ui/basics';
import { navigate } from '../router';
import type { ChipTone } from '../components/ui/basics';
import { draftErrorFromString } from '../state/drafts';

function chipFor(state: string): { tone: ChipTone; label: string } {
  switch (state) {
    case 'protected':
      return { tone: 'protected', label: 'Protected' };
    case 'securing_mempool':
    case 'securing_confirmed':
      return { tone: 'waiting', label: 'Protecting' };
    case 'conflicted':
      return { tone: 'danger', label: 'Suspicious' };
    case 'draft':
    case 'unknown':
      return { tone: 'waiting', label: state === 'draft' ? 'Draft' : 'Unknown' };
    default:
      return { tone: 'info', label: state };
  }
}

function draftChipFor(d: {
  status: 'awaiting_funding' | 'funded' | 'promoted' | 'abandoned';
  lastError: string | null;
}): { tone: ChipTone; label: string } {
  if (d.lastError) return { tone: 'danger', label: 'Needs attention' };
  if (d.status === 'funded') return { tone: 'waiting', label: 'Protecting' };
  return { tone: 'waiting', label: 'Waiting for payment' };
}

export function Savings() {
  const store = useAppStore();
  useDocumentTitle('Savings');
  const vaults = store.vaults;
  const drafts = store.drafts;
  const [showAbandoned, setShowAbandoned] = useState(false);

  const pendingDrafts = drafts.filter(
    (d) => d.status === 'awaiting_funding' || d.status === 'funded',
  );
  const abandonedDrafts = drafts.filter((d) => d.status === 'abandoned');
  const openDeposit = store.depositSessions.find(
    (s) => s.status !== 'protected' && s.status !== 'abandoned',
  );
  // Task 027: the "Withdraw amount" action is omitted, not disabled, when no
  // candidate vault exists (protected, not watch-only — this device cannot
  // sign for a watch-only vault) — matching this screen's existing pattern of
  // omitting inapplicable actions rather than graying them out.
  const hasWithdrawCandidate = vaults.some((v) => v.viewState === 'protected' && !v.watchOnly);

  return (
    <AppShell title="Savings">
      <h1 tabIndex={-1}>Savings</h1>

      <div className="savings-actions">
        <Button variant="primary" onClick={() => navigate('/savings/new')}>
          Protect savings
        </Button>
        <Button variant="secondary" onClick={() => navigate('/savings/deposit')}>
          Receive to Savings
        </Button>
        {hasWithdrawCandidate ? (
          <Button variant="secondary" onClick={() => navigate('/savings/withdraw')}>
            Withdraw amount
          </Button>
        ) : null}
      </div>

      {openDeposit ? (
        <AccountCard
          title="Savings deposit"
          amountSat={null}
          availability={
            openDeposit.status === 'below_minimum'
              ? 'Below minimum viable bucket'
              : openDeposit.status === 'awaiting_payment'
                ? 'Waiting for payment'
                : openDeposit.status
          }
          status={
            openDeposit.status === 'below_minimum'
              ? { tone: 'info', label: 'Below minimum' }
              : { tone: 'waiting', label: 'Deposit' }
          }
          onClick={() => navigate(`/savings/deposit/${openDeposit.sessionId}`)}
        />
      ) : null}

      {vaults.length === 0 && pendingDrafts.length === 0 && abandonedDrafts.length === 0 ? (
        <EmptyState
          title="No savings yet"
          body="Create a vault to protect savings with a fixed plan and a cooling delay."
        />
      ) : (
        <div className="account-list">
          {pendingDrafts.map((d) => {
            const chip = draftChipFor(d);
            const detail = draftErrorFromString(d.lastError);
            return (
              <AccountCard
                key={d.draftId}
                title={d.label}
                amountSat={null}
                availability={detail?.message ?? d.protectedAddress}
                status={chip}
                onClick={() => navigate(`/savings/pending/${d.draftId}`)}
              />
            );
          })}
          {vaults.map((v) => {
            const chip = chipFor(v.viewState ?? 'unknown');
            return (
              <AccountCard
                key={v.manifest.vaultId}
                title={v.manifest.label}
                amountSat={null}
                availability={v.viewState ?? 'unknown'}
                status={chip}
                onClick={() => navigate(`/savings/${v.manifest.vaultId}`)}
              />
            );
          })}
        </div>
      )}

      {abandonedDrafts.length > 0 ? (
        <section className="abandoned-section">
          <button
            type="button"
            className="disclosure-button"
            aria-expanded={showAbandoned}
            onClick={() => setShowAbandoned((s) => !s)}
          >
            Show abandoned ({abandonedDrafts.length})
          </button>
          {showAbandoned ? (
            <div className="account-list">
              {abandonedDrafts.map((d) => (
                <AccountCard
                  key={d.draftId}
                  title={d.label}
                  amountSat={null}
                  availability="Abandoned"
                  status={{ tone: 'info', label: 'Abandoned' }}
                />
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      <p className="balance-note">
        Balances arrive with the wallet feature packages.
      </p>
      <StatusChip tone="info" icon="i">
        Test networks only
      </StatusChip>
    </AppShell>
  );
}
