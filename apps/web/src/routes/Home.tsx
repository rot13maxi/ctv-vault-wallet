// Home (frozen IA): a real total, four primary actions, account cards for
// each of DESIGN.md §21.2's four named balances (Spending, Protected
// savings, Protecting, Withdrawing). Amounts are primary; the vault/draft
// counts that used to be the whole story are now secondary detail text
// under each card, per §21.2's own "Technical UTXO counts remain
// secondary." A balance renders `0` once the store has loaded, never an
// invented nonzero number and never `—` once data exists.
//
// Task 016: the Savings action tile becomes ENABLED and navigates to
// `/savings`. Task 029: Protected/Protecting/Withdrawing gain real summed
// amounts (`state/homeBalances.ts`) and each card becomes a drill-down
// entry point into `/savings`, matching the existing Spending card's own
// established pattern.

import { useAppStore } from '../hooks/useAppStore';
import { useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { AccountCard } from '../components/wallet/wallet';
import { navigate } from '../router';
import { computeHomeBalances } from '../state/homeBalances';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function Home() {
  const store = useAppStore();
  useDocumentTitle('Home');
  const vaults = store.vaults;
  const drafts = store.drafts;

  // Task 025: the real Spending balance (the live-verified union of released
  // vault Spending outputs, IngressChange, and SpendingReceive payments). A
  // zero/unknown balance disables Send with the frozen explanatory note
  // ("never invite an action that cannot succeed"); a nonzero balance enables
  // it. Receive now opens the two-way chooser.
  const spendingBalance = store.spendingBalanceSat;
  const sendEnabled = spendingBalance !== null && spendingBalance > 0;

  const balances = computeHomeBalances(vaults, drafts, spendingBalance ?? 0);
  const protectingLabel = `${balances.protectingCount} protecting`;
  const withdrawingLabel = `${balances.withdrawingCount} withdrawing`;
  const protectedAvailability =
    balances.protectedCount > 0
      ? `${balances.protectedCount} protected`
      : 'No Protected savings yet';

  return (
    <AppShell title="Home">
      <h1 tabIndex={-1}>Home</h1>

      <section className="balance-hero">
        <span className="balance-label">Total balance</span>
        <span className="balance-amount">
          {spendingBalance === null ? '—' : `${fmtSats(balances.totalSat)} sats`}
        </span>
        <p className="balance-note">Spending + Protected + Protecting + Withdrawing</p>
      </section>

      <div className="action-grid" aria-label="Primary actions">
        <button
          type="button"
          className="action-tile"
          onClick={() => navigate('/receive')}
        >
          <span aria-hidden="true">↓</span> Receive
        </button>
        <button
          type="button"
          className="action-tile"
          disabled={!sendEnabled}
          onClick={() => sendEnabled && navigate('/send')}
          title={sendEnabled ? undefined : 'No Spending balance yet — receive to Spending first'}
        >
          <span aria-hidden="true">↑</span> Send
        </button>
        <button type="button" className="action-tile" onClick={() => navigate('/savings')}>
          <span aria-hidden="true">◈</span> Savings
        </button>
        <button type="button" className="action-tile" onClick={() => navigate('/learn')}>
          <span aria-hidden="true">?</span> Learn
        </button>
      </div>
      {!sendEnabled ? (
        <p className="field-hint" data-testid="send-disabled-note">
          Send is available once your Spending balance is above zero. Receive to Spending first.
        </p>
      ) : null}

      <section aria-labelledby="accounts-heading">
        <h2 id="accounts-heading">Accounts</h2>
        <div className="account-list">
          <AccountCard
            title="Spending"
            amountSat={spendingBalance}
            availability={sendEnabled ? 'Ready to send' : 'No Spending balance yet'}
            onClick={sendEnabled ? () => navigate('/send') : undefined}
          />
          <AccountCard
            title="Protected savings"
            amountSat={balances.protectedSat}
            availability={protectedAvailability}
            onClick={() => navigate('/savings')}
          />
          {balances.protectingCount > 0 ? (
            <AccountCard
              title="Protecting"
              amountSat={balances.protectingSat}
              availability={protectingLabel}
              onClick={() => navigate('/savings')}
            />
          ) : null}
          {balances.withdrawingCount > 0 ? (
            <AccountCard
              title="Withdrawing"
              amountSat={balances.withdrawingSat}
              availability={withdrawingLabel}
              onClick={() => navigate('/savings')}
            />
          ) : null}
        </div>
      </section>
    </AppShell>
  );
}
