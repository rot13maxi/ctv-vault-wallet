// Task 020 focused component tests: the redesigned deposit-session body. The
// tall six-row ladder is replaced by a compact route-scoped status card with
// the exact responsibility vocabulary (Your action / No action needed / Paused
// when offline/reorg / Complete), status-specific language, a meaningful
// accessible progress trail, an address panel that follows the status, the
// below-minimum explanation (BELOW_MINIMUM_BODY verbatim, same address), the
// compact evidence behind a native Technical details disclosure (existing
// testids retained), the nonterminal-only durability notice, the missing-watch
// attention/retry below the status, the collapsed Regtest demo controls (absent
// on Signet), and the collapsed Deposit options with a local abandon
// confirmation. State semantics themselves are covered by src/state/deposits
// .test.ts; this file tests the presentation.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';
import 'fake-indexeddb/auto';
import { setWasmPort } from '../wasm/port';
import { fakeWasmPort } from '../wasm/fakePort';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import type { DepositSessionRow } from '../db/types';
import { DepositSessionBody, BELOW_MINIMUM_BODY } from './Deposit';

const SESSION_ID = 'aa'.repeat(32);
const ADDRESS = 'bcrt1ptemporaryingress0000000000000000000000000000000000000';
const SCRIPT = '5120' + '11'.repeat(32);
const TXID = 'bb'.repeat(32);
const CHANGE = 'bcrt1pchange00000000000000000000000000000000000000000000000';
const CHANGE_SCRIPT = '5120' + '22'.repeat(32);

function makeSession(
  status: DepositSessionRow['status'],
  overrides: Partial<DepositSessionRow> = {},
): DepositSessionRow {
  return {
    sessionId: SESSION_ID,
    network: 'regtest',
    status,
    ingressIndex: 3,
    ingressScriptPubKey: SCRIPT,
    ingressAddress: ADDRESS,
    ingressWatchId: 'watch-1',
    birthdayHeight: 100,
    detectedInputs: [],
    plan: null,
    bucketIndices: null,
    bucketVaultIds: null,
    changeIndex: null,
    changeScriptPubKey: null,
    changeAddress: null,
    sweepUnsignedHex: null,
    sweepSignedHex: null,
    sweepTxid: null,
    sweepFeeSat: null,
    createdAtUnixMs: 1000,
    updatedAtUnixMs: 1000,
    ...overrides,
  };
}

beforeEach(async () => {
  window.scrollTo = () => undefined;
  setWasmPort(fakeWasmPort);
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
  appStore.networkState.setConnectivity('online');
  appStore.networkState.gatewayHealth = 'ok';
  appStore.networkState.setGatewaySseState('open');
  appStore.networkState.recordNetworkQuery(Date.now());
  appStore.networkState.setAnyVaultReorging(false);
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
});

afterEach(() => {
  document.body.innerHTML = '';
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
  vi.restoreAllMocks();
});

/** The status card is the first section on the page. */
function statusCard() {
  return screen.getByRole('region', { name: 'Deposit status' });
}

describe('status card responsibility and language', () => {
  it('awaiting: Your action (funding required) + temporary ingress, phone-controlled while Latch open/synchronized', () => {
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    const card = statusCard();
    expect(within(card).getByText('Your action')).toBeInTheDocument();
    expect(
      within(card).getByRole('heading', { name: 'Waiting for a payment to this address' }),
    ).toBeInTheDocument();
    // The chip and the progress trail both carry the step label.
    expect(within(card).getAllByText('Waiting for payment').length).toBeGreaterThan(0);
    expect(within(card).getByText(/temporary ingress address/i)).toBeInTheDocument();
    expect(
      within(card).getByText(/temporarily controlled by this phone/i),
    ).toBeInTheDocument();
    expect(within(card).getByText(/while open and synchronized, or the next time it reconnects/i)).toBeInTheDocument();
    // Compact "Step N of 6" for sighted users …
    expect(card.querySelector('.deposit-step-count')?.textContent).toBe('Step 1 of 6');
    // … with the complete sequence retained for assistive technology.
    const progress = within(card).getByRole('list', { name: 'Deposit progress' });
    expect(within(progress).getAllByRole('listitem').length).toBe(6);
    expect(progress.querySelector('[aria-current="step"]')?.textContent).toContain(
      'Waiting for payment',
    );
  });

  it('detected: No action needed + waits confirmation / not protected', () => {
    render(<DepositSessionBody session={makeSession('payment_detected')} />);
    const card = statusCard();
    expect(within(card).getByText('No action needed')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'Payment detected — not yet protected' })).toBeInTheDocument();
    expect(within(card).getByText(/waiting for confirmation/i)).toBeInTheDocument();
    expect(within(card).getByText(/not protected yet/i)).toBeInTheDocument();
  });

  it('preparing: No action needed + plans/signs/checks', () => {
    render(<DepositSessionBody session={makeSession('preparing_protection')} />);
    const card = statusCard();
    expect(within(card).getByText('No action needed')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'Preparing protection for your funds' })).toBeInTheDocument();
    expect(within(card).getByText(/planning buckets, signing the sweep, and checking the chain/i)).toBeInTheDocument();
  });

  it('broadcast: No action needed + waits confirmation', () => {
    render(<DepositSessionBody session={makeSession('sweep_broadcast')} />);
    const card = statusCard();
    expect(within(card).getByText('No action needed')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'Sweep broadcast — waiting for confirmation' })).toBeInTheDocument();
    expect(within(card).getAllByText(/waiting for confirmation/i).length).toBeGreaterThan(0);
  });

  it('confirming says Protecting, never Protected savings', () => {
    render(<DepositSessionBody session={makeSession('confirming_protection')} />);
    const card = statusCard();
    expect(within(card).getByText('Protecting')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'Confirming protection for your funds' })).toBeInTheDocument();
    expect(within(card).queryByText(/Protected savings are complete/i)).toBeNull();
    expect(within(card).getByText(/not yet in Protected savings/i)).toBeInTheDocument();
  });

  it('protected: Complete + View Savings action, no funding invitation', () => {
    const push = vi.spyOn(window.history, 'pushState');
    render(
      <DepositSessionBody
        session={makeSession('protected', {
          plan: { buckets: [100_000], remainderSat: 0 },
          bucketVaultIds: ['c'.repeat(64)],
          sweepTxid: TXID,
          sweepFeeSat: 500,
          changeAddress: null,
        })}
      />,
    );
    const card = statusCard();
    expect(within(card).getByText('Complete')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'This deposit is complete' })).toBeInTheDocument();
    expect(within(card).getAllByText('Protected').length).toBeGreaterThan(0);
    fireEvent.click(within(card).getByRole('button', { name: 'View Savings' }));
    expect(push).toHaveBeenLastCalledWith({}, '', '/savings');
    expect(screen.queryByText('Send Savings to this address')).toBeNull();
  });

  it('below_minimum: Your action + Top up to continue + exact body + same address', () => {
    render(
      <DepositSessionBody
        session={makeSession('below_minimum', { plan: { buckets: [], remainderSat: 4000 } })}
      />,
    );
    const card = statusCard();
    expect(within(card).getByText('Your action')).toBeInTheDocument();
    expect(within(card).getByText('Top up to continue')).toBeInTheDocument();
    // The compact indicator reflects the reduced below-minimum sub-sequence.
    expect(card.querySelector('.deposit-step-count')?.textContent).toBe('Step 2 of 4');
    const body = within(card).getByTestId('below-minimum');
    expect(body.textContent).toBe(BELOW_MINIMUM_BODY);
    // Same address remains available for the top-up.
    expect(screen.getByTestId('ingress-address').textContent).toBe(ADDRESS);
    expect(screen.getByRole('button', { name: 'Copy address' })).toBeInTheDocument();
  });

  it('abandoned: Complete + no funding invitation', () => {
    render(<DepositSessionBody session={makeSession('abandoned')} />);
    const card = statusCard();
    expect(within(card).getByText('Complete')).toBeInTheDocument();
    expect(within(card).getByRole('heading', { name: 'This deposit was abandoned' })).toBeInTheDocument();
    expect(within(card).getAllByText('Abandoned').length).toBeGreaterThan(0);
    expect(screen.queryByText('Send Savings to this address')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Copy address' })).toBeNull();
  });
});

describe('paused responsibility when offline or reorging', () => {
  it('offline pauses an in-progress deposit on the charcoal card', () => {
    appStore.networkState.setConnectivity('offline');
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    const card = statusCard();
    expect(within(card).getByText('Paused')).toBeInTheDocument();
    expect(card).toHaveClass('deposit-status-offline');
    expect(card.querySelector('.chip-offline')).not.toBeNull();
    expect(within(card).getByText(/Latch is offline/i)).toBeInTheDocument();
    expect(within(card).getByText(/resumes when Latch reconnects/i)).toBeInTheDocument();
  });

  it('reorg pauses an in-progress deposit on the charcoal card', () => {
    appStore.networkState.setAnyVaultReorging(true);
    render(<DepositSessionBody session={makeSession('preparing_protection')} />);
    const card = statusCard();
    expect(within(card).getByText('Paused')).toBeInTheDocument();
    expect(card).toHaveClass('deposit-status-offline');
    expect(within(card).getByText(/chain history changed/i)).toBeInTheDocument();
  });

  it('a terminal deposit is Complete even while offline', () => {
    appStore.networkState.setConnectivity('offline');
    render(<DepositSessionBody session={makeSession('protected')} />);
    expect(within(statusCard()).getByText('Complete')).toBeInTheDocument();
  });

  it('a missing watch overrides the responsibility to Your action even while paused', () => {
    appStore.networkState.setConnectivity('offline');
    render(
      <DepositSessionBody
        session={makeSession('awaiting_payment', { ingressWatchId: null })}
      />,
    );
    const card = statusCard();
    expect(within(card).getByText('Your action')).toBeInTheDocument();
    expect(within(card).queryByText('Paused')).toBeNull();
    expect(screen.getByRole('button', { name: 'Retry watch registration' })).toBeInTheDocument();
  });
});

describe('address follows the status', () => {
  const addressStatuses = [
    'awaiting_payment',
    'payment_detected',
    'preparing_protection',
    'below_minimum',
  ] as const;
  const noAddressStatuses = [
    'sweep_broadcast',
    'confirming_protection',
    'protected',
    'abandoned',
  ] as const;

  it('shows the address + Copy for awaiting/detected/preparing/below-minimum', () => {
    for (const status of addressStatuses) {
      document.body.innerHTML = '';
      render(<DepositSessionBody session={makeSession(status)} />);
      expect(screen.getByTestId('ingress-address').textContent).toBe(ADDRESS);
      expect(screen.getByRole('button', { name: 'Copy address' })).toBeInTheDocument();
      document.body.innerHTML = '';
    }
  });

  it('omits the address + Copy after the sweep or on a terminal session', () => {
    for (const status of noAddressStatuses) {
      document.body.innerHTML = '';
      render(
        <DepositSessionBody
          session={makeSession(status, {
            sweepTxid: TXID,
            sweepFeeSat: 500,
            changeAddress: CHANGE,
            changeScriptPubKey: CHANGE_SCRIPT,
          })}
        />,
      );
      expect(screen.queryByTestId('ingress-address')).toBeNull();
      expect(screen.queryByRole('button', { name: 'Copy address' })).toBeNull();
      document.body.innerHTML = '';
    }
  });

  it('the address wraps and stays selectable text', () => {
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    const el = screen.getByTestId('ingress-address');
    expect(el).toHaveClass('address-text');
    expect(el).toHaveClass('technical');
  });

  it('Copy works and announces politely', async () => {
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy address' }));
    await screen.findByRole('button', { name: 'Copied' });
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(ADDRESS);
  });

  it('detected count + total are shown after detection', () => {
    render(
      <DepositSessionBody
        session={makeSession('payment_detected', {
          detectedInputs: [
            { outpoint: `${'ab'.repeat(32)}:0`, valueSat: 10_000, confirmedAtHeight: null },
            { outpoint: `${'cd'.repeat(32)}:1`, valueSat: 5_000, confirmedAtHeight: null },
          ],
        })}
      />,
    );
    expect(screen.getByTestId('detected-total').textContent).toContain('2 payments · 15,000 sats detected');
  });
});

describe('compact evidence retains existing testids via native Technical details', () => {
  it('plan testids are present for a planned session', () => {
    render(
      <DepositSessionBody
        session={makeSession('preparing_protection', {
          plan: { buckets: [100_000, 100_000], remainderSat: 25_000 },
          bucketVaultIds: ['c'.repeat(64), 'd'.repeat(64)],
        })}
      />,
    );
    const details = screen.getByTestId('deposit-details');
    expect(details.tagName).toBe('DETAILS');
    expect(within(details).getByText('Technical details')).toBeInTheDocument();
    const plan = within(details).getByTestId('bucket-plan');
    expect(plan.textContent).toContain('2 buckets');
    expect(plan.textContent).toContain('100,000');
    expect(plan.textContent).toContain('25,000 sats change');
    expect(within(details).getByTestId('bucket-vaults').textContent).toContain('2 bucket vaults created');
    expect(within(details).getByText('Full technical details')).toBeInTheDocument();
  });

  it('sweep testids are present for a swept session', () => {
    render(
      <DepositSessionBody
        session={makeSession('sweep_broadcast', {
          plan: { buckets: [100_000], remainderSat: 0 },
          bucketVaultIds: ['c'.repeat(64)],
          sweepTxid: TXID,
          sweepFeeSat: 500,
          changeAddress: CHANGE,
          changeScriptPubKey: CHANGE_SCRIPT,
          sweepSignedHex: '0200000001feed',
        })}
      />,
    );
    const details = screen.getByTestId('deposit-details');
    expect(within(details).getByTestId('sweep-txid').textContent).toContain(TXID);
    expect(within(details).getByText('Sweep fee: 500 sats')).toBeInTheDocument();
    expect(within(details).getByTestId('change-address').textContent).toContain(CHANGE);
    expect(within(details).getByTestId('change-script').textContent).toContain(CHANGE_SCRIPT);
    // The full script + signed hex are exposed in the technical dump.
    const full = within(details).getByText('Full technical details').closest('div')!;
    expect(full.textContent).toContain(CHANGE_SCRIPT);
    expect(full.textContent).toContain('0200000001feed');
  });
});

describe('durability notice is nonterminal only', () => {
  it('shows while a deposit is being protected', () => {
    render(<DepositSessionBody session={makeSession('confirming_protection')} />);
    expect(screen.getByText("This device holds the only copy of this deposit's plan")).toBeInTheDocument();
  });

  it('is absent on a terminal deposit', () => {
    render(<DepositSessionBody session={makeSession('protected')} />);
    expect(screen.queryByText("This device holds the only copy of this deposit's plan")).toBeNull();
    render(<DepositSessionBody session={makeSession('abandoned')} />);
    expect(screen.queryByText("This device holds the only copy of this deposit's plan")).toBeNull();
  });
});

describe('missing watch attention + retry below the status', () => {
  it('shows the retry directly below the status card when the watch is missing', () => {
    render(
      <DepositSessionBody
        session={makeSession('awaiting_payment', { ingressWatchId: null })}
      />,
    );
    const retry = screen.getByRole('button', { name: 'Retry watch registration' });
    expect(retry).toBeInTheDocument();
    // The missing watch overrides the responsibility to Your action.
    expect(within(statusCard()).getByText('Your action')).toBeInTheDocument();
    // It sits between the status card and the address panel.
    const card = statusCard();
    const address = screen.getByTestId('ingress-address');
    expect(card.compareDocumentPosition(retry) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(retry.compareDocumentPosition(address) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('overrides a normally No-action state to Your action while the watch is missing', () => {
    render(
      <DepositSessionBody
        session={makeSession('payment_detected', { ingressWatchId: null })}
      />,
    );
    const card = statusCard();
    expect(within(card).getByText('Your action')).toBeInTheDocument();
    expect(within(card).queryByText('No action needed')).toBeNull();
    expect(screen.getByRole('button', { name: 'Retry watch registration' })).toBeInTheDocument();
  });

  it('calls retryIngressWatch', async () => {
    const spy = vi.spyOn(appStore, 'retryIngressWatch').mockResolvedValue({ ok: true });
    render(
      <DepositSessionBody
        session={makeSession('awaiting_payment', { ingressWatchId: null })}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Retry watch registration' }));
    await screen.findByRole('button', { name: 'Retry watch registration' });
    expect(spy).toHaveBeenCalledWith(SESSION_ID);
  });
});

describe('collapsed Regtest demo controls', () => {
  it('appears collapsed on Regtest and stays behind a disclosure', () => {
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    const demo = screen.getByRole('group', { name: 'Regtest demo controls' });
    expect(demo.tagName).toBe('DETAILS');
    expect(within(demo).getByText('Regtest demo controls')).toBeInTheDocument();
  });

  it('is absent on Signet', async () => {
    await appStore.resetForTest({ network: 'signet', unlocked: true, hasEnvelope: true });
    appStore.networkState.setConnectivity('online');
    appStore.networkState.gatewayHealth = 'ok';
    appStore.networkState.setGatewaySseState('open');
    appStore.networkState.recordNetworkQuery(Date.now());
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    expect(screen.queryByRole('group', { name: 'Regtest demo controls' })).toBeNull();
  });
});

describe('collapsed Deposit options with local abandon confirmation', () => {
  it('requires a local confirm step before abandoning', () => {
    const abandon = vi.spyOn(appStore, 'abandonDepositSession').mockResolvedValue({ ok: true });
    render(<DepositSessionBody session={makeSession('awaiting_payment')} />);
    const options = screen.getByRole('group', { name: /deposit options/i });
    expect(options.tagName).toBe('DETAILS');
    // First click arms the local confirmation, it does not abandon yet.
    fireEvent.click(within(options).getByRole('button', { name: 'Abandon deposit' }));
    expect(abandon).not.toHaveBeenCalled();
    expect(within(options).getByRole('button', { name: 'Confirm abandon' })).toBeInTheDocument();
    // Keep aborts the local confirmation.
    fireEvent.click(within(options).getByRole('button', { name: 'Keep this deposit' }));
    expect(within(options).queryByRole('button', { name: 'Confirm abandon' })).toBeNull();
    // Confirm invokes the store and navigates away.
    fireEvent.click(within(options).getByRole('button', { name: 'Abandon deposit' }));
    fireEvent.click(within(options).getByRole('button', { name: 'Confirm abandon' }));
    expect(abandon).toHaveBeenCalledWith(SESSION_ID);
  });

  it('is only offered when no payment has been detected', () => {
    render(
      <DepositSessionBody
        session={makeSession('awaiting_payment', {
          detectedInputs: [{ outpoint: `${'ab'.repeat(32)}:0`, valueSat: 1, confirmedAtHeight: null }],
        })}
      />,
    );
    expect(screen.queryByRole('group', { name: /deposit options/i })).toBeNull();
  });
});
