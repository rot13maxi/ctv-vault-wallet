// Task 017 wallet components: the fee selector, the fee-reserve group, the
// transition record, and the presentation chips/headings. No value here is
// computed in TypeScript: every amount/fee/delay comes from `vault_plan`, a
// plan, or the summary — all WASM output or stored rows.

import { useEffect, useState } from 'react';
import { useAppStore } from '../../hooks/useAppStore';
import { Button, Notice, type ChipTone } from '../ui/basics';
import {
  FEE_SPEED_MULTIPLIERS,
  MIN_FEE_RATE_SAT_PER_VB,
  MAX_FEE_RATE_SAT_PER_VB,
  customRateError,
  type FeeSelection,
  type FeeSpeed,
} from '../../state/fees';
import { sumReserveSats } from '../../state/feeReserve';
import type { FeeSourceRow, TransitionAttemptRow } from '../../db/types';
import type { VaultViewModel } from '../../state/store';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

/** The frozen three-speed selector + custom field. The user's selection is
 * reported through `onChange`; the confirm is disabled while a custom rate is
 * invalid. */
export function FeeSelector({
  value,
  onChange,
  targetSatPerVbyte,
  minimumRelaySatPerVbyte,
}: {
  value: FeeSelection;
  onChange: (next: FeeSelection) => void;
  targetSatPerVbyte: number;
  minimumRelaySatPerVbyte: number;
}) {
  const [customText, setCustomText] = useState(
    value.speed === 'custom' ? String(value.requestedSatPerVbyte) : '',
  );
  const [customError, setCustomError] = useState<string | null>(null);

  const choose = (speed: FeeSpeed, requested: number) => {
    setCustomError(null);
    onChange({ speed, requestedSatPerVbyte: requested });
  };

  const commitCustom = (text: string) => {
    setCustomText(text);
    if (text.trim() === '') {
      setCustomError(null);
      return;
    }
    const n = Number(text);
    if (!Number.isInteger(n)) {
      setCustomError(customRateError(n) ?? 'Enter a whole number of sats per vByte');
      return;
    }
    const err = customRateError(n);
    setCustomError(err);
    if (!err) onChange({ speed: 'custom', requestedSatPerVbyte: n });
  };

  return (
    <fieldset className="fee-selector">
      <legend>Fee-boost speed</legend>
      <div className="fee-speeds">
        {FEE_SPEED_MULTIPLIERS.map(({ speed, multiplier, label }) => {
          const requested = Math.min(targetSatPerVbyte * multiplier, MAX_FEE_RATE_SAT_PER_VB);
          const selected = value.speed === speed;
          return (
            <label key={speed} className={`fee-speed ${selected ? 'fee-speed-selected' : ''}`}>
              <input
                type="radio"
                name="fee-speed"
                checked={selected}
                onChange={() => choose(speed, requested)}
              />
              <span className="fee-speed-label">{label}</span>
              <span className="fee-speed-rate">{requested} sat/vB</span>
            </label>
          );
        })}
        <label className={`fee-speed ${value.speed === 'custom' ? 'fee-speed-selected' : ''}`}>
          <input
            type="radio"
            name="fee-speed"
            checked={value.speed === 'custom'}
            onChange={() => {
              if (customError === null && Number(customText) >= MIN_FEE_RATE_SAT_PER_VB) {
                choose('custom', Number(customText));
              } else {
                setCustomError('Enter a whole number of sats per vByte');
              }
            }}
          />
          <span className="fee-speed-label">Custom</span>
          <input
            className="fee-custom-input"
            type="text"
            inputMode="numeric"
            value={customText}
            placeholder="sat/vB"
            onChange={(e) => commitCustom(e.target.value)}
            onBlur={() => {
              if (customText.trim() === '') setCustomError(null);
            }}
          />
        </label>
      </div>
      {customError ? <span className="field-error">{customError}</span> : null}
      {minimumRelaySatPerVbyte > value.requestedSatPerVbyte ? (
        <p className="field-hint">
          The relay minimum ({minimumRelaySatPerVbyte} sat/vB) applies; the
          effective rate may be higher than the one selected.
        </p>
      ) : null}
    </fieldset>
  );
}

/** The inline fee-reserve group (always present on Withdraw and Review
 * cancellation; also the /settings group). */
export function FeeReserveGroup({ compact = false }: { compact?: boolean }) {
  const store = useAppStore();
  const [rows, setRows] = useState<FeeSourceRow[]>([]);
  const [reserveAddress, setReserveAddress] = useState<string | null>(null);
  const [reserveScript, setReserveScript] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    const { feeSourceRepo } = await import('../../db/feeSourceRepo');
    const { metaRepo } = await import('../../db/metaRepo');
    setRows(await feeSourceRepo.getAll());
    setReserveAddress(await metaRepo.getFeeReserveAddress());
    setReserveScript(await metaRepo.getFeeReserveScriptPubKey());
  };

  // Task 017: refresh the reserve rows whenever the store changes (funding,
  // spend tracking, reconciliation all emit).
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [store.version]);

  const unspent = rows.filter((r) => r.status === 'unspent');
  const total = sumReserveSats(unspent);

  const fund = async () => {
    if (!reserveAddress) return;
    setBusy(true);
    try {
      await store.fundAddress(reserveAddress, 250_000);
      await store.mineBlocks(1);
      await refresh();
    } finally {
      setBusy(false);
    }
  };

  const mine = async () => {
    setBusy(true);
    try {
      await store.mineBlocks(1);
      await refresh();
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    if (!reserveAddress) return;
    try {
      await navigator.clipboard.writeText(reserveAddress);
    } catch {
      // clipboard unavailable; nothing to do
    }
  };

  return (
    <section className="inset-panel fee-reserve-group">
      <h3>Fee reserve</h3>
      <p>
        Withdrawals pay their fee-boost from this reserve, never from protected
        value.
      </p>
      <dl className="policy-list">
        <div>
          <dt>Address</dt>
          <dd className="technical">
            {reserveAddress ?? '—'}{' '}
            {reserveAddress ? (
              <button type="button" className="quiet-action" onClick={() => void copy()}>
                Copy
              </button>
            ) : null}
          </dd>
        </div>
        <div>
          <dt>Confirmed unspent sources</dt>
          <dd>{unspent.length}</dd>
        </div>
        <div>
          <dt>Total</dt>
          <dd>{total === null ? '—' : `${fmtSats(total)} sats`}</dd>
        </div>
      </dl>
      {reserveScript ? <p className="technical">{reserveScript}</p> : null}
      <p className="field-hint">Fee reserve payments appear after one confirmation.</p>
      {!compact && store.network === 'regtest' ? (
        <div className="row-actions">
          <Button variant="secondary" onClick={() => void fund()} disabled={busy || !reserveAddress}>
            Fund fee reserve
          </Button>
          <Button variant="secondary" onClick={() => void mine()} disabled={busy}>
            Mine 1 block
          </Button>
        </div>
      ) : null}
    </section>
  );
}

/** The frozen liquidity Notice (persistent attention). */
export function LiquidityNotice({ active }: { active: boolean }) {
  if (!active) return null;
  return (
    <Notice
      variant="attention"
      heading="Not enough fee funds to cancel"
      body="A cancellation needs its own confirmed funds to pay for a fast confirmation. This wallet cannot pay for one right now. Add funds to the fee reserve before starting a withdrawal."
    />
  );
}

/** The transaction-record section (this device's `transitionAttempts` rows). */
export function TransitionRecord({ rows }: { rows: TransitionAttemptRow[] }) {
  if (rows.length === 0) return null;
  return (
    <section className="inset-panel">
      <h3>Transactions from this device</h3>
      <ul className="attempt-list">
        {rows.map((r) => (
          <li key={r.attemptId} className="attempt-row">
            <span className="technical">{r.kind}</span>
            <span className={`status-chip chip-${attemptTone(r.status)}`}>{r.status}</span>
            <dl className="attempt-facts technical">
              <div>
                <dt>Parent</dt>
                <dd>{r.parentTxid}</dd>
              </div>
              <div>
                <dt>Child</dt>
                <dd>{r.childTxid ?? '—'}</dd>
              </div>
              <div>
                <dt>Fees</dt>
                <dd>
                  {r.parentFeeSat} + {r.childFeeSat} sats
                </dd>
              </div>
              <div>
                <dt>Effective rate</dt>
                <dd>{r.effectiveSatPerVbyte} sat/vB</dd>
              </div>
              {r.packageMessage ? (
                <div>
                  <dt>Package message</dt>
                  <dd>{r.packageMessage}</dd>
                </div>
              ) : null}
              {r.lastError ? (
                <div>
                  <dt>Last error</dt>
                  <dd>{r.lastError}</dd>
                </div>
              ) : null}
            </dl>
          </li>
        ))}
      </ul>
    </section>
  );
}

function attemptTone(status: TransitionAttemptRow['status']): ChipTone {
  switch (status) {
    case 'submitted':
      return 'protected';
    case 'planned':
    case 'superseded':
      return 'info';
    default:
      return 'danger';
  }
}

/** The frozen presentation table: chip + heading + primary action, composed
 * from `(viewState, pendingTransition, activeState)` — all WASM output. */
export function presentationFor(
  viewState: string | null,
  pendingTransition: string | null,
  activeState: string | null,
  blocksRemaining: number | null,
): { chip: string; tone: ChipTone; heading: string; primary: 'withdraw' | 'cancel' | 'advance' | 'none' } {
  switch (viewState) {
    case 'protected':
      return { chip: 'Protected', tone: 'protected', heading: 'Protected savings', primary: 'withdraw' };
    case 'withdrawal_mempool':
      return {
        chip: 'Withdrawing',
        tone: 'waiting',
        heading:
          pendingTransition === 'advance-cooling1'
            ? 'Moving to stage 2 · waiting for a block'
            : pendingTransition === 'advance-cooling2'
              ? 'Finishing withdrawal · waiting for a block'
              : 'Withdrawal started · waiting for a block',
        primary: 'cancel',
      };
    case 'cooling_locked':
      return {
        chip: 'Cooling',
        tone: 'waiting',
        heading:
          blocksRemaining === null
            ? 'Cooling'
            : `${blocksRemaining} blocks remaining`,
        primary: 'cancel',
      };
    case 'cooling_ready':
      return { chip: 'Ready', tone: 'protected', heading: 'Ready to continue', primary: 'advance' };
    case 'cancellation_mempool':
      return { chip: 'Cancelling', tone: 'waiting', heading: 'Cancelling · waiting for a block', primary: 'none' };
    case 'recovered':
      return { chip: 'Cancelled', tone: 'info', heading: 'Cancelled · funds are at the safety destination', primary: 'none' };
    case 'released':
      return { chip: 'Withdrawn', tone: 'protected', heading: 'Withdrawn to spending', primary: 'none' };
    case 'spent':
      return { chip: 'Spent', tone: 'info', heading: 'Spent', primary: 'none' };
    case 'securing_mempool':
    case 'securing_confirmed':
    case 'draft':
      return { chip: 'Protecting', tone: 'waiting', heading: 'Protecting', primary: 'none' };
    case 'conflicted':
      return {
        chip: 'Needs attention',
        tone: 'danger',
        heading: "Something on the chain does not match this vault's plan",
        primary: activeState ? 'cancel' : 'none',
      };
    case 'reorging':
      return { chip: 'Rechecking', tone: 'waiting', heading: 'Rechecking the chain', primary: 'none' };
    default:
      return { chip: 'Unavailable', tone: 'offline', heading: 'Chain data unavailable', primary: 'none' };
  }
}

/** The vault detail's stage timeline with the in-flight transition. */
export function WithdrawTimeline({ vault }: { vault: VaultViewModel }) {
  const summary = (vault.summary ?? {}) as {
    activeState?: string | null;
    pendingTransition?: string | null;
  };
  const activeState = summary.activeState ?? null;
  const pending = summary.pendingTransition ?? null;
  const stages = [
    { id: 'protected', label: 'Protected', state: activeState === 'protected' ? 'active' : 'done' },
    {
      id: 'cooling1',
      label: 'Stage 1',
      state: activeState === 'cooling1' ? (pending === 'advance-cooling1' ? 'moving' : 'active') : 'todo',
    },
    {
      id: 'cooling2',
      label: 'Stage 2',
      state: activeState === 'cooling2' ? (pending === 'advance-cooling2' ? 'moving' : 'active') : 'todo',
    },
    { id: 'spending', label: 'Spending', state: 'todo' },
  ];
  return (
    <ol className="stage-timeline" aria-label="Withdrawal stages">
      {stages.map((s, i) => (
        <li key={s.id} className={`stage-step stage-${s.state}`}>
          <span className="stage-marker" aria-hidden="true">
            {s.state === 'active' ? '●' : s.state === 'moving' ? '◐' : s.state === 'done' ? '✓' : i + 1}
          </span>
          <span className="stage-label">{s.label}</span>
        </li>
      ))}
    </ol>
  );
}

