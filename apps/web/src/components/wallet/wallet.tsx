// Wallet components (DESIGN_SYSTEM.md §5.2/§5.4). Balances render `—` with
// the explicit sentence "Balances arrive with the wallet feature packages";
// they never render an invented number. `summary.csv.blocksRemaining` is
// always the primary statement ("<n> blocks remaining").
//
// Task 016: the vault-detail components read REAL data from the manifest row
// and the WASM fold — the protected amount, the funding outpoint, the real
// stage timeline (from the manifest's two cooling stages with the current
// stage marked from `summary.activeState`), and the real safety destination.
// No value on this screen is computed in TypeScript: the view state, the
// summary, and the stage progression all come from `observe_observation`.

import { useAppStore } from '../../hooks/useAppStore';
import { useEffect, useState } from 'react';
import { StatusChip, Notice, type ChipTone } from '../ui/basics';
import type { VaultViewModel } from '../../state/store';
import { draftErrorFromString } from '../../state/drafts';
import { neutralLineFor, type DivergenceTreatment } from '../../state/guardianDivergence';

function fmtSats(n: number): string {
  return new Intl.NumberFormat('en-US').format(n);
}

export function AccountCard({
  title,
  amountSat,
  availability,
  status,
  onClick,
}: {
  title: string;
  amountSat: number | null;
  availability: string;
  status?: { tone: ChipTone; label: string };
  onClick?: () => void;
}) {
  return (
    <button type="button" className="account-card" onClick={onClick} disabled={!onClick}>
      <div className="account-card-main">
        <span className="account-label">{title}</span>
        <span className="account-amount">
          {amountSat === null ? '—' : `${fmtSats(amountSat)} sats`}
        </span>
        <span className="account-availability">{availability}</span>
      </div>
      <div className="account-card-side">
        {status ? <StatusChip tone={status.tone} icon="✓">
          {status.label}
        </StatusChip> : null}
        <span className="account-chevron" aria-hidden="true">
          ›
        </span>
      </div>
    </button>
  );
}

/** Parse the manifest document's policy section (never computed here). */
function manifestPolicy(vault: VaultViewModel): {
  protectedAmountSat?: number;
  spendingScriptPubKey?: string;
  safetyScriptPubKey?: string;
  withdrawalKey?: string;
  phoneCancelKey?: string;
  guardianCancelKey?: string;
  cooling1DelayBlocks?: number;
  cooling2DelayBlocks?: number;
} {
  try {
    const parsed = JSON.parse(vault.manifest.manifestJson) as {
      policy?: Record<string, unknown>;
    };
    return (parsed.policy ?? {}) as ReturnType<typeof manifestPolicy>;
  } catch {
    return {};
  }
}

/** Parse the manifest document's funding outpoint. */
function manifestFundingOutpoint(vault: VaultViewModel): string | null {
  try {
    const parsed = JSON.parse(vault.manifest.manifestJson) as {
      funding?: { protectedOutpoint?: string };
    };
    return parsed.funding?.protectedOutpoint ?? null;
  } catch {
    return null;
  }
}

/** Parse the manifest document's safety destination address for display (the
 * script is read from policy.safetyScriptPubKey; the address is stored on the
 * draft or, for imported manifests, derived by no one here — shown as the
 * script). */
function manifestSafety(vault: VaultViewModel): {
  scriptPubKey: string | null;
} {
  const policy = manifestPolicy(vault);
  return { scriptPubKey: policy.safetyScriptPubKey ?? null };
}

/** Policy summary: stages, delay blocks, cancellation authorities, the real
 * protected amount and funding outpoint. */
export function PolicySummary({ vault }: { vault: VaultViewModel }) {
  const summary = vault.summary as {
    csv?: { blocksRemaining?: number } | null;
    protectionConfirmations?: number | null;
    protectionBlocksRemaining?: number | null;
  } | null;
  const blocksRemaining = summary?.csv?.blocksRemaining ?? null;
  const policy = manifestPolicy(vault);
  const fundingOutpoint = manifestFundingOutpoint(vault);
  const protecting = vault.viewState === 'securing_confirmed';
  return (
    <section className="inset-panel">
      <h3>Policy</h3>
      <dl className="policy-list">
        <div>
          <dt>View state</dt>
          <dd>{vault.viewState ?? 'unknown'}</dd>
        </div>
        <div>
          <dt>Protected amount</dt>
          <dd>
            {policy.protectedAmountSat === undefined
              ? '—'
              : `${fmtSats(policy.protectedAmountSat)} sats`}
          </dd>
        </div>
        <div>
          <dt>Funding outpoint</dt>
          <dd className="technical">{fundingOutpoint ?? '—'}</dd>
        </div>
        <div>
          <dt>Blocks remaining</dt>
          <dd>
            {protecting && summary?.protectionBlocksRemaining !== undefined
              ? `${summary.protectionConfirmations ?? 0} of ${policy.cooling1DelayBlocks ?? summary.protectionBlocksRemaining ?? 0} confirmations`
              : blocksRemaining === null
                ? '—'
                : `${blocksRemaining} blocks remaining`}
          </dd>
        </div>
        <div>
          <dt>Vault</dt>
          <dd className="technical">{vault.manifest.vaultId}</dd>
        </div>
      </dl>
    </section>
  );
}

/** Safety destination: the real script from the manifest's policy plus the
 * frozen immutable sentence. */
export function SafetyDestinationCard({ vault }: { vault: VaultViewModel }) {
  const safety = manifestSafety(vault);
  const draft = vault.draft ?? null;
  const displayAddress = draft?.safetyAddress ?? null;
  return (
    <section className="inset-panel safety-destination">
      <h3>Safety destination</h3>
      <p>This destination was fixed when this vault was created and cannot be changed.</p>
      {displayAddress ? <p className="technical">{displayAddress}</p> : null}
      <p className="technical">{safety.scriptPubKey ?? '—'}</p>
      {draft ? (
        <p className="field-hint">
          {draft.safetySource === 'wallet_derived'
            ? 'A cancellation sends these funds to an address this wallet controls.'
            : 'A cancellation sends these funds to an address the guardian issued. This wallet does not control it.'}
        </p>
      ) : null}
    </section>
  );
}

/** The divergence treatment card (Task 017 five-rule classification). The
 * vault-detail route computes the treatment through the store's withdraw
 * engine (fold + attribution aware) and renders it here. A Notice, never a
 * state change; no branch touches `registrationStatus`, `receiptVerified`, or
 * `guardianObservedStatus`. */
export function GuardianDivergenceNotice({ vault }: { vault: VaultViewModel }) {
  const store = useAppStore();
  const [treatment, setTreatment] = useState<import('../../state/guardianDivergence').DivergenceTreatment | null>(null);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const engine = store.withdrawEngine;
      if (!engine) return;
      const t = await engine.divergenceFor(vault);
      if (!cancelled) setTreatment(t);
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [store.version, vault.manifest.vaultId]);
  if (!treatment) return null;
  switch (treatment.kind) {
    case 'rule4_unattributed_withdrawal':
      return (
        <Notice
          variant="danger"
          heading="A withdrawal you did not start on this device"
          body="The guardian has seen a withdrawal from this vault, but this device has no record of starting one. If you started it on another device, you can let it continue. If not, cancel it now."
        />
      );
    case 'rule4_unattributed_cancellation':
      if (treatment.requestedHere) return null;
      return (
        <Notice
          variant="danger"
          heading="The guardian cancelled a withdrawal you did not start"
          body="Your funds are moving to this vault's safety destination. This is safe, but it was not requested from this device."
        />
      );
    case 'attention':
      return (
        <Notice
          variant="attention"
          heading="The guardian's view of this vault differs from this device's"
          body={`The guardian reports ${treatment.status}; this device sees ${treatment.viewState}.`}
        />
      );
    default:
      return null;
  }
}

/** Authority row: names This phone and Guardian separately, and offers the
 * explicit guardian-registration action. The authority status is keyed on
 * `receiptVerified` and nothing else. The neutral card line reflects the
 * Task 017 five-rule classification's quiet states. */
export function AuthorityCard({ vault }: { vault: VaultViewModel }) {
  const store = useAppStore();
  const guardian = vault.guardian;
  const verified = guardian?.receiptVerified === true;
  const lost = guardian?.registrationStatus === 'lost';
  const status = guardian
    ? verified
      ? 'Available'
      : 'Not verified'
    : 'Not configured';
  const registerable = !guardian || lost || !verified;
  // The neutral card line comes from the frozen five-rule classification
  // (same treatment the divergence card uses), so a quiet/attributed state
  // renders the exact frozen copy — e.g. the device that started a withdrawal
  // shows "Guardian has seen this withdrawal" — rather than a hardcoded
  // status watch. No treatment (no guardian opinion, no view state) keeps the
  // previous behavior of no line.
  const [treatment, setTreatment] = useState<DivergenceTreatment | null>(null);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const engine = store.withdrawEngine;
      if (!engine) return;
      const t = await engine.divergenceFor(vault);
      if (!cancelled) setTreatment(t);
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [store.version, vault.manifest.vaultId]);
  const neutralLine = treatment ? neutralLineFor(treatment) : null;
  return (
    <section className="inset-panel authority-card">
      <h3>Who can cancel</h3>
      <dl className="authority-list">
        <div>
          <dt>This phone</dt>
          <dd>
            <StatusChip tone="protected" icon="✓">
              Available
            </StatusChip>
          </dd>
        </div>
        <div>
          <dt>Guardian</dt>
          <dd>
            <StatusChip tone={verified ? 'protected' : 'waiting'} icon={verified ? '✓' : '◷'}>
              {status}
            </StatusChip>
          </dd>
        </div>
      </dl>
      {neutralLine ? <p className="field-hint">{neutralLine}</p> : null}
      {registerable ? (
        <button
          type="button"
          className="button button-secondary"
          onClick={() => void store.registerWithGuardian(vault.manifest.vaultId)}
        >
          {lost ? 'Re-register with guardian' : 'Register with guardian'}
        </button>
      ) : null}
    </section>
  );
}

/** Stage timeline: Protected -> the manifest's two cooling stages -> Spending,
 * with the current stage marked from `summary.activeState`. */
export function StageTimeline({ vault }: { vault: VaultViewModel }) {
  const policy = manifestPolicy(vault);
  const c1 = policy.cooling1DelayBlocks ?? null;
  const c2 = policy.cooling2DelayBlocks ?? null;
  const summary = vault.summary as { activeState?: string | null } | null;
  const activeState = summary?.activeState ?? null;
  const stages = [
    { id: 'protected', label: 'Protected', state: activeState === 'protected' ? 'active' : 'done' },
    { id: 'cooling1', label: c1 === null ? 'Cooling 1' : `Cooling 1 · ${c1} blocks`, state: activeState === 'cooling1' ? 'active' : 'todo' },
    { id: 'cooling2', label: c2 === null ? 'Cooling 2' : `Cooling 2 · ${c2} blocks`, state: activeState === 'cooling2' ? 'active' : 'todo' },
    { id: 'spending', label: 'Spending', state: 'todo' },
  ];
  return (
    <ol className="stage-timeline">
      {stages.map((s, i) => (
        <li key={s.id} className={`stage-step stage-${s.state}`}>
          <span className="stage-marker" aria-hidden="true">
            {s.state === 'active' ? '●' : s.state === 'done' ? '✓' : i + 1}
          </span>
          <span className="stage-label">{s.label}</span>
        </li>
      ))}
    </ol>
  );
}

/** BlockCountdown: `<n> blocks remaining` is always the primary statement, and
 * `summary.csv.mature` (and nothing else) gates the Advance action. On Regtest
 * a "Mine <blocksRemaining> blocks" action is offered. */
export function BlockCountdown({ vault }: { vault: VaultViewModel }) {
  const store = useAppStore();
  const summary = vault.summary as {
    csv?: {
      blocksRemaining?: number;
      mature?: boolean;
      confirmations?: number | null;
      delayBlocks?: number | null;
      confirmationHeight?: number | null;
      earliestSpendHeight?: number | null;
      state?: string | null;
    } | null;
    activeState?: string | null;
  } | null;
  const csv = summary?.csv ?? null;
  const blocksRemaining = csv?.blocksRemaining ?? null;
  const mature = csv?.mature === true;
  const stale = store.networkState.getFreshness() === 'stale';
  const canBroadcast = store.networkState.canBroadcast(store.unlocked);
  if (blocksRemaining === null || summary?.activeState === null || !csv) {
    return (
      <section className="block-countdown">
        <h3>Deadline unavailable</h3>
        <p>No active cooling stage.</p>
      </section>
    );
  }
  const heading =
    blocksRemaining === 0
      ? 'Ready to continue'
      : `${blocksRemaining} blocks remaining`;
  return (
    <section className="block-countdown">
      <h3>{stale ? 'Last known: ' : ''}{heading}</h3>
      <dl className="policy-list technical">
        <div>
          <dt>Confirmations</dt>
          <dd>{csv.confirmations ?? '—'}</dd>
        </div>
        <div>
          <dt>Delay blocks</dt>
          <dd>{csv.delayBlocks ?? '—'}</dd>
        </div>
        <div>
          <dt>Confirmation height</dt>
          <dd>{csv.confirmationHeight ?? '—'}</dd>
        </div>
        <div>
          <dt>Earliest spend height</dt>
          <dd>{csv.earliestSpendHeight ?? '—'}</dd>
        </div>
      </dl>
      {store.network === 'regtest' ? (
        <div className="row-actions">
          <p className="field-hint">Regtest has no automatic blocks. Mine with demo controls.</p>
          <button
            type="button"
            className="button button-secondary"
            disabled={!canBroadcast}
            onClick={() => void store.mineBlocks(Math.max(1, blocksRemaining))}
          >
            Mine {blocksRemaining === 0 ? '1' : blocksRemaining} block{blocksRemaining === 1 || blocksRemaining === 0 ? '' : 's'}
          </button>
        </div>
      ) : (
        <p className="field-hint">{blocksRemaining} blocks remaining</p>
      )}
      {!mature ? <p className="field-hint">Not ready to continue yet.</p> : null}
    </section>
  );
}

export { draftErrorFromString };
