// /specimens — a hidden route (never linked), rendering every component in
// `components/ui` and `components/wallet` in every state at the reference
// viewport (DESIGN_SYSTEM.md §10: "a Storybook-like route or specimen page").
// It is excluded from the `unlocked` guard and renders no real wallet data.

import { useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { Button, StatusChip, Notice, EmptyState, LoadingState, ErrorState, StaleState } from '../components/ui/basics';
import { OfflineBanner, ReorgBanner } from '../components/ui/banners';
import { NetworkBadge, PrototypeBadge, SettingsButton, BackButton, BottomTabs } from '../components/ui/chrome';
import {
  AccountCard,
  PolicySummary,
  SafetyDestinationCard,
  AuthorityCard,
  StageTimeline,
  BlockCountdown,
} from '../components/wallet/wallet';
import type { VaultViewModel } from '../state/store';

const DUMMY_VAULT = {
  manifest: {
    vaultId: 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2',
    label: 'Specimen vault',
    policyId: '',
    manifestHash: '',
    manifestJson: '{}',
    network: 'regtest',
    birthdayHeight: 0,
    createdAtUnixMs: 0,
    verifiedAtUnixMs: 0,
  },
  observation: null,
  guardian: null,
  draft: null,
  viewState: 'protected',
  summary: { csv: { blocksRemaining: 3 }, tipHeight: 101 },
  rescanPlanTargets: [],
} as unknown as VaultViewModel;

export function Specimens() {
  useDocumentTitle('Specimens');
  return (
    <AppShell title="Specimens">
      <h1 tabIndex={-1}>Component specimens</h1>

      <section className="specimen-section">
        <h2>Chrome</h2>
        <NetworkBadge />
        <PrototypeBadge />
        <SettingsButton />
        <BackButton />
        <OfflineBanner />
        <ReorgBanner />
        <BottomTabs />
      </section>

      <section className="specimen-section">
        <h2>Buttons</h2>
        <Button variant="primary">Primary</Button>
        <Button variant="secondary">Secondary</Button>
        <Button variant="danger">Danger</Button>
        <Button variant="quiet">Quiet</Button>
        <Button variant="primary" disabled>
          Disabled
        </Button>
      </section>

      <section className="specimen-section">
        <h2>Status chips</h2>
        <StatusChip tone="protected" icon="✓">Protected</StatusChip>
        <StatusChip tone="waiting" icon="◷">3 blocks</StatusChip>
        <StatusChip tone="danger" icon="!">Suspicious</StatusChip>
        <StatusChip tone="info" icon="i">Information</StatusChip>
        <StatusChip tone="offline" icon="○">Offline</StatusChip>
      </section>

      <section className="specimen-section">
        <h2>Notices</h2>
        <Notice variant="info" heading="Information" body="A neutral note." />
        <Notice variant="attention" heading="Attention" body="A persistent warning." />
        <Notice variant="danger" heading="Danger" body="A persistent failure." />
        <Notice variant="stale" heading="Stale" body="Last known state." />
      </section>

      <section className="specimen-section">
        <h2>Async</h2>
        <EmptyState title="Empty" body="Nothing here." />
        <LoadingState />
        <ErrorState message="A failure message." />
        <StaleState>Content</StaleState>
      </section>

      <section className="specimen-section">
        <h2>Wallet</h2>
        <AccountCard title="Spending" amountSat={null} availability="Not available yet" />
        <AccountCard
          title="Protected savings"
          amountSat={null}
          availability="One vault"
          status={{ tone: 'protected', label: 'Protected' }}
        />
        <PolicySummary vault={DUMMY_VAULT} />
        <SafetyDestinationCard vault={DUMMY_VAULT} />
        <AuthorityCard vault={DUMMY_VAULT} />
        <StageTimeline vault={DUMMY_VAULT} />
        <BlockCountdown vault={DUMMY_VAULT} />
      </section>
    </AppShell>
  );
}
