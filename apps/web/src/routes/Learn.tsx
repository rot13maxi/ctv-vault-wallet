// Learn — "How it works" (DESIGN_SYSTEM.md §7): one simple diagram and six
// short lessons, then the mandatory callout. The screen headline is "Rules
// limit the path. Time gives you a chance to act." On Regtest there is a
// link to the Regtest controls; "Read BIP119" is the external educational
// link. Background execution is stated plainly as unreliable.

import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { navigate } from '../router';

const LESSONS = [
  {
    title: 'Receive, then protect',
    body: 'A savings payment is temporarily phone-controlled. While Latch is open and synchronized — or when it reconnects — it sweeps the payment into an amount-specific vault bucket.',
  },
  {
    title: 'A fixed plan',
    body: 'CTV restricts each protected coin to transactions prepared when that bucket was created.',
  },
  {
    title: 'Time to react',
    body: 'A withdrawal passes through cooling stages measured in blocks before it reaches Spending.',
  },
  {
    title: 'Either can cancel',
    body: 'This phone or an optional guardian can independently cancel during the window.',
  },
  {
    title: 'One safety destination',
    body: 'A cancellation can only go to the destination fixed for that bucket; a cancel authority cannot redirect it.',
  },
  {
    title: 'Flexible fees',
    body: 'Separate confirmed fee funds and a small pay-to-anchor output let the wallet attach a fee boost without changing the protected plan.',
  },
];

export function Learn() {
  const store = useAppStore();
  useDocumentTitle('How it works');
  return (
    <AppShell title="Learn">
      <h1 tabIndex={-1}>Rules limit the path. Time gives you a chance to act.</h1>

      <ol className="lesson-list">
        {LESSONS.map((l, i) => (
          <li key={l.title} className="lesson">
            <span className="lesson-number" aria-hidden="true">
              {i + 1}
            </span>
            <div>
              <h2>{l.title}</h2>
              <p>{l.body}</p>
            </div>
          </li>
        ))}
      </ol>

      <section className="notice notice-info">
        <span className="notice-icon" aria-hidden="true">
          i
        </span>
        <div className="notice-content">
          <h3 className="notice-heading">This is not the same as multisig.</h3>
          <p className="notice-body">
            A vault protects you only if the phone or guardian detects and cancels an unwanted
            withdrawal before its delay expires.
          </p>
        </div>
      </section>

      <section className="notice notice-info">
        <span className="notice-icon" aria-hidden="true">
          i
        </span>
        <div className="notice-content">
          <h3 className="notice-heading">Background execution is unreliable on mobile browsers.</h3>
          <p className="notice-body">
            Latch does not pretend otherwise: keep the app open and synchronized for protection to
            be active.
          </p>
        </div>
      </section>

      <div className="learn-links">
        {store.network === 'regtest' ? (
          <button type="button" className="button button-secondary" onClick={() => navigate('/settings/demo')}>
            Open Regtest controls
          </button>
        ) : null}
        <a
          className="button button-secondary"
          href="https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki"
          target="_blank"
          rel="noreferrer"
        >
          Read BIP119
        </a>
      </div>
    </AppShell>
  );
}
