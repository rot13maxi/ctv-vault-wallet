// Not-found: rendered inside the shell with working navigation. It never
// redirects silently and never renders a blank page.

import { useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { EmptyState } from '../components/ui/basics';
import { navigate } from '../router';

export function NotFound() {
  useDocumentTitle('Not found');
  return (
    <AppShell title="Not found">
      <h1 tabIndex={-1}>Not found</h1>
      <EmptyState title="This page does not exist" body="The address you opened is not a Latch screen.">
        <button type="button" className="button button-secondary" onClick={() => navigate('/')}>
          Back to Home
        </button>
      </EmptyState>
    </AppShell>
  );
}
