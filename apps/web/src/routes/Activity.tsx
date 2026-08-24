// Activity: the frozen activity log (a read-only diagnostic list). Every
// user-visible failure carries its `requestId` so it can be correlated with a
// service log line.

import { useAppStore, useDocumentTitle } from '../hooks/useAppStore';
import { AppShell } from '../components/ui/AppShell';
import { EmptyState } from '../components/ui/basics';

export function Activity() {
  const store = useAppStore();
  useDocumentTitle('Activity');
  const rows = store.activityRows;

  return (
    <AppShell title="Activity">
      <h1 tabIndex={-1}>Activity</h1>
      {rows.length === 0 ? (
        <EmptyState title="No activity yet" body="Chain events and wallet actions will appear here." />
      ) : (
        <ul className="activity-list">
          {rows.map((row) => (
            <li key={row.seq} className="activity-row">
              <span className="activity-kind">{row.kind}</span>
              <span className="activity-time">
                {new Date(row.createdAtUnixMs).toLocaleString()}
              </span>
              {row.requestId ? (
                <span className="technical activity-request-id">request {row.requestId}</span>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </AppShell>
  );
}
