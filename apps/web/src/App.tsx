// The application root: routes the URL through the frozen route table,
// applies the `unlocked` guard, and renders the blocking screens for
// fail-closed newer-version / other-tab states. The router itself performs no
// I/O; route components read from the store through hooks.

import { useEffect } from 'react';
import { useAppStore, useRoute } from './hooks/useAppStore';
import { navigate, currentRoute } from './router';
import { NotFound } from './routes/NotFound';
import { Unlock } from './routes/Unlock';
import { Specimens } from './specimens/Specimens';

function BlockingScreen({ title, body }: { title: string; body: string }) {
  return (
    <div className="blocking-screen">
      <div className="blocking-card" role="alert">
        <h1>{title}</h1>
        <p>{body}</p>
      </div>
    </div>
  );
}

export default function App() {
  const store = useAppStore();
  const route = useRoute();

  const path = window.location.pathname;
  const def = route.def;
  const needsUnlock =
    def?.guard === 'unlocked' && (!store.hasEnvelope || !store.unlocked);
  const blocked = store.blockedNewerVersion || store.blockedOtherTabs;

  // The `unlocked` guard runs via the effect below. It must be declared
  // unconditionally (before any conditional return) so the hook count stays
  // stable across renders — the blocking screens below can toggle on and off
  // (e.g. `onblocked` while switching networks), and a hook placed after an
  // early return would change React's hook order and crash.
  useEffect(() => {
    if (!blocked && needsUnlock) {
      // Preserve the attempted path in component state (never in the URL,
      // never in storage) and restore it after a successful unlock.
      store.pendingRouteAfterUnlock = path;
      navigate('/unlock');
    }
  }, [blocked, needsUnlock, path, store]);

  // Fail-closed: a database from a newer version, or another tab blocking the
  // upgrade, renders a full-screen blocking screen.
  if (store.blockedNewerVersion) {
    return (
      <BlockingScreen
        title="This device holds Latch data from a newer version"
        body="Open Latch in an updated browser, or export your data with a recovery kit before it exists. Latch will not run on partial data."
      />
    );
  }
  if (store.blockedOtherTabs) {
    return (
      <BlockingScreen
        title="Close Latch's other tabs to continue"
        body="Another tab holds an older connection open. Close it and this screen will continue automatically."
      />
    );
  }

  if (needsUnlock) {
    return null; // the effect navigates to /unlock
  }

  if (def) {
    if (def.path === '/unlock') return <Unlock />;
    if (def.path === '/specimens') return <Specimens />;
    const Screen = def.render;
    return <Screen />;
  }

  return <NotFound />;
}

export { currentRoute };
