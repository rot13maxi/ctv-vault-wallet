// React bindings for the store and router. Components never touch IndexedDB
// or repositories directly; they read through these hooks.

import { useEffect, useState, useSyncExternalStore } from 'react';
import { appStore } from '../state/singleton';
import { subscribe, currentRoute } from '../router';
import type { RouteMatch } from '../router';

export function useAppStore() {
  // The snapshot is the store's version counter (which increments on every
  // emit) so `useSyncExternalStore` re-renders subscribers on each change;
  // the hook returns the stable store reference itself.
  useSyncExternalStore(
    (cb) => appStore.subscribe(cb),
    () => appStore.version,
  );
  return appStore;
}

export function useRoute(): RouteMatch {
  return useSyncExternalStore(
    (cb) => subscribe(cb),
    () => currentRoute(),
  );
}

/** The screen title for the current route (document.title is set in App). */
export function useDocumentTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} · Latch`;
    window.scrollTo(0, 0);
    const live = document.getElementById('screen-announcer');
    if (live) live.textContent = title;
    const h1 = document.querySelector('main h1') as HTMLElement | null;
    if (h1 && typeof h1.focus === 'function') h1.focus({ preventScroll: true });
  }, [title]);
}

export { useState };
