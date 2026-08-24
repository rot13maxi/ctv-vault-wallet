// The Dismiss button on a Notice must actually remove it from the screen.
// NoticeRegion renders through useAppStore, which re-renders on the app store's
// version counter. The standalone NoticeStore's emissions are bridged into the
// app store's emit, so add AND dismiss both notify app-store subscribers.

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import { appStore } from './singleton';

beforeEach(async () => {
  await appStore.resetForTest({ network: 'regtest' });
});

afterEach(() => {
  appStore.notices.clear();
  vi.restoreAllMocks();
});

describe('notice dismiss', () => {
  it('dismiss removes the notice and notifies app-store subscribers', () => {
    const listener = vi.fn();
    const unsubscribe = appStore.subscribe(listener);

    const id = appStore.notices.attention('Attention', 'A persistent warning');
    expect(appStore.notices.get().map((n) => n.id)).toContain(id);
    // Bridging: adding a notice re-renders the notice region.
    expect(listener).toHaveBeenCalled();

    listener.mockClear();
    appStore.notices.dismiss(id);
    expect(appStore.notices.get()).toEqual([]);
    // Dismissing must bump the app-store version so the region re-renders.
    expect(listener).toHaveBeenCalled();

    unsubscribe();
  });

  it('dismissing one notice leaves others intact', () => {
    const a = appStore.notices.attention('A', 'one');
    const b = appStore.notices.info('B', 'two');
    appStore.notices.dismiss(a);
    const ids = appStore.notices.get().map((n) => n.id);
    expect(ids).not.toContain(a);
    expect(ids).toContain(b);
  });

  it('dismissing an unknown id is a no-op', () => {
    const listener = vi.fn();
    const unsubscribe = appStore.subscribe(listener);
    appStore.notices.dismiss(999);
    expect(appStore.notices.get()).toEqual([]);
    unsubscribe();
  });
});
