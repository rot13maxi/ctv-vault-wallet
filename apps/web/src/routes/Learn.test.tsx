import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import 'fake-indexeddb/auto';
import { appStore } from '../state/singleton';
import { databaseName } from '../db/connection';
import { Learn } from './Learn';

beforeEach(async () => {
  vi.stubGlobal('scrollTo', vi.fn());
  await appStore.resetForTest({ network: 'regtest', unlocked: true, hasEnvelope: true });
});

afterEach(() => {
  document.body.innerHTML = '';
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  indexedDB.deleteDatabase(databaseName('regtest'));
  indexedDB.deleteDatabase(databaseName('signet'));
});

describe('Learn links', () => {
  it('accurately labels and opens the Regtest controls', () => {
    const push = vi.spyOn(window.history, 'pushState');
    render(<Learn />);

    expect(screen.queryByRole('button', { name: 'Walk through an attack demo' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Open Regtest controls' }));
    expect(push).toHaveBeenLastCalledWith({}, '', '/settings/demo');
  });
});
