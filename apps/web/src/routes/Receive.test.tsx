import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom/vitest';
import { Receive } from './Receive';

beforeEach(() => {
  vi.stubGlobal('scrollTo', vi.fn());
});

afterEach(() => {
  document.body.innerHTML = '';
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Receive options', () => {
  it('uses concise labels while retaining accessible explanations', () => {
    render(<Receive />);

    const options = within(screen.getByRole('group', { name: 'Receive options' }));
    const spending = options.getByRole('button', { name: 'Spending' });
    const savings = options.getByRole('button', { name: 'Savings' });

    expect(spending).toHaveAttribute(
      'title',
      'A normal P2TR address. Payments confirm into your Spending balance you can later send.',
    );
    expect(spending).toHaveAccessibleDescription(
      'A normal P2TR address. Payments confirm into your Spending balance you can later send.',
    );
    expect(savings).toHaveAttribute(
      'title',
      'A fresh ingress address. Payments are automatically split into protected Savings buckets once confirmed.',
    );
    expect(savings).toHaveAccessibleDescription(
      'A fresh ingress address. Payments are automatically split into protected Savings buckets once confirmed.',
    );
  });

  it('keeps each concise option wired to its receive flow', () => {
    const push = vi.spyOn(window.history, 'pushState');
    render(<Receive />);
    const options = within(screen.getByRole('group', { name: 'Receive options' }));

    fireEvent.click(options.getByRole('button', { name: 'Spending' }));
    expect(push).toHaveBeenLastCalledWith({}, '', '/spending/receive');

    fireEvent.click(options.getByRole('button', { name: 'Savings' }));
    expect(push).toHaveBeenLastCalledWith({}, '', '/savings/deposit');
  });
});
