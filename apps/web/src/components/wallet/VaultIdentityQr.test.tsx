// Task 030 required tests: the vault identity QR disclosure component.

import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { VaultIdentityQr } from './VaultIdentityQr';
import type { ManifestRow } from '../../db/types';

function manifest(overrides: Partial<ManifestRow> = {}): ManifestRow {
  return {
    vaultId: 'a'.repeat(64),
    policyId: 'b'.repeat(64),
    manifestHash: 'c'.repeat(64),
    manifestJson: '{"policy":{}}',
    network: 'regtest',
    birthdayHeight: 123,
    label: 'My savings',
    createdAtUnixMs: 1000,
    verifiedAtUnixMs: 1000,
    ...overrides,
  };
}

describe('VaultIdentityQr (Task 030 required tests)', () => {
  it('the disclosure is collapsed by default and expands on click', () => {
    render(<VaultIdentityQr manifest={manifest()} />);
    expect(screen.queryByRole('img', { name: 'Vault identity QR code' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    expect(screen.getByRole('img', { name: 'Vault identity QR code' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Hide vault identity QR' }));
    expect(screen.queryByRole('img', { name: 'Vault identity QR code' })).toBeNull();
  });

  it('the same manifest produces byte-identical SVG markup across renders (deterministic)', () => {
    const m = manifest();
    const { container: c1 } = render(<VaultIdentityQr manifest={m} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    const svg1 = c1.querySelector('svg')?.outerHTML;

    document.body.innerHTML = '';
    const { container: c2 } = render(<VaultIdentityQr manifest={manifest()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    const svg2 = c2.querySelector('svg')?.outerHTML;

    expect(svg1).toBeTruthy();
    expect(svg1).toBe(svg2);
  });

  it('two different manifests produce different QR markup', () => {
    const { container: c1 } = render(<VaultIdentityQr manifest={manifest()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    const svg1 = c1.querySelector('svg')?.outerHTML;

    document.body.innerHTML = '';
    const { container: c2 } = render(
      <VaultIdentityQr manifest={manifest({ vaultId: 'd'.repeat(64), label: 'Other vault' })} />,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    const svg2 = c2.querySelector('svg')?.outerHTML;

    expect(svg1).not.toBe(svg2);
  });

  it('the plain-text fallback fields match the payload', () => {
    const m = manifest({ birthdayHeight: 456 });
    render(<VaultIdentityQr manifest={m} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    expect(screen.getByTestId('identity-vault-id').textContent).toBe(m.vaultId);
    expect(screen.getByTestId('identity-policy-id').textContent).toBe(m.policyId);
    expect(screen.getByTestId('identity-manifest-hash').textContent).toBe(m.manifestHash);
    expect(screen.getByTestId('identity-network').textContent).toBe('regtest');
    expect(screen.getByTestId('identity-birthday-height').textContent).toBe('456');
    expect(screen.getByTestId('identity-label').textContent).toBe(m.label);
  });

  it('a null birthdayHeight renders a dash, never a blank or "null"', () => {
    render(<VaultIdentityQr manifest={manifest({ birthdayHeight: null })} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    expect(screen.getByTestId('identity-birthday-height').textContent).toBe('—');
  });

  it('the explanatory note distinguishing this from the full recovery kit is present', () => {
    render(<VaultIdentityQr manifest={manifest()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    expect(
      screen.getByText(/does not contain the contract graph, scripts, or watched outpoints/),
    ).toBeTruthy();
  });

  it('a watch-only manifest still renders the disclosure (identity has no signing-authority gate)', () => {
    render(<VaultIdentityQr manifest={manifest({ watchOnly: true })} />);
    fireEvent.click(screen.getByRole('button', { name: 'Show vault identity QR' }));
    expect(screen.getByRole('img', { name: 'Vault identity QR code' })).toBeTruthy();
  });
});
