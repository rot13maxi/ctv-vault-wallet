// Task 016 required tests 1 and 2: the `derive_keys_at` contract through the
// port, and its byte-parity with `derive_keys` on the shared table. Runs
// against `fakeWasmPort`'s checked fixtures (the real-binding parity is proven
// by the Rust `#[cfg(test)]` suite and the real-Chromium specs).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { setWasmPort, getWasmPort, WasmError } from './port';
import { fakeWasmPort, GOLDEN_MNEMONIC, GOLDEN_FINGERPRINT } from './fakePort';
import signingGolden from '../../../../crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json';

function req(network: string, keys: Array<{ account?: number; role?: number; index?: number }>): string {
  return JSON.stringify({ network, keys });
}

beforeEach(() => {
  setWasmPort(fakeWasmPort);
  fakeWasmPort.reset();
});

afterEach(() => {
  document.body.innerHTML = '';
});

describe('derive_keys_at contract through the port (test 1)', () => {
  it('preserves request order with duplicates and returns one entry per request entry', async () => {
    const requestJson = req('regtest', [
      { account: 0, role: 3, index: 0 },
      { account: 0, role: 4, index: 0 },
      { account: 0, role: 3, index: 0 },
      { account: 1, role: 2, index: 0 },
    ]);
    const result = (await getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', requestJson)) as {
      ok: true;
      masterFingerprint: string;
      network: string;
      keys: Array<{ account: number; role: number; index: number; xOnlyPublicKey: string }>;
    };
    expect(result.ok).toBe(true);
    expect(result.masterFingerprint).toBe(GOLDEN_FINGERPRINT);
    expect(result.network).toBe('regtest');
    expect(result.keys.length).toBe(4);
    expect(result.keys[0]).toMatchObject({ role: 3, index: 0 });
    expect(result.keys[1]).toMatchObject({ role: 4, index: 0 });
    expect(result.keys[2]).toMatchObject({ role: 3, index: 0 });
    expect(result.keys[0].xOnlyPublicKey).toBe(result.keys[2].xOnlyPublicKey);
    expect(result.keys[3]).toMatchObject({ account: 1, role: 2, index: 0 });
  });

  it('rejects every frozen bound with a distinct message', async () => {
    const cases: Array<[string, string]> = [
      ['empty', req('regtest', [])],
      ['33 entries', req('regtest', Array.from({ length: 33 }, (_, i) => ({ account: 0, role: 3, index: i })))],
      ['role 7', req('regtest', [{ account: 0, role: 7, index: 0 }])],
      ['role -1', req('regtest', [{ account: 0, role: -1, index: 0 }])],
      ['hardened account', req('regtest', [{ account: 0x80000000, role: 3, index: 0 }])],
      ['hardened index', req('regtest', [{ account: 0, role: 3, index: 0x80000000 }])],
      ['missing network', JSON.stringify({ keys: [{ account: 0, role: 3, index: 0 }] })],
      ['unknown network', req('mainnet', [{ account: 0, role: 3, index: 0 }])],
    ];
    const messages = new Set<string>();
    for (const [name, requestJson] of cases) {
      await expect(
        getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', requestJson),
      ).rejects.toBeInstanceOf(WasmError);
      try {
        await getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', requestJson);
      } catch (err) {
        const e = err as WasmError;
        expect(e.error.length, name).toBeGreaterThan(0);
        messages.add(e.error);
        expect(e.error, name).not.toContain('abandon');
      }
    }
    expect(messages.size).toBe(cases.length);
  });

  it('produces identical keys and scripts and different addresses across the two networks', async () => {
    const baseKeys = [
      { account: 0, role: 2, index: 0 },
      { account: 0, role: 3, index: 0 },
      { account: 0, role: 4, index: 0 },
      { account: 1, role: 2, index: 0 },
    ];
    const regRequest = JSON.stringify({ network: 'regtest', keys: baseKeys });
    const sigRequest = JSON.stringify({ network: 'signet', keys: baseKeys });
    const reg = (await getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', regRequest)) as {
      ok: true;
      keys: Array<{ xOnlyPublicKey: string; p2trScriptPubKey: string; address: string; path: number[] }>;
    };
    const sig = (await getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', sigRequest)) as {
      ok: true;
      keys: Array<{ xOnlyPublicKey: string; p2trScriptPubKey: string; address: string; path: number[] }>;
    };
    expect(reg.keys.length).toBe(sig.keys.length);
    for (let i = 0; i < reg.keys.length; i++) {
      expect(reg.keys[i].xOnlyPublicKey).toBe(sig.keys[i].xOnlyPublicKey);
      expect(reg.keys[i].p2trScriptPubKey).toBe(sig.keys[i].p2trScriptPubKey);
      expect(reg.keys[i].path).toEqual(sig.keys[i].path);
      expect(reg.keys[i].address).not.toBe(sig.keys[i].address);
      expect(reg.keys[i].address.startsWith('bcrt1p')).toBe(true);
      expect(sig.keys[i].address.startsWith('tb1p')).toBe(true);
    }
  });

  it('no success or failure response contains a substring or word of the mnemonic', async () => {
    const success = JSON.stringify(
      await getWasmPort().deriveKeysAt(
        GOLDEN_MNEMONIC,
        '',
        req('regtest', [
          { account: 0, role: 2, index: 0 },
          { account: 0, role: 3, index: 0 },
        ]),
      ),
    );
    expect(success).not.toContain('abandon');
    for (const word of GOLDEN_MNEMONIC.split(' ')) {
      expect(success).not.toContain(word);
    }
    for (const [_, requestJson] of [
      ['empty', req('regtest', [])],
      ['role 7', req('regtest', [{ account: 0, role: 7, index: 0 }])],
      ['missing network', JSON.stringify({ keys: [{ account: 0, role: 3, index: 0 }] })],
    ]) {
      try {
        await getWasmPort().deriveKeysAt(GOLDEN_MNEMONIC, '', requestJson);
        expect.unreachable();
      } catch (err) {
        const text = err instanceof Error ? err.message : String(err);
        expect(text).not.toContain('abandon');
      }
    }
  });
});

describe('derive_keys_at reproduces derive_keys on the shared table (test 2)', () => {
  it('account 0 roles 0-5 indices 0 and 7 match the derive_keys table byte-for-byte', async () => {
    const keys = Array.from({ length: 12 }, (_, i) => {
      const role = Math.floor(i / 2);
      const index = i % 2 === 0 ? 0 : 7;
      return { account: 0, role, index };
    });
    const at = (await getWasmPort().deriveKeysAt(
      GOLDEN_MNEMONIC,
      '',
      JSON.stringify({ network: 'regtest', keys }),
    )) as {
      ok: true;
      keys: Array<{
        role: number;
        roleName: string;
        index: number;
        path: number[];
        xOnlyPublicKey: string;
        p2trScriptPubKey: string;
        address: string;
      }>;
    };
    const dk = await getWasmPort().deriveKeys(GOLDEN_MNEMONIC, '');
    expect(at.keys.length).toBe(12);
    expect(dk.keys.length).toBe(12);
    for (let i = 0; i < 12; i++) {
      expect(at.keys[i].role).toBe(dk.keys[i].role);
      expect(at.keys[i].roleName).toBe(dk.keys[i].roleName);
      expect(at.keys[i].index).toBe(dk.keys[i].index);
      expect(at.keys[i].xOnlyPublicKey).toBe(dk.keys[i].xOnlyPublicKey);
      expect(at.keys[i].p2trScriptPubKey).toBe(dk.keys[i].p2trScriptPubKey);
      expect(at.keys[i].address).toBe(dk.keys[i].address);
    }
    // The fixture's path for the shared table uses pathElements; assert the
    // port's path matches the golden fixture's pathElements.
    const golden = signingGolden as {
      derivation?: { keys?: Array<{ pathElements?: number[]; role?: number; index?: number }> };
    };
    const goldenKeys = golden.derivation?.keys ?? [];
    for (let i = 0; i < 12; i++) {
      expect(at.keys[i].path).toEqual(goldenKeys[i].pathElements);
    }
  });
});
