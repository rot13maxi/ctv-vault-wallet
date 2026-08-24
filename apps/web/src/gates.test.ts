// Source-level purity and dependency gates (Task 015 frozen test 23) plus the
// cross-cutting source gates the task freezes. These are static inspections of
// `src/**` and `package.json` (byte-frozen paths verified by content hash).

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const WEB = join(process.cwd());
const SRC = join(WEB, 'src');

/** Recursively list .ts/.tsx files under src (excluding the two generated
 * directories, which are byte-frozen and excluded from these gates).
 * `excludeTests` drops `*.test.ts(x)` files (the gate is about shipped app
 * code, and tests legitimately reference the token names). */
function sourceFiles(excludeTests = false): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name === 'generated') continue;
        walk(p);
      } else if (/\.(ts|tsx)$/.test(name)) {
        if (excludeTests && /\.test\.(ts|tsx)$/.test(name)) continue;
        out.push(p);
      }
    }
  };
  walk(SRC);
  return out;
}

function read(p: string): string {
  return readFileSync(p, 'utf8');
}

describe('dependency contract (test 23)', () => {
  it('dependencies is exactly {qrcode-generator, react, react-dom, zod} (Task 030 amended the original {react, react-dom, zod}) and devDependencies gained exactly one entry', () => {
    const pkg = JSON.parse(read(join(WEB, 'package.json')));
    expect(Object.keys(pkg.dependencies).sort()).toEqual([
      'qrcode-generator',
      'react',
      'react-dom',
      'zod',
    ]);
    // Exactly one new devDependency relative to main: fake-indexeddb, exact-pinned.
    const dev = pkg.devDependencies;
    const base = [
      '@playwright/test',
      '@testing-library/jest-dom',
      '@testing-library/react',
      '@types/node',
      '@types/react',
      '@types/react-dom',
      '@vitejs/plugin-react',
      'jsdom',
      'typescript',
      'vite',
      'vitest',
    ];
    const added = Object.keys(dev).filter((k) => !base.includes(k));
    expect(added).toEqual(['fake-indexeddb']);
    expect(dev['fake-indexeddb']).toBe('6.2.5');
    // No crypto, router, storage, or HTTP package anywhere.
    for (const k of Object.keys({ ...pkg.dependencies, ...dev })) {
      expect(/noble|elliptic|bitcoinjs|scure|tweetnacl|js-sha256|dexie|react-router|workbox|axios|zustand|redux|dayjs|date-fns/i.test(k)).toBe(false);
    }
  });
});

describe('no forbidden floating-point tokens in src/** (test 23)', () => {
  it('contains no parseFloat/toFixed/Math.round/Math.floor/1e8', () => {
    for (const p of sourceFiles(true)) {
      const text = read(p);
      for (const tok of ['parseFloat', 'toFixed', 'Math.round', 'Math.floor', '1e8', '1E8']) {
        expect(text.includes(tok), `${relative(SRC, p)} contains ${tok}`).toBe(false);
      }
    }
  });

  it('never divides a satoshi value', () => {
    for (const p of sourceFiles(true)) {
      const text = read(p);
      const lines = text.split('\n');
      lines.forEach((line, i) => {
        if (/(amountSat|valueSat|feeSat|sats)\s*\/\s*=|\/\s*1e8/i.test(line)) {
          expect.fail(`${relative(SRC, p)}:${i + 1} divides a satoshi value`);
        }
      });
    }
  });
});

describe('design-token gate (test 23)', () => {
  it('no hex/rgb/hsl/shadow-px/font literal outside design/tokens.css', () => {
    const TOKEN_FILE = join(SRC, 'design', 'tokens.css');
    for (const p of sourceFiles(true)) {
      if (p === TOKEN_FILE) continue;
      const text = read(p);
      // hex colors
      expect(/#[0-9a-fA-F]{3,8}\b/.test(text), `${relative(SRC, p)} has a hex color literal`).toBe(false);
      expect(/rgb\(|hsl\(/.test(text), `${relative(SRC, p)} has rgb()/hsl()`).toBe(false);
      // font-family names (Georgia, Times New Roman, monospace, sans-serif, ui-…)
      expect(/Georgia|Times New Roman|monospace|sans-serif|ui-sans-serif|ui-monospace|ui-serif/i.test(text), `${relative(SRC, p)} has a font-family literal`).toBe(false);
    }
  });
});

describe('byte-frozen paths are unmodified (test 23)', () => {
  const FROZEN: Array<[string, string]> = [
    ['api/openapi-v1.json', '32ee0ed058c52e63d330339a92d1b673c86c142d35f3c27b07952ade0154ee6b'],
    ['apps/web/src/api/generated/client.ts', 'e9d5c068d69d6b686cb89645be582f943a218903db5fa418558ccd8e35a46477'],
    ['apps/web/src/api/generated/decoders.ts', 'adae265387053149f324c0f890fdf7df4d5ef38db76f212b2bee7663117c7a4d'],
    ['apps/web/src/api/generated/index.ts', '6e1735daca0f472c8750df476d94beb16f9fb218213dca89e384a9764ddd114b'],
    ['apps/web/src/api/generated/types.ts', 'c5ffcebe31e1eab62fcba543b1f11e1d3e9a3370a6c7ea6f0dce15cded53dcef'],
    ['apps/web/src/wasm/generated/vault_wasm.js', '3c088af9204228c7f7d05723e814ff0ff1fe7f9f830fdc0d9ddb97b0ac01b3a1'],
    ['apps/web/src/wasm/generated/vault_wasm.d.ts', 'c60ed88c9e1ff5aaa4b96a124d7d24c753147cc3a0c5533023a1d3ef3f110d0a'],
    ['apps/web/src/wasm/generated/vault_wasm_bg.wasm', 'e10762d9ae40e3e00603296102f5e0b3848fadd5c9809029cff9e97243125493'],
    ['apps/web/src/wasm/generated/vault_wasm_bg.wasm.d.ts', 'bb672b5ad2892c6faa812749d6145a320b551cf9bb155b8892284504e9a4ffb9'],
    ['apps/web/src/wasm/graphWasm.test.ts', '172abd67d14a5adfd4c2471b5169d94c32e5d60e88d5046d8bfadb800883520d'],
    ['apps/web/src/wasm/manifestWasm.test.ts', '56fe3096afb291741f15e1573e0539333d3088fefd2e1805f338301a25f362a5'],
    ['apps/web/src/wasm/observationWasm.test.ts', '0e6d3c1a9278624893207fc6fd972185767bb192e8992bf09f49c004a1f2cdfc'],
    ['apps/web/src/wasm/signingWasm.test.ts', '7c22b8c7fcb1972f8f5a78786c59fab8932be2626652fe622531c82177405719'],
    ['apps/web/e2e/wasm-parity.spec.ts', 'a858616e16a057f084da31d41c7f7aa1d585627c1f38ef8911f23f4ff5c4ee75'],
    ['apps/web/wasm-parity.html', '51b03e97824f073465d19fc56b33776df0af6933eb0f39bfcdbdcc93b68c1a42'],
    ['apps/web/src/api/__tests__/client.test.ts', 'c3c86e27e83277e7ce4fd882e40ceba93b5852ba1829c38e448f1675e7a84001'],
    ['apps/web/src/api/__tests__/decoders.test.ts', '5f4631eeb9c7b4e55044ff6ca02214f08c0e050241c99385607dab711a143aed'],
    ['apps/web/src/api/__tests__/eventstream.test.ts', 'c3200a62e244fbd94995c793ddc79e0c73003319057cdbc60506f0d728d8fd1a'],
    ['apps/web/src/api/__tests__/health.live.test.ts', '51c5f68564ea11e1a9afdbb0869897b4759dc49e6c420cd155aa32add2866c31'],
  ];

  it('every frozen path matches its recorded content hash', () => {
    for (const [rel, expected] of FROZEN) {
      const abs = join(process.cwd(), '../..', rel);
      expect(existsSync(abs), rel).toBe(true);
      const { createHash } = require('node:crypto') as typeof import('node:crypto');
      const digest = createHash('sha256').update(readFileSync(abs)).digest('hex');
      expect(digest, rel).toBe(expected);
    }
  });
});

describe('client split gate (test 23)', () => {
  it('no module outside gateway.ts/guardian.ts imports ApiClient', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'api/gateway.ts' || rel === 'api/guardian.ts') continue;
      if (rel.startsWith('api/__tests__/')) continue; // byte-frozen Task 003 tests
      if (/\.[tj]sx?$/.test(rel) && /\.test\./.test(rel)) continue; // the client-split test itself
      const text = read(p);
      expect(/import[^;]*\bApiClient\b/.test(text), `${rel} imports ApiClient`).toBe(false);
    }
  });

  it('no file under routes/components/state calls cancelVault except the guardian-cancel path, and the two mechanisms never cross', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (!/^(routes|components|state)\//.test(rel)) continue;
      const text = read(p);
      if (rel === 'state/withdraw.ts') {
        // The guardian mechanism (B) is the single legitimate caller. The
        // phone-cancel path (broadcastTransition) must never touch it.
        expect(text.includes('guardian.cancelVault'), `${rel} references cancelVault outside the guardian path`).toBe(true);
      } else {
        expect(text.includes('cancelVault'), `${rel} references cancelVault`).toBe(false);
      }
    }
  });

  it('no file under routes/components/state branches on validation or packageAccepted (recording is allowed, branching is not)', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (!/^(routes|components|state)\//.test(rel)) continue;
      const text = read(p);
      expect(/validation\s*===?\s*['"]invalid['"]/.test(text), `${rel} branches on validation`).toBe(false);
      // `packageAccepted` may be recorded verbatim in an activity detail, but
      // nothing may branch on it (no comparison, no conditional).
      expect(
        /packageAccepted\s*[=!<>]/.test(text) || /if\s*\([^)]*packageAccepted/.test(text),
        `${rel} branches on packageAccepted`,
      ).toBe(false);
    }
  });

  it('the phone-cancel path never calls cancelVault and the guardian path never signs or submits (Task 017 two-mechanism separation)', () => {
    const withdraw = read(join(SRC, 'state/withdraw.ts'));
    const phonePath = withdraw.split('cancelGuardian')[0];
    const guardianPath = withdraw.split('cancelGuardian')[1] ?? '';
    // The phone path (broadcast/preview) never references cancelVault.
    expect(phonePath.includes('cancelVault'), 'phone path references cancelVault').toBe(false);
    // The guardian path never references the phone-signing or package tokens.
    for (const tok of ['signTransitionAt', 'planAndSignP2aChildAt', 'testPackage', 'submitPackage']) {
      expect(guardianPath.includes(tok), `guardian path references ${tok}`).toBe(false);
    }
  });

  it('localStorage/sessionStorage are referenced only in src/network.ts', () => {
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'network.ts') continue;
      expect(/localStorage|sessionStorage/.test(read(p)), `${rel} touches storage`).toBe(false);
    }
  });

  it('indexedDB/IDBDatabase/IDBTransaction appear only under src/db/', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel.startsWith('db/') || /\.test\.(ts|tsx)$/.test(rel)) continue;
      expect(/indexedDB|IDBDatabase|IDBTransaction/.test(read(p)), `${rel} touches indexedDB`).toBe(false);
    }
  });

  it('src/keys/** has no console.*, no networking import, and no React import', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (!rel.startsWith('keys/')) continue;
      const text = read(p);
      expect(/console\./.test(text), `${rel} uses console`).toBe(false);
      expect(/from ['"]react['"]/.test(text), `${rel} imports React`).toBe(false);
      expect(/from ['"](?:\.\.\/)*api\//.test(text), `${rel} imports networking`).toBe(false);
      expect(/from ['"](?:\.\.\/)*state\//.test(text), `${rel} imports state`).toBe(false);
    }
  });

  it('deriveKeys/deriveKeysAt/seedMatch are invoked only from src/keys/session.ts (via its secret-using wrappers)', () => {
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'keys/session.ts') continue;
      if (rel === 'wasm/port.ts' || rel === 'wasm/realPort.ts' || rel === 'wasm/fakePort.ts') continue;
      const text = read(p);
      expect(/\.deriveKeys\(/.test(text), `${rel} calls deriveKeys`).toBe(false);
      expect(/\.seedMatch\(/.test(text), `${rel} calls seedMatch`).toBe(false);
      expect(/\.deriveKeysAt\(/.test(text), `${rel} calls deriveKeysAt`).toBe(false);
    }
  });

  it('no file outside src/keys/ references the deriveKeysAt token (Task 016)', () => {
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel.startsWith('keys/')) continue;
      if (rel === 'wasm/port.ts' || rel === 'wasm/realPort.ts' || rel === 'wasm/fakePort.ts' || rel === 'wasm/types.ts') continue;
      expect(read(p).includes('deriveKeysAt'), `${rel} references deriveKeysAt`).toBe(false);
    }
  });

  it('the port is the only place the generated vault_wasm.js is imported outside the parity suites', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'wasm/realPort.ts') continue;
      if (rel === 'wasm/vaultWasm.ts') continue; // the byte-frozen loader
      if (rel.startsWith('wasm/parity/')) continue; // byte-frozen parity harness
      if (/\.test\.(ts|tsx)$/.test(rel)) continue;
      expect(/generated\/vault_wasm\.js/.test(read(p)), `${rel} imports generated vault_wasm.js`).toBe(false);
    }
  });

  it('no forbidden consensus-implementation tokens in the app-logic tree (src/** except the WASM port seam, the frozen BIP-340 crypto, and tests)', () => {
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      // The WASM port seam mirrors the frozen binding contracts verbatim
      // (response field names like `sighash`/`witnessItems` are opaque
      // strings the app passes through; they are not an implementation). The
      // frozen BIP-340 exception and the test/parity files are exempt.
      if (rel.startsWith('wasm/')) continue;
      if (rel.startsWith('crypto/')) continue;
      const text = read(p);
      for (const tok of ['bech32', 'bip39', 'bip32', 'bip86', 'taproot', 'sighash', 'tweak', 'merkle', 'witness', 'scriptSig', 'nSequence']) {
        expect(text.toLowerCase().includes(tok), `${relative(SRC, p)} implements ${tok}`).toBe(false);
      }
      // `csvBlocks`-style local recomputation: no blocksRemaining arithmetic.
      expect(/csvBlocks/.test(text), `${relative(SRC, p)} recomputes csvBlocks`).toBe(false);
    }
  });

  it('no raw-transaction parser anywhere in src/** (Task 016 temptation 3)', () => {
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      const text = read(p);
      expect(/rawTransactionHex\s*[\n ]*/.test(text) && /consensus::deserialize|deserialize\(/.test(text), `${rel} parses a raw transaction`).toBe(false);
      // No field access on a decoded transaction's outputs.
      expect(/rawTransactionHex/.test(text) && /\boutputs?\b/.test(text), `${rel} reads decoded outputs`).toBe(false);
    }
  });

  it('no code displays or persists the Regtest-hardcoded derive_keys address (Task 016 temptation 1)', () => {
    // `derive_keys`'s address is Regtest-hardcoded upstream (a discovered
    // defect this task does not fix), so the app must never surface it. The
    // raw binding is called only from the real port; assert no other module
    // invokes `derive_keys(` and that the address fields returned by the
    // shared derivation are never used as an app address.
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'wasm/realPort.ts' || rel.startsWith('wasm/parity/')) continue;
      expect(read(p).includes('derive_keys('), `${rel} calls derive_keys`).toBe(false);
    }
    // The fake port's deriveKeys result is the golden fixture table; its
    // `.address` fields are part of the fixture and are not app-consumed.
    const session = read(join(SRC, 'keys/session.ts'));
    expect(session.includes('.address')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Task 018 source-level gates (frozen prohibitions, watch-only contract, the
// storage-reset contract, the schema note, and secret hygiene).
// ---------------------------------------------------------------------------

describe('Task 018 source-level gates', () => {
  const RECOVERY = read(join(SRC, 'state/recovery.ts'));

  it('the import path never reads vaultId/policyId/manifestHash off a manifest export entry before verify_manifest round-trips it', () => {
    // The written manifest row reads identity ONLY from the recomputed
    // `verify_manifest` response.
    expect(RECOVERY.includes('vaultId: m.verified.vaultId')).toBe(true);
    expect(RECOVERY.includes('policyId: m.verified.policyId')).toBe(true);
    expect(RECOVERY.includes('manifestHash: m.verified.manifestHash')).toBe(true);
    // `entry.policyId` / `entry.manifestHash` are never read at all, and
    // `entry.vaultId` appears exactly at the four explicitly-frozen
    // correlation sites (the per-manifest rejection record, the disagreement
    // record, and the two lines feeding them) — all after verifyManifest has
    // run in the same code path, and never as a written identity.
    expect(RECOVERY.includes('entry.policyId')).toBe(false);
    expect(RECOVERY.includes('entry.manifestHash')).toBe(false);
    const entryVaultIdUses = RECOVERY.match(/entry\.vaultId/g) ?? [];
    expect(entryVaultIdUses.length).toBe(4);
    // No indexed access into the payload's manifests array ahead of the loop.
    expect(RECOVERY.includes('payload.manifests[')).toBe(false);
  });

  it('no new function duplicates reRegister guardian-registration logic; restore calls the existing reRegister', () => {
    // `registerVault` is the guardian registration call; its only legitimate
    // home is reconciliation.ts's reRegister (and tests). The recovery engine
    // contacts the guardian only through its `reRegister` dependency.
    for (const p of sourceFiles(true)) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'state/reconciliation.ts') continue;
      if (rel.startsWith('api/__tests__/')) continue;
      const text = read(p);
      expect(text.includes('registerVault({'), `${rel} calls registerVault outside reRegister`).toBe(false);
    }
    expect(RECOVERY.includes('registerVault')).toBe(false);
    expect(RECOVERY.includes('allocateRecovery')).toBe(false);
    expect(RECOVERY.includes('reRegister')).toBe(true);
  });

  it("withdraw.ts's alarm-detection function is untouched: it contains no watchOnly reference and still owns the unattributed detector", () => {
    const withdraw = read(join(SRC, 'state/withdraw.ts'));
    // The only watchOnly references are the allowed structural gates
    // (assertPreconditions, speedUp, cancelGuardian).
    const watchOnlyUses = withdraw.match(/watchOnly/g) ?? [];
    expect(watchOnlyUses.length).toBeLessThanOrEqual(4);
    // detectUnattributed is byte-unchanged in its alarm semantics: extract it
    // and assert it has no watchOnly and keeps the frozen copy.
    const idx = withdraw.indexOf('async detectUnattributed(');
    expect(idx).toBeGreaterThan(-1);
    const body = withdraw.slice(idx, withdraw.indexOf('  /** The guardian-cancel availability rule', idx));
    expect(body.includes('watchOnly')).toBe(false);
    expect(body.includes('unattributed_transition_detected')).toBe(true);
    expect(body.includes('A withdrawal you did not start on this device')).toBe(true);
  });

  it('the export path never opens a transaction against the seedEnvelope or settings stores', () => {
    // recovery.ts (the only file with the export path) never names the two
    // excluded stores as transaction targets; it reads the envelope/settings
    // only through their repositories (for the reset preservation), never via
    // a raw objectStore transaction.
    expect(RECOVERY.includes("objectStore('seedEnvelope')")).toBe(false);
    expect(RECOVERY.includes("objectStore('settings')")).toBe(false);
    expect(RECOVERY.includes("'seedEnvelope'")).toBe(false);
  });

  it('deleteVaultDatabases is called from nowhere outside the reset action and test files', () => {
    for (const p of sourceFiles()) {
      const rel = relative(SRC, p).split(sep).join('/');
      if (rel === 'state/recovery.ts') continue;
      if (rel === 'db/connection.ts') continue; // the definition itself
      if (/\.test\.(ts|tsx)$/.test(rel)) continue;
      if (rel.endsWith('TestSupport.ts')) continue; // test support
      expect(read(p).includes('deleteVaultDatabases('), `${rel} calls deleteVaultDatabases`).toBe(false);
    }
    // The production caller passes the current network only (never both).
    expect(RECOVERY.includes('deleteVaultDatabases(this.deps.network)')).toBe(true);
  });

  it('SCHEMA_VERSION stays 5 and createStores/createDraftStore/createWithdrawStores/createDepositStore are byte-unmodified (Task 025 adds only the createSpendingReceiptStore step)', () => {
    const conn = read(join(SRC, 'db/connection.ts'));
    expect(conn.includes('export const SCHEMA_VERSION = 5;')).toBe(true);
    const { createHash } = require('node:crypto') as typeof import('node:crypto');
    const fn = (name: string): string => {
      const m = conn.match(new RegExp(`function ${name}\\([^)]*\\): void \\{.*?\\n\\}`, 's'));
      if (!m) throw new Error(`function ${name} not found`);
      return createHash('sha256').update(m[0]).digest('hex');
    };
    expect(fn('createStores')).toBe('54fce5907b17f185f29b93f5ef643851ca8633e231cddb410696535d273306f0');
    expect(fn('createDraftStore')).toBe('8660455e6d66e35e865882467dd99fc52f05cfef2f129b2969abdb607f863c45');
    expect(fn('createWithdrawStores')).toBe('e1625622cad0396bc5205d4adce0a0937c5daa7b549e76a90e7ec4de188aabc2');
    // Task 020's schema v4 adds the ONE `depositSessions` store via the
    // appended `case 3:` step; the three prior steps are byte-unmodified above.
    expect(/oldVersion <= 3/.test(conn)).toBe(true);
    expect(fn('createDepositStore')).toBe('b36d3e9b0e13b37b79c9e1a1262596fbc0ff761e73bf58ccbf2a8bca142172af');
    expect(conn.includes("createIndex('byIngressScript', 'ingressScriptPubKey', { unique: true })")).toBe(true);
    // Task 025's schema v5 adds the ONE `spendingReceipts` store via the
    // appended `case 4:` step; the four prior steps are byte-unmodified above.
    expect(/oldVersion <= 4/.test(conn)).toBe(true);
    expect(fn('createSpendingReceiptStore')).toBeDefined();
    expect(conn.includes("createIndex('byScriptPubKey', 'scriptPubKey', { unique: true })")).toBe(true);
  });

  it('RecoveryKitPayload contains no feeReserveBirthdayHeight field (the frozen birthday rule, type-level)', () => {
    const kit = read(join(SRC, 'keys/recoveryKit.ts'));
    expect(kit.includes('feeReserveBirthdayHeight')).toBe(false);
    // The import path never reads or re-derives a fee-reserve birthday.
    expect(RECOVERY.includes('feeReserveBirthdayHeight')).toBe(false);
  });

  it('the recovery kit format adds no QR, compression, or archive dependency, and the payload uses the frozen base64 helper', () => {
    const kit = read(join(SRC, 'keys/recoveryKit.ts'));
    expect(kit.includes('btoa(')).toBe(false);
    expect(kit.includes('atob(')).toBe(false);
    expect(kit.includes("from 'qrcode'")).toBe(false);
    expect(kit.includes('gzip')).toBe(false);
    expect(kit.includes('pako')).toBe(false);
    // The kit's AAD prefix is distinct from the seed envelope's.
    expect(kit.includes('latch-recovery-kit/v1')).toBe(true);
  });
});
