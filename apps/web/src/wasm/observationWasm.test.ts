// Real generated-browser/WASM observation parity test (Task 012).
//
// Loads the actual Rust `vault-core` observation reducer compiled to WASM via
// the checked-in wasm-bindgen bindings (a real browser uses
// `src/wasm/vaultWasm.ts`), and proves native/WASM parity:
//   * every golden scenario replayed through the real WASM reducer produces the
//     identical view state, summary JSON, and rescan-plan JSON as the checked
//     native golden fixture;
//   * a non-golden manifest produces a deterministic result that differs from
//     the golden manifest;
//   * at least three ignore/rejection cases (unwatched txid, stale block hint,
//     protection_depth 0, genesis disconnect) yield the frozen outcomes.
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import init, { observe_observation, build_manifest } from './generated/vault_wasm.js';
import observationGolden from '../../../../crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json';

const GOLDEN_REQUEST = JSON.stringify({
  request: {
    network: 'regtest',
    protectedOutpoint:
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0',
    protectedAmountSat: 250000,
    spendingScriptPubKey: '00142222222222222222222222222222222222222222',
    safetyScriptPubKey: '00141111111111111111111111111111111111111111',
    withdrawalKey:
      '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    phoneCancelKey:
      'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
    guardianCancelKey:
      'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    cooling1DelayBlocks: 3,
    cooling2DelayBlocks: 3,
    beginFallbackFeeSat: 1000,
    cooling1AdvanceFallbackFeeSat: 1000,
    cooling2AdvanceFallbackFeeSat: 1000,
    protectedPanicFallbackFeeSat: 1000,
    cooling1PanicFallbackFeeSat: 1000,
    cooling2PanicFallbackFeeSat: 1000,
  },
});

const GOLDEN_ORIGINS = JSON.stringify({
  withdrawal: { masterFingerprint: '01020304', path: "m/86'/1'/0'/3/7" },
  phoneCancel: { masterFingerprint: '01020304', path: "m/86'/1'/0'/4/7" },
  spendingDestination: { masterFingerprint: '55667788', path: "m/86'/1'/0'/2/7" },
  safetyDestination: null,
});
const GOLDEN_METADATA = JSON.stringify({
  createdAtUnixMs: 1720000000000,
  birthdayHeight: 0,
  label: 'golden manifest vault',
});

const NON_GOLDEN_REQUEST = JSON.stringify({
  request: {
    network: 'regtest',
    protectedOutpoint:
      'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:1',
    protectedAmountSat: 500000,
    spendingScriptPubKey: '00143333333333333333333333333333333333333333',
    safetyScriptPubKey: '00144444444444444444444444444444444444444444',
    withdrawalKey:
      '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
    phoneCancelKey:
      'c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5',
    guardianCancelKey:
      'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9',
    cooling1DelayBlocks: 10,
    cooling2DelayBlocks: 20,
    beginFallbackFeeSat: 2000,
    cooling1AdvanceFallbackFeeSat: 3000,
    cooling2AdvanceFallbackFeeSat: 4000,
    protectedPanicFallbackFeeSat: 2500,
    cooling1PanicFallbackFeeSat: 3500,
    cooling2PanicFallbackFeeSat: 4500,
  },
});

function wasmPath(): string {
  const candidates = [
    path.join(__dirname, 'generated', 'vault_wasm_bg.wasm'),
    path.join(process.cwd(), 'src', 'wasm', 'generated', 'vault_wasm_bg.wasm'),
  ];
  const found = candidates.find((p) => existsSync(p));
  if (!found) throw new Error('could not locate vault_wasm_bg.wasm');
  return found;
}

const wasmBytes = readFileSync(wasmPath());
await init({ module_or_path: wasmBytes });

function goldenManifestJson(): string {
  const built = JSON.parse(build_manifest(GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA));
  expect(built.ok).toBe(true);
  return built.manifestJson;
}

const manifestJson = goldenManifestJson();

describe('WASM observation parity', () => {
  it('replays every golden scenario identically to the native fixture', () => {
    const scenarios = (observationGolden as any).scenarios;
    expect(scenarios.length).toBe(9);
    for (const scenario of scenarios) {
      const name: string = scenario.name;
      const configJson = JSON.stringify(scenario.config);
      const eventsJson = JSON.stringify(scenario.events);
      const observedJson = scenario.observedOutput
        ? JSON.stringify(scenario.observedOutput)
        : 'null';
      const raw = observe_observation(manifestJson, configJson, eventsJson, observedJson);
      const v = JSON.parse(raw);
      expect(v.ok, `${name}: ${raw}`).toBe(true);
      // View state parity.
      expect(v.viewState, name).toBe(scenario.finalViewState);
      // Summary parity (final per-event summary).
      const steps = scenario.steps as any[];
      if (steps.length > 0) {
        expect(v.summary, name).toEqual(steps[steps.length - 1].summary);
      }
      // Rescan-plan parity.
      expect(v.rescanPlan, name).toEqual((observationGolden as any).rescanPlan.fromHeight0);
      // Timeline length equals the number of events.
      expect(v.timeline.length, name).toBe(scenario.events.length);
    }
  });

  it('replays a non-golden manifest deterministically and differs from the golden manifest', () => {
    const built = JSON.parse(build_manifest(NON_GOLDEN_REQUEST, GOLDEN_ORIGINS, GOLDEN_METADATA));
    expect(built.ok).toBe(true);
    const nonGoldenManifest = built.manifestJson;
    const configJson = JSON.stringify({ protectionDepth: 1, chainDataComplete: true });
    const eventsJson = JSON.stringify([
      {
        type: 'transactionMempoolSeen',
        txid: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      },
    ]);
    const a = observe_observation(nonGoldenManifest, configJson, eventsJson, 'null');
    const b = observe_observation(nonGoldenManifest, configJson, eventsJson, 'null');
    expect(a).toBe(b);
    const va = JSON.parse(a);
    expect(va.ok).toBe(true);
    expect(va.viewState).toBe('securing_mempool');
    // The non-golden plan differs from the golden plan (different vault id /
    // funding outpoint).
    const golden = JSON.parse(
      observe_observation(manifestJson, configJson, eventsJson, 'null'),
    );
    expect(va.rescanPlan.vaultId).not.toBe(golden.rescanPlan.vaultId);
    expect(va.rescanPlan.fundingOutpoint).not.toBe(golden.rescanPlan.fundingOutpoint);
  });

  it('returns the frozen outcomes for ignore/rejection cases', () => {
    const configJson = JSON.stringify({ protectionDepth: 1, chainDataComplete: true });

    // 1. Unwatched txid -> ignored:notWatched, draft unchanged.
    let raw = observe_observation(
      manifestJson,
      configJson,
      JSON.stringify([{ type: 'transactionMempoolSeen', txid: 'ff'.repeat(32) }]),
      'null',
    );
    let v = JSON.parse(raw);
    expect(v.ok).toBe(true);
    expect(v.viewState).toBe('draft');
    expect(v.timeline[0].outcome.outcome).toBe('ignored');
    expect(v.timeline[0].outcome.reason).toBe('notWatched');

    // 2. Stale block hint -> ignored:staleBlockHint, tip unchanged.
    raw = observe_observation(
      manifestJson,
      configJson,
      JSON.stringify([
        { type: 'blockConnected', height: 100, blockHash: 'aa'.repeat(32) },
        { type: 'blockConnected', height: 100, blockHash: 'bb'.repeat(32) },
      ]),
      'null',
    );
    v = JSON.parse(raw);
    expect(v.timeline[1].outcome.reason).toBe('staleBlockHint');
    expect(v.summary.tipHeight).toBe(100);

    // 3. protection_depth 0 -> typed rejection.
    raw = observe_observation(
      manifestJson,
      JSON.stringify({ protectionDepth: 0, chainDataComplete: true }),
      '[]',
      'null',
    );
    v = JSON.parse(raw);
    expect(v.ok).toBe(false);
    expect(v.error).toMatch(/protection_depth/);

    // 4. Genesis disconnect -> ignored:genesisDisconnect.
    raw = observe_observation(
      manifestJson,
      configJson,
      JSON.stringify([
        { type: 'blockDisconnected', height: 0, blockHash: 'cc'.repeat(32) },
      ]),
      'null',
    );
    v = JSON.parse(raw);
    expect(v.timeline[0].outcome.reason).toBe('genesisDisconnect');
  });
});
