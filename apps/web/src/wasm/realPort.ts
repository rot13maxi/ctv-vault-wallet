// The real WASM port: delegates to the byte-frozen `src/wasm/vaultWasm.ts`
// loader (`ensureWasm`) and the checked generated bindings (Task 015 frozen
// WASM port contract). The generated module and the loader are imported
// DYNAMICALLY so they land in a separate chunk that the index.html entry chunk
// never statically imports — a frozen build-level invariant.
//
// `ensure()` is lazy and idempotent; the 2.12 MB WASM payload is instantiated
// only on first need. Every binding returns a JSON string; the port parses it,
// branches on `ok`, and converts a failure into a typed `WasmError`.

import type { WasmPort } from './port';
import { WasmError, ContractViolation } from './port';
import type {
  VerifyManifestResult,
  DeriveKeysResult,
  DeriveKeysAtResult,
  SeedMatchResult,
  ObserveResult,
  ObservationConfigJson,
  ObservedOutputJson,
  CompiledGraphJson,
  BuildManifestResult,
  VaultPlanResult,
  SignTransitionResult,
  P2aChildResult,
  CompileBucketResult,
  CompileDepositResult,
  SignDepositSweepResult,
  AddressToScriptPubKeyResult,
  GenerateMnemonicResult,
  PlanAndSignSpendResult,
} from './types';

interface Bindings {
  version_info: () => string;
  verify_manifest: (s: string) => string;
  observe_observation: (a: string, b: string, c: string, d: string) => string;
  derive_keys: (a: string, b: string) => string;
  derive_keys_at: (a: string, b: string, c: string) => string;
  seed_match: (a: string, b: string, c: string) => string;
  compile_two_stage_graph: (s: string) => string;
  build_manifest: (a: string, b: string, c: string) => string;
  vault_plan: (a: string) => string;
  sign_transition_at: (a: string, b: string, c: string, d: string) => string;
  plan_and_sign_p2a_child_at: (a: string, b: string, c: string, d: string) => string;
  compile_bucket: (a: string) => string;
  compile_deposit: (a: string) => string;
  sign_deposit_sweep: (a: string, b: string, c: string) => string;
  address_to_script_pubkey: (a: string) => string;
  generate_mnemonic: () => string;
  plan_and_sign_spend: (a: string, b: string, c: string) => string;
}

let bindings: Bindings | null = null;
let loader: { ensureWasm: () => Promise<unknown> } | null = null;
let loadingPromise: Promise<{ b: Bindings; ensureWasm: () => Promise<unknown> }> | null = null;

async function loaded(): Promise<{ b: Bindings; ensureWasm: () => Promise<unknown> }> {
  if (!bindings || !loader) {
    if (!loadingPromise) {
      // Idempotent under concurrent callers: only one import runs.
      loadingPromise = (async () => {
        const [b, l] = await Promise.all([
          import('./generated/vault_wasm.js'),
          import('./vaultWasm'),
        ]);
        bindings = b as unknown as Bindings;
        loader = { ensureWasm: l.ensureWasm };
        return { b: bindings, ensureWasm: loader.ensureWasm };
      })();
    }
    await loadingPromise;
  }
  return { b: bindings!, ensureWasm: loader!.ensureWasm };
}

function parseResult(operation: string, raw: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ContractViolation(`${operation} returned non-JSON`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new ContractViolation(`${operation} returned a non-object`);
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.ok !== 'boolean') {
    throw new ContractViolation(`${operation} missing ok field`);
  }
  if (obj.ok === false) {
    const error = typeof obj.error === 'string' ? obj.error : 'unknown wasm failure';
    throw new WasmError(operation, error);
  }
  return obj;
}

function validateConfig(operation: string, config: ObservationConfigJson): void {
  if (
    !Number.isInteger(config.protectionDepth) ||
    config.protectionDepth < 1 ||
    config.protectionDepth > 100
  ) {
    throw new WasmError(operation, 'invalid config');
  }
  if (typeof config.chainDataComplete !== 'boolean') {
    throw new WasmError(operation, 'invalid config');
  }
}

export const realWasmPort: WasmPort = {
  async ensure(): Promise<void> {
    const { ensureWasm } = await loaded();
    await ensureWasm();
  },

  async versionInfo(): Promise<{ coreVersion: string; capabilities: string[] }> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    // `version_info` returns `{coreVersion, capabilities}` directly (no `ok`
    // wrapper) — it is not a task-result binding.
    const parsed: unknown = JSON.parse(b.version_info());
    const obj = (parsed ?? {}) as Record<string, unknown>;
    return {
      coreVersion: typeof obj.coreVersion === 'string' ? obj.coreVersion : '',
      capabilities: Array.isArray(obj.capabilities) ? (obj.capabilities as string[]) : [],
    };
  },

  async verifyManifest(manifestJson: string): Promise<VerifyManifestResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('verifyManifest', b.verify_manifest(manifestJson));
    return {
      ok: true,
      policyId: String(obj.policyId),
      vaultId: String(obj.vaultId),
      manifestHash: String(obj.manifestHash),
    };
  },

  async observe(
    manifestJson: string,
    config: ObservationConfigJson,
    events: unknown[],
    observedOutput: ObservedOutputJson | null,
  ): Promise<ObserveResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    validateConfig('observe', config);
    const raw = b.observe_observation(
      manifestJson,
      JSON.stringify(config),
      JSON.stringify(events),
      observedOutput === null ? 'null' : JSON.stringify(observedOutput),
    );
    const obj = parseResult('observe', raw);
    return {
      viewState: String(obj.viewState),
      summary: obj.summary,
      rescanPlan: obj.rescanPlan as ObserveResult['rescanPlan'],
      timeline: Array.isArray(obj.timeline) ? obj.timeline : [],
      fundingOutputVerified: obj.fundingOutputVerified === true,
      fundingOutputError: typeof obj.fundingOutputError === 'string' ? obj.fundingOutputError : null,
    };
  },

  async deriveKeys(mnemonic: string, passphrase: string): Promise<DeriveKeysResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('deriveKeys', b.derive_keys(mnemonic, passphrase));
    return {
      ok: true,
      masterFingerprint: String(obj.masterFingerprint),
      keys: Array.isArray(obj.keys) ? (obj.keys as DeriveKeysResult['keys']) : [],
    };
  },

  async deriveKeysAt(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<DeriveKeysAtResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('deriveKeysAt', b.derive_keys_at(mnemonic, passphrase, requestJson));
    return {
      ok: true,
      masterFingerprint: String(obj.masterFingerprint),
      network: String(obj.network),
      keys: Array.isArray(obj.keys) ? (obj.keys as DeriveKeysAtResult['keys']) : [],
    };
  },

  /** `compile_two_stage_graph` is the one binding whose failure shape is
   * `{"error": ...}` and NOT `{"ok": false, ...}` (Task 015 recorded the
   * asymmetry). A response containing an `error` key becomes a `WasmError`;
   * a response containing neither `error` nor the expected
   * `states`/`transitions` keys is a `ContractViolation`. */
  async compileGraph(requestJson: string): Promise<CompiledGraphJson> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const raw = b.compile_two_stage_graph(requestJson);
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new ContractViolation('compileGraph returned non-JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new ContractViolation('compileGraph returned a non-object');
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.error === 'string') {
      throw new WasmError('compileGraph', obj.error);
    }
    if (!Array.isArray(obj.states) || !Array.isArray(obj.transitions)) {
      throw new ContractViolation('compileGraph missing states/transitions keys');
    }
    return obj as CompiledGraphJson;
  },

  async buildManifest(
    requestJson: string,
    originsJson: string,
    metadataJson: string,
  ): Promise<BuildManifestResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('buildManifest', b.build_manifest(requestJson, originsJson, metadataJson));
    return {
      ok: true,
      policyId: String(obj.policyId),
      vaultId: String(obj.vaultId),
      manifestHash: String(obj.manifestHash),
      canonicalHex: String(obj.canonicalHex),
      manifestJson: String(obj.manifestJson),
    };
  },

  async seedMatch(
    manifestJson: string,
    mnemonic: string,
    passphrase: string,
  ): Promise<SeedMatchResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('seedMatch', b.seed_match(manifestJson, mnemonic, passphrase));
    return { ok: true, report: obj.report };
  },

  async vaultPlan(manifestJson: string): Promise<VaultPlanResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('vaultPlan', b.vault_plan(manifestJson));
    return {
      ok: true,
      vaultId: String(obj.vaultId),
      policyId: String(obj.policyId),
      manifestHash: String(obj.manifestHash),
      graph: (obj.graph as Record<string, unknown>) ?? {},
    };
  },

  async signTransitionAt(
    manifestJson: string,
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<SignTransitionResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult(
      'signTransitionAt',
      b.sign_transition_at(manifestJson, mnemonic, passphrase, requestJson),
    );
    return {
      ok: true,
      transition: String(obj.transition),
      state: String(obj.state),
      leaf: String(obj.leaf),
      path: String(obj.path),
      txid: String(obj.txid),
      signedRawHex: String(obj.signedRawHex),
      tapleafHash: String(obj.tapleafHash),
      sighash: String(obj.sighash),
      signature: String(obj.signature),
      witnessItems: Array.isArray(obj.witnessItems)
        ? (obj.witnessItems as string[])
        : [],
      signedWeightWu: Number(obj.signedWeightWu),
      signedVsize: Number(obj.signedVsize),
    };
  },

  async planAndSignP2aChildAt(
    manifestJson: string,
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<P2aChildResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult(
      'planAndSignP2aChildAt',
      b.plan_and_sign_p2a_child_at(manifestJson, mnemonic, passphrase, requestJson),
    );
    const plan = (obj.plan ?? {}) as P2aChildResult['plan'];
    return {
      ok: true,
      transition: String(obj.transition),
      plan,
      childHex: typeof obj.childHex === 'string' ? obj.childHex : undefined,
      childTxid: typeof obj.childTxid === 'string' ? obj.childTxid : undefined,
      signatures: Array.isArray(obj.signatures) ? (obj.signatures as string[]) : undefined,
      signedWeightWu: typeof obj.signedWeightWu === 'number' ? obj.signedWeightWu : undefined,
      signedVsize: typeof obj.signedVsize === 'number' ? obj.signedVsize : undefined,
    };
  },

  async compileBucket(requestJson: string): Promise<CompileBucketResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('compileBucket', b.compile_bucket(requestJson));
    return {
      ok: true,
      buckets: Array.isArray(obj.buckets) ? (obj.buckets as CompileBucketResult['buckets']) : [],
      remainderSat: Number(obj.remainderSat ?? 0),
    };
  },

  async compileDeposit(requestJson: string): Promise<CompileDepositResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('compileDeposit', b.compile_deposit(requestJson));
    return {
      ok: true,
      sweep:
        obj.sweep === null || obj.sweep === undefined
          ? null
          : {
              unsignedHex: String((obj.sweep as Record<string, unknown>).unsignedHex),
              txid: String((obj.sweep as Record<string, unknown>).txid),
              feeSat: Number((obj.sweep as Record<string, unknown>).feeSat),
            },
      buckets: Array.isArray(obj.buckets) ? (obj.buckets as CompileDepositResult['buckets']) : [],
    };
  },

  async signDepositSweep(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<SignDepositSweepResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('signDepositSweep', b.sign_deposit_sweep(requestJson, mnemonic, passphrase));
    return {
      ok: true,
      signedHex: String(obj.signedHex),
      txid: String(obj.txid),
      signatures: Array.isArray(obj.signatures) ? (obj.signatures as string[]) : [],
    };
  },

  async addressToScriptPubKey(requestJson: string): Promise<AddressToScriptPubKeyResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('addressToScriptPubKey', b.address_to_script_pubkey(requestJson));
    return {
      ok: true,
      scriptPubKey: String(obj.scriptPubKey),
      addressType: String(obj.addressType) as AddressToScriptPubKeyResult['addressType'],
    };
  },

  async generateMnemonic(): Promise<GenerateMnemonicResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult('generateMnemonic', b.generate_mnemonic());
    return {
      ok: true,
      mnemonic: String(obj.mnemonic),
    };
  },

  async planAndSignSpend(
    mnemonic: string,
    passphrase: string,
    requestJson: string,
  ): Promise<PlanAndSignSpendResult> {
    const { b, ensureWasm } = await loaded();
    await ensureWasm();
    const obj = parseResult(
      'planAndSignSpend',
      b.plan_and_sign_spend(requestJson, mnemonic, passphrase),
    );
    const planObj = (obj.plan ?? {}) as Record<string, unknown>;
    const plan = {
      selectedInputs: Array.isArray(planObj.selectedInputs)
        ? (planObj.selectedInputs as string[])
        : [],
      destinationSat: Number(planObj.destinationSat),
      changeSat: Number(planObj.changeSat),
      hasChangeOutput: planObj.hasChangeOutput === true,
      feeSat: Number(planObj.feeSat),
      expectedSignedWeightWu: Number(planObj.expectedSignedWeightWu),
      expectedSignedVsize: Number(planObj.expectedSignedVsize),
      effectiveTargetSatPerVbyte: Number(planObj.effectiveTargetSatPerVbyte),
    };
    return {
      ok: true,
      plan,
      signedHex: typeof obj.signedHex === 'string' ? obj.signedHex : undefined,
      txid: typeof obj.txid === 'string' ? obj.txid : undefined,
      signatures: Array.isArray(obj.signatures) ? (obj.signatures as string[]) : undefined,
      signedWeightWu:
        typeof obj.signedWeightWu === 'number' ? Number(obj.signedWeightWu) : undefined,
      signedVsize: typeof obj.signedVsize === 'number' ? Number(obj.signedVsize) : undefined,
    };
  },
};
