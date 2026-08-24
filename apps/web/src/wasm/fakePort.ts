// The deterministic fake WASM port (Task 015 frozen WASM port contract,
// extended by Task 016 with the three new bindings).
//
// A test double driven by the checked fixtures: the golden observation fixture
// supplies the rescan plan (the 14 watch targets are the ONLY source of watch
// targets in the app), and the golden signing fixture supplies the frozen test
// mnemonic's fingerprint. Every component, repository, state, and
// reconciliation test runs against this fake; the port's REAL implementation
// is proven by the required real-Chromium tests and the byte-frozen parity
// suites.
//
// The fake mirrors the real port's `ok`-branching, config validation, typed
// `WasmError`, and lazy `ensure()` (each method counts an `ensure()` call, so
// tests can assert WASM is never instantiated on initial render).
//
// Task 016 additions (all three new bindings):
//   * `deriveKeysAt` — returns the checked derivation fixtures for the frozen
//     test mnemonic (the shared account-0 roles-0..5 indices 0/7 table plus
//     the wallet-facing roles 2/3/4 at indices 0..2 and the account-1 role-2
//     safety keys), mirroring the real binding's bounds rejections with
//     distinct messages and selecting the address encoding by `network`.
//   * `compileGraph` — models the frozen prevout-blindness property: the
//     Protected script/address are a pure function of the request (the
//     `spendingScriptPubKey`), stable across different `protectedOutpoint`
//     values. Every OTHER field is poisoned (`__POISON__`) so a test can
//     assert the draft-compile discard rule holds.
//   * `buildManifest` — returns a manifest document whose advisory
//     `graph.states[0].scriptPubKey` byte-equals `compileGraph`'s (the
//     prevout-blindness assertion), with deterministic identifiers. A
//     `protectScriptMismatch` knob forces a different script at promotion so
//     the runtime `ContractViolation` is testable.
//
// The fake's seed-matching report is shaped exactly like the real binding's so
// the promotion seed-match gate is exercised; `seedMatchViolation` lets a test
// violate each of the six required conditions in turn.

import { WasmError } from './port';
import type { WasmPort } from './port';
import type {
  VerifyManifestResult,
  DeriveKeysResult,
  DeriveKeysAtResult,
  DeriveKeysAtRequestEntry,
  DeriveKeysAtKeyRow,
  SeedMatchResult,
  ObserveResult,
  ObservationConfigJson,
  ObservedOutputJson,
  CompiledGraphJson,
  BuildManifestResult,
} from './types';
import { sha256 } from '../crypto/sha256';

import observationGolden from '../../../../crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json';
import signingGolden from '../../../../crates/vault-core/tests/fixtures/signing/two_stage_signing_golden.json';
import graphGolden from '../../../../crates/vault-core/tests/fixtures/graph/two_stage_golden.json';
import type {
  VaultPlanResult,
  SignTransitionResult,
  P2aChildResult,
  P2aChildPlanJson,
  CompileBucketResult,
  CompileDepositResult,
  SignDepositSweepResult,
  DepositSweepInputJson,
  AddressToScriptPubKeyResult,
  GenerateMnemonicResult,
  PlanAndSignSpendResult,
} from './types';

export const GOLDEN_MNEMONIC = (
  signingGolden as { testMnemonic: { mnemonic: string } }
).testMnemonic.mnemonic;
export const GOLDEN_FINGERPRINT = (
  signingGolden as { testMnemonic: { masterFingerprint: string } }
).testMnemonic.masterFingerprint;

/** The fake's deterministic 24-word generation result (checksum-valid; the
 * real `vault-core::entropy_to_mnemonic` value for 32 zero bytes). Tests that
 * need REAL non-repeating generation drive the real binding (see the wasm
 * mnemonic test suite); the fake models the envelope shape only. */
export const FAKE_GENERATED_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
export const GOLDEN_POLICY_ID =
  '3a738adaef45b648cce9d96ddd8eb8ee14b4204df179348f9e0d0d6952bd8c45';
export const GOLDEN_MANIFEST_HASH =
  '14b5271f607c65f3c6213ff5ec0e005e283646899b8ddab9a2117a7d0c88eece';

/** The poison marker placed in every draft-compile field the app must never
 * read (the draft-compile discard rule). */
const POISON = '__POISON__';

/** A checked derivation fixture for the frozen test mnemonic. */
interface Fixture {
  path: number[];
  xkey: string;
  spk: string;
  addrR: string;
  addrS: string;
}

/** The wallet-facing fixture table: account 0 roles 2/3/4 and account 1 role 2
 * at indices 0..2 (the shared-index allocation contract), plus the shared
 * account-0 roles 0..5 indices 0/7 table that must byte-match `derive_keys`.
 * Computed from the real `vault-core` derivation over the frozen mnemonic. */
const F: Record<string, Fixture> = {};
function fx(account: number, role: number, index: number, path: number[], xkey: string, spk: string, addrR: string, addrS: string): void {
  F[`${account}:${role}:${index}`] = { path, xkey, spk, addrR, addrS };
}

// Shared table (account 0, roles 0-5, indices 0 and 7) — byte-parity with the
// checked signing golden fixture.
fx(0,0,0,[2147483734,2147483649,2147483648,0,0],'55355ca83c973f1d97ce0e3843c85d78905af16b4dc531bc488e57212d230116','51203b82b2b2a9185315da6f80da5f06d0440d8a5e1457fa93387c2d919c86ec8786','bcrt1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqjeprhg','tb1p8wpt9v4frpf3tkn0srd97pksgsxc5hs52lafxwru9kgeephvs7rqlqt9zj');
fx(0,0,7,[2147483734,2147483649,2147483648,0,7],'abe1666b15dbd33d074a20517b0423045920e17186dc087954354c4840cb49f6','51202258f2d4637b2ca3fd27614868b33dee1a242b42582d5474f51730005fa99ce8','bcrt1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5qgzwrkc','tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz');
fx(0,1,0,[2147483734,2147483649,2147483648,1,0],'b10ac97f676cf1f3ccdacb0b78171282bbe94a94df143201700dc59bcc15f368','5120d73acf6667b7850e6e00e21bb4525a2c5e2d88956a3d2c35b0bc06f4b0df01bc','bcrt1p6uav7en8k7zsumsqugdmg5j6930zmzy4dg7jcddshsr0fvxlqx7qnc7l22','tb1p6uav7en8k7zsumsqugdmg5j6930zmzy4dg7jcddshsr0fvxlqx7q7p5els');
fx(0,1,7,[2147483734,2147483649,2147483648,1,7],'7222e772b1dfa03d90ddb97709c46a8167256021d7587b08ed49257d63962714','51204c5e627e500409010e65f889225965f48e3289efd293ae6be54b2562ef47491f','bcrt1pf30xyljsqsyszrn9lzyjykt97j8r9z0062f6u6l9fvjk9m68fy0skhj8xw','tb1pf30xyljsqsyszrn9lzyjykt97j8r9z0062f6u6l9fvjk9m68fy0smwcpn5');
fx(0,2,0,[2147483734,2147483649,2147483648,2,0],'e9caf5be2909e2a454c38a6b3b0093a551a0e57187c791296bef4bf46fb29097','51205a9910e1a646d90e410c637dcccfdb61d985b1b4a1e207201758a5e8516539e9','bcrt1pt2v3pcdxgmvsusgvvd7uen7mv8vctvd5583qwgqhtzj7s5t9885sfl0w2n','tb1pt2v3pcdxgmvsusgvvd7uen7mv8vctvd5583qwgqhtzj7s5t9885syx9glf');
fx(0,2,7,[2147483734,2147483649,2147483648,2,7],'985b7cbf9d2beb036b848211bc7388adec78eedd058013406550a398d5f299ef','5120eacb0453f8c0bd4141a05ab1df9b63145a949ef5ee0c11368284d5baf6902f96','bcrt1pat9sg5lccz75zsdqt2calxmrz3dff8h4acxpzd5zsn2m4a5s97tq2xjhag','tb1pat9sg5lccz75zsdqt2calxmrz3dff8h4acxpzd5zsn2m4a5s97tq8lc3gj');
fx(0,3,0,[2147483734,2147483649,2147483648,3,0],'efaa004948218ef7e330bf16eb0dee5e2eec74c5562477688e44dc1d8c623ff8','512017d8c7ad610402ce014e22f7d1efaa1b1ad51dc09bd3feb83d546ab2127c81f5','bcrt1pzlvv0ttpqspvuq2wytmarma2rvdd28wqn0flawpa234tyynus86s6dfp4k','tb1pzlvv0ttpqspvuq2wytmarma2rvdd28wqn0flawpa234tyynus86sh5r8qv');
fx(0,3,7,[2147483734,2147483649,2147483648,3,7],'e08252ce49c7d3ed3419460c23c3dfb0a019d66daca5fdf8940b2f693236215c','5120d91626768b9a6db980e0f68ca0492d0a0bb212f6c25747635852d748667285da','bcrt1pmytzva5tnfkmnq8q76x2qjfdpg9myyhkcft5wc6c2tt5senjshdqvmluv2','tb1pmytzva5tnfkmnq8q76x2qjfdpg9myyhkcft5wc6c2tt5senjshdqpz46es');
fx(0,4,0,[2147483734,2147483649,2147483648,4,0],'6d3499933a75c4ab1de189f3a1a5134f4a1ef555e95423f85aaee07e525e1807','5120abfb1cc6869402785a8b57994a88cf83fce95d93aceec5c0ab63c6fe2c489954','bcrt1p40a3e35xjsp8sk5t27v54zx0s07wjhvn4nhvts9tv0r0utzgn92qrfm6ue','tb1p40a3e35xjsp8sk5t27v54zx0s07wjhvn4nhvts9tv0r0utzgn92qws3ufr');
fx(0,4,7,[2147483734,2147483649,2147483648,4,7],'b41fc94d34b74a5d5d8976b356309f6baf9c65271796cea750073c29c0aca8b1','5120af1947fde846ee95d26b96ce221f3d66de2548e87823fdad26c7965f1ca16191','bcrt1p4uv50l0ggmhft5ntjm8zy8eavm0z2j8g0q3lmtfxc7t9789pvxgs89g4ly','tb1p4uv50l0ggmhft5ntjm8zy8eavm0z2j8g0q3lmtfxc7t9789pvxgs2uzn27');
fx(0,5,0,[2147483734,2147483649,2147483648,5,0],'c1ed0b2a2a90f0da94f36e7e03eb629caa2483dbd5c20982ff7794d2299c8e17','51208b504268fc91655226876fa3b0beb2576d2840ea36df6a918b83df219b18d9af','bcrt1p3dgyy68uj9j4yf58d73mp04j2akjss82xm0k4yvts00jrxccmxhsm2emz7','tb1p3dgyy68uj9j4yf58d73mp04j2akjss82xm0k4yvts00jrxccmxhsknnahy');
fx(0,5,7,[2147483734,2147483649,2147483648,5,7],'71b5fef296549d326580e2b95ea988134258fe07ead849ea1803ad20ebeda521','51203f7d534524f7cb1ca3b1a6d84baa572964ead18b985aca5c8949bf9ffcf20f94','bcrt1p8a74x3fy7l93ega35mvyh2jh99jw45vtnpdv5hyffxlell8jp72qqqa20g','tb1p8a74x3fy7l93ega35mvyh2jh99jw45vtnpdv5hyffxlell8jp72qdehv6j');
// Wallet-facing: account 0 roles 2/3/4 at indices 1 and 2.
fx(0,2,1,[2147483734,2147483649,2147483648,2,1],'c89c8287281f234f271edce22f11f759a3c2fe20421872db6a209297999343c8','5120c82e87c45ec2a097a36dbd03abbe30f979e627369f9b73b4c0bc5fb3b315e4ed','bcrt1peqhg03z7c2sf0gmdh5p6h03sl9u7vfekn7dh8dxqh30m8vc4unks3e4efa','tb1peqhg03z7c2sf0gmdh5p6h03sl9u7vfekn7dh8dxqh30m8vc4unksh47v59');
fx(0,3,1,[2147483734,2147483649,2147483648,3,1],'14e0369016b60b04d4ffa682e851eebe6ac47984cde550d08f93d60ed82694b7','5120fd4558b035565ef1915484d675b0bd81f673dabc7d1ed05ac17a545fdb75daa6','bcrt1pl4z43vp42e00ry25snt8tv9as8m88k4u050dqkkp0f29lkm4m2nqt6xfyj','tb1pl4z43vp42e00ry25snt8tv9as8m88k4u050dqkkp0f29lkm4m2nq48qytr');
fx(0,4,1,[2147483734,2147483649,2147483648,4,1],'5226b219321af85dd0e1b944af16d2845c2ae882cc44fc2d906ba6eb86058531','51207c58adfafb65096e7922a546e9b95a59027d67b21f056d40430051ebba111018','bcrt1p03v2m7hmv5yku7fz54rwnw26typ86eajruzk6szrqpg7hws3zqvqeqnyve','tb1p03v2m7hmv5yku7fz54rwnw26typ86eajruzk6szrqpg7hws3zqvmy5qx2');
fx(0,2,2,[2147483734,2147483649,2147483648,2,2],'120cd6b1f49f6b533935141f2f4a6f3080bc73029f56ef7b78edf1192751214e','51204c8de8b30d4c272fadd5e80f5a2c419fdb300b9f4805280d553ebb0141a1e535','bcrt1pfjx73vcdfsnjltw4aq845tzpnldnqzulfqzjsr2486aszsdpu56sf0l57k','tb1pfjx73vcdfsnjltw4aq845tzpnldnqzulfqzjsr2486aszsdpu56ss7ugwj');
fx(0,3,2,[2147483734,2147483649,2147483648,3,2],'af6be9dbafdd02e66f9f5c64a14c2d42e435008f205841c086b2265f45588366','512026c1409135e1759874ee45754798864e02730540452560a2e3adcdb98683f21c','bcrt1pymq5pyf4u96esa8wg4650xyxfcp8xp2qg5jkpghr4hxmnp5r7gwqjpfzuk','tb1pymq5pyf4u96esa8wg4650xyxfcp8xp2qg5jkpghr4hxmnp5r7gwq8g47fx');
fx(0,4,2,[2147483734,2147483649,2147483648,4,2],'29665fac5a538abc292df34089e301c13debfdc7bb89a31d3cd4e2c43ccc1d46','512005268d36b76e63c5feddb0692e3ac4a5788408d3cb10a7375fe253f2258caacf','bcrt1pq5ng6d4hde3utlkakp5juwky54uggzxnevg2wd6lufflyfvv4t8s5azktf','tb1pq5ng6d4hde3utlkakp5juwky54uggzxnevg2wd6lufflyfvv4t8sw3nq8j');
// Wallet-facing safety: account 1 role 2 at indices 0..2 (frozen reserved
// account for wallet-derived safety destinations).
fx(1,2,0,[2147483734,2147483649,2147483649,2,0],'dc5d2e2c849375bd82f2b528455d2fdef0f3360224edf2b1cc1b4b5bea41d733','5120c9e342ace4ae001da5769a91269893bea074c22e7157c1ac7c4d5f794227d7a6','bcrt1pe8359t8y4cqpmftkn2gjdxynh6s8fs3ww9turtruf40hjs3867nq5mz2zf','tb1pe8359t8y4cqpmftkn2gjdxynh6s8fs3ww9turtruf40hjs3867nqjx2p2e');
fx(1,2,1,[2147483734,2147483649,2147483649,2,1],'5759b2f7bd72df624f581f8fa971dcb256c2a7b30891cb882e2d4cda36047bf8','5120d080be6dabf3e3ce9914f8d92d3eb47baa84ee6381c2f71cd274ecc7c08716c4','bcrt1p6zqtumdt703uaxg5lrvj60450w4gfmnrs8p0w8xjwnkv0sy8zmzq8265pp','tb1p6zqtumdt703uaxg5lrvj60450w4gfmnrs8p0w8xjwnkv0sy8zmzqdy0xr8');
fx(1,2,2,[2147483734,2147483649,2147483649,2,2],'b91627cd1798b836c6e95fbb879b2a6155f788cf3e0f8fd4fb2a5945051b84a7','512035913c85eacad1738dc7232cab3e19bc1e0170ec7840b91445fc51be44500d9d','bcrt1pxkgnep02etgh8rw8yvk2k0sehs0qzu8v0pqtj9z9l3gmu3zspkws2ncxdy','tb1pxkgnep02etgh8rw8yvk2k0sehs0qzu8v0pqtj9z9l3gmu3zspkwst3h9xw');

const ROLE_NAMES = [
  'ingress-external',
  'ingress-change',
  'spending',
  'withdrawal',
  'phone-cancel',
  'fee-source',
];

/** Deterministic 64-hex pseudo key for unknown fixture entries (the fake is a
 * test double; unknown triples still derive deterministically). */
function pseudoKey(seed: string): string {
  let h = 0;
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  let x = h === 0 ? 1 : h;
  let out = '';
  for (let i = 0; i < 64; i++) {
    out += (x % 16).toString(16);
    x = (x * 48271) >>> 0;
    if (x === 0) x = 1;
  }
  return out;
}

function fixtureEntry(account: number, role: number, index: number, network: string): DeriveKeysAtKeyRow {
  const known = F[`${account}:${role}:${index}`];
  if (known) {
    return {
      account,
      role,
      roleName: ROLE_NAMES[role] ?? 'role',
      index,
      path: known.path,
      xOnlyPublicKey: known.xkey,
      p2trScriptPubKey: known.spk,
      address: network === 'signet' ? known.addrS : known.addrR,
    };
  }
  const xkey = pseudoKey(`acc:${account}:role:${role}:idx:${index}`);
  const path = [0x8000_0086, 0x8000_0001, account | 0x8000_0000, role, index];
  return {
    account,
    role,
    roleName: ROLE_NAMES[role] ?? 'role',
    index,
    path,
    xOnlyPublicKey: xkey,
    p2trScriptPubKey: `5120${xkey}`,
    address: `${network === 'signet' ? 'tb1p' : 'bcrt1p'}${xkey.slice(0, 58)}`,
  };
}

/** The fake mirrors the real binding's `derive_keys_at` bounds with distinct
 * messages. Returns the parsed network + validated request entries. */
function validateDeriveKeysAtRequest(requestJson: string): { network: string; keys: DeriveKeysAtRequestEntry[] } {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('deriveKeysAt', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  if (!('network' in obj)) {
    throw new WasmError('deriveKeysAt', 'missing request field: network');
  }
  const network = obj.network;
  if (network !== 'regtest' && network !== 'signet') {
    throw new WasmError('deriveKeysAt', 'network must be one of "regtest", "signet"');
  }
  if (!Array.isArray(obj.keys)) {
    throw new WasmError('deriveKeysAt', 'request field keys must be an array');
  }
  if (obj.keys.length === 0) {
    throw new WasmError('deriveKeysAt', 'request field keys must not be empty');
  }
  if (obj.keys.length > 32) {
    throw new WasmError('deriveKeysAt', `request field keys exceeds 32 entries (${obj.keys.length})`);
  }
  const out: DeriveKeysAtRequestEntry[] = [];
  obj.keys.forEach((raw, i) => {
    const e = raw as Record<string, unknown>;
    const requireEntry = (field: 'account' | 'role' | 'index'): number => {
      const v = e[field];
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
        throw new WasmError(
          'deriveKeysAt',
          `keys[${i}].${field} must be a non-negative integer`,
        );
      }
      return v;
    };
    const account = requireEntry('account');
    if (account >= 0x8000_0000) {
      throw new WasmError('deriveKeysAt', `keys[${i}].account must be < 0x80000000 (got ${account})`);
    }
    const role = requireEntry('role');
    if (role > 6) {
      throw new WasmError('deriveKeysAt', `keys[${i}].role must be a frozen role 0..=6 (got ${role})`);
    }
    const index = requireEntry('index');
    if (index >= 0x8000_0000) {
      throw new WasmError('deriveKeysAt', `keys[${i}].index must be < 0x80000000 (got ${index})`);
    }
    out.push({ account, role, index });
  });
  return { network, keys: out };
}

function parseGraphRequest(requestJson: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('compileGraph', 'invalid request JSON');
  }
  const root = value as Record<string, unknown>;
  const nested = root.request;
  const req = (typeof nested === 'object' && nested !== null ? nested : root) as Record<string, unknown>;
  if (typeof req.spendingScriptPubKey !== 'string') {
    throw new WasmError('compileGraph', 'missing request field: spendingScriptPubKey');
  }
  return req;
}

async function sha256hex(s: string): Promise<string> {
  const digest = await sha256(new TextEncoder().encode(s));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

function validateConfig(config: ObservationConfigJson): void {
  if (
    !Number.isInteger(config.protectionDepth) ||
    config.protectionDepth < 1 ||
    config.protectionDepth > 100
  ) {
    throw new WasmError('observe', 'invalid config');
  }
  if (typeof config.chainDataComplete !== 'boolean') {
    throw new WasmError('observe', 'invalid config');
  }
}

// ---------------------------------------------------------------------------
// Task 017 fake fixtures and validation helpers (mirroring the three new real
// bindings' contracts; every number is a checked fixture value, never
// computed).
// ---------------------------------------------------------------------------

/** The frozen signed-transition weight table (Task 011 golden fixture). */
const FROZEN_SIGNING_WEIGHTS: Record<string, { wu: number; vsize: number }> = {
  begin: { wu: 631, vsize: 158 },
  'advance-cooling1': { wu: 634, vsize: 159 },
  'advance-cooling2': { wu: 586, vsize: 147 },
  'panic-protected': { wu: 615, vsize: 154 },
  'panic-cooling1': { wu: 615, vsize: 154 },
  'panic-cooling2': { wu: 615, vsize: 154 },
};

/** The six `TransitionKind::as_str()` values. */
const TRANSITION_KINDS = [
  'begin',
  'advance-cooling1',
  'advance-cooling2',
  'panic-protected',
  'panic-cooling1',
  'panic-cooling2',
] as const;

/** The golden graph fixture's per-kind txid (witness-independent; the fake's
 * `vaultPlan` graph and `signTransitionAt` share these so the txid-invariance
 * contract holds in the jsdom suite). */
const GOLDEN_TRANSITION_TXIDS: Record<string, string> = (() => {
  const g = graphGolden as {
    transitions: Array<{ kind: string; txid: string }>;
  };
  const out: Record<string, string> = {};
  for (const t of g.transitions) out[t.kind] = t.txid;
  return out;
})();

/** Build the `vault_plan` graph document from the manifest's own policy +
 * funding + advisory graph, embedding the checked golden graph fixture's
 * structure (spending amount, transition amounts/sequences/weights, safety
 * outpoints). The `request.protectedOutpoint` and the Protected state amount
 * are taken from the manifest document; no number here is computed. */
function buildVaultPlanGraph(
  manifest: Record<string, unknown>,
): Record<string, unknown> {
  const policy = (manifest.policy ?? {}) as Record<string, unknown>;
  const funding = (manifest.funding ?? {}) as Record<string, unknown>;
  const graphStates = (manifest.graph as { states?: Array<Record<string, unknown>> } | undefined)
    ?.states;
  const protectedScriptPubKey =
    graphStates && graphStates[0] && typeof graphStates[0].scriptPubKey === 'string'
      ? (graphStates[0].scriptPubKey as string)
      : null;
  const g = graphGolden as Record<string, unknown>;
  const gReq = (g.request ?? {}) as Record<string, unknown>;
  const protectedOutpoint =
    typeof funding.protectedOutpoint === 'string'
      ? funding.protectedOutpoint
      : String(gReq.protectedOutpoint ?? 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0');
  const amount =
    typeof policy.protectedAmountSat === 'number'
      ? policy.protectedAmountSat
      : (gReq.protectedAmountSat as number);
  const request = {
    network: String(policy.network ?? gReq.network ?? 'regtest'),
    protectedOutpoint,
    protectedAmountSat: amount,
    spendingScriptPubKey: String(policy.spendingScriptPubKey ?? gReq.spendingScriptPubKey),
    safetyScriptPubKey: String(policy.safetyScriptPubKey ?? gReq.safetyScriptPubKey),
    withdrawalKey: String(policy.withdrawalKey ?? gReq.withdrawalKey),
    phoneCancelKey: String(policy.phoneCancelKey ?? gReq.phoneCancelKey),
    guardianCancelKey: String(policy.guardianCancelKey ?? gReq.guardianCancelKey),
    cooling1DelayBlocks: Number(policy.cooling1DelayBlocks ?? gReq.cooling1DelayBlocks),
    cooling2DelayBlocks: Number(policy.cooling2DelayBlocks ?? gReq.cooling2DelayBlocks),
    beginFallbackFeeSat: Number(policy.beginFallbackFeeSat ?? gReq.beginFallbackFeeSat),
    cooling1AdvanceFallbackFeeSat: Number(
      policy.cooling1AdvanceFallbackFeeSat ?? gReq.cooling1AdvanceFallbackFeeSat,
    ),
    cooling2AdvanceFallbackFeeSat: Number(
      policy.cooling2AdvanceFallbackFeeSat ?? gReq.cooling2AdvanceFallbackFeeSat,
    ),
    protectedPanicFallbackFeeSat: Number(
      policy.protectedPanicFallbackFeeSat ?? gReq.protectedPanicFallbackFeeSat,
    ),
    cooling1PanicFallbackFeeSat: Number(
      policy.cooling1PanicFallbackFeeSat ?? gReq.cooling1PanicFallbackFeeSat,
    ),
    cooling2PanicFallbackFeeSat: Number(
      policy.cooling2PanicFallbackFeeSat ?? gReq.cooling2PanicFallbackFeeSat,
    ),
  };
  const states = (g.states as Array<Record<string, unknown>>).map(
    (s, i) => ({
      ...s,
      ...(i === 0 ? { amountSat: amount } : {}),
      ...(i === 0 && protectedScriptPubKey ? { scriptPubKey: protectedScriptPubKey } : {}),
    }),
  );
  return {
    ...g,
    request,
    states,
  };
}

/** Parse a `sign_transition_at` request, returning the normalized kind + role
 * or throwing a `WasmError` with the exact frozen message. */
function validateSignTransitionAtRequest(
  requestJson: string,
): { kind: string; role: number; account: number; index: number } {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('signTransitionAt', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  const transition = obj.transition;
  if (typeof transition !== 'string') {
    throw new WasmError('signTransitionAt', 'request field transition must be a string');
  }
  if (!(TRANSITION_KINDS as readonly string[]).includes(transition)) {
    throw new WasmError('signTransitionAt', `unknown transition "${transition}"`);
  }
  const signer = obj.signer as Record<string, unknown> | undefined;
  if (typeof signer !== 'object' || signer === null) {
    throw new WasmError('signTransitionAt', 'request field signer must be an object');
  }
  const require = (field: 'account' | 'index'): number => {
    const v = signer[field];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
      throw new WasmError('signTransitionAt', `missing request field: signer.${field}`);
    }
    if (v >= 0x8000_0000) {
      throw new WasmError(
        'signTransitionAt',
        `signer.${field} must be < 0x80000000 (got ${v})`,
      );
    }
    return v;
  };
  const account = require('account');
  const index = require('index');
  const role = transition.startsWith('panic-') ? 4 : 3;
  return { kind: transition, role, account, index };
}

/** Parse a `plan_and_sign_p2a_child_at` request, returning normalized fields
 * or throwing a `WasmError` with the exact frozen message. Mirrors the real
 * binding's validation order. */
function validateP2aChildRequest(requestJson: string): {
  transition: string;
  parentSignedHex: string;
  feeAccount: number;
  feeIndex: number;
  changeScriptPubKey: string;
  targetSatPerVbyte: number;
  minimumPackageSatPerVbyte: number;
  minimumChangeSat: number;
  planOnly: boolean;
  feeSources: Array<{
    outpoint: string;
    valueSat: number;
    scriptPubKey: string;
    confirmations: number;
  }>;
} {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('planAndSignP2aChildAt', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  const required = [
    'transition',
    'parentSignedHex',
    'feeSigner',
    'changeScriptPubKey',
    'targetSatPerVbyte',
    'minimumPackageSatPerVbyte',
    'minimumChangeSat',
    'feeSources',
    'planOnly',
  ];
  for (const name of required) {
    if (!(name in obj)) {
      throw new WasmError('planAndSignP2aChildAt', `missing request field: ${name}`);
    }
  }
  const known = [...required, 'parentInputValueSat'];
  for (const name of Object.keys(obj)) {
    if (name === 'parentInputValueSat') {
      throw new WasmError(
        'planAndSignP2aChildAt',
        'parentInputValueSat is derived from the manifest and must not be supplied',
      );
    }
    if (!known.includes(name)) {
      throw new WasmError('planAndSignP2aChildAt', `unknown request field: ${name}`);
    }
  }
  const transition = obj.transition;
  if (typeof transition !== 'string') {
    throw new WasmError('planAndSignP2aChildAt', 'request field transition must be a string');
  }
  if (!(TRANSITION_KINDS as readonly string[]).includes(transition)) {
    throw new WasmError('planAndSignP2aChildAt', `unknown transition "${transition}"`);
  }
  const feeSigner = obj.feeSigner as Record<string, unknown> | undefined;
  if (typeof feeSigner !== 'object' || feeSigner === null) {
    throw new WasmError('planAndSignP2aChildAt', 'request field feeSigner must be an object');
  }
  if ('role' in feeSigner) {
    throw new WasmError(
      'planAndSignP2aChildAt',
      'feeSigner.role is fixed at 5 and must not be supplied',
    );
  }
  const requireFee = (field: 'account' | 'index'): number => {
    const v = feeSigner[field];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
      throw new WasmError('planAndSignP2aChildAt', `missing request field: feeSigner.${field}`);
    }
    if (v >= 0x8000_0000) {
      throw new WasmError(
        'planAndSignP2aChildAt',
        `feeSigner.${field} must be unhardened (got ${v})`,
      );
    }
    return v;
  };
  const feeAccount = requireFee('account');
  const feeIndex = requireFee('index');
  const changeScriptPubKey = obj.changeScriptPubKey;
  if (typeof changeScriptPubKey !== 'string') {
    throw new WasmError(
      'planAndSignP2aChildAt',
      "changeScriptPubKey is not this wallet's fee-source script",
    );
  }
  const parentSignedHex = obj.parentSignedHex;
  if (typeof parentSignedHex !== 'string' || !/^[0-9a-f]+$/.test(parentSignedHex)) {
    throw new WasmError('planAndSignP2aChildAt', 'parentSignedHex is not a decodable transaction');
  }
  const requireInt = (name: string, min: number, max: number): number => {
    const v = obj[name];
    if (typeof v !== 'number' || !Number.isInteger(v)) {
      throw new WasmError('planAndSignP2aChildAt', `${name} must be a non-negative integer`);
    }
    if (v < min || v > max) {
      throw new WasmError('planAndSignP2aChildAt', `${name} must be ${min}..=${max}`);
    }
    return v;
  };
  const targetSatPerVbyte = requireInt('targetSatPerVbyte', 1, 500);
  const minimumPackageSatPerVbyte = requireInt('minimumPackageSatPerVbyte', 1, 500);
  const minimumChangeSat = requireInt('minimumChangeSat', 330, 1000000);
  if (typeof obj.planOnly !== 'boolean') {
    throw new WasmError('planAndSignP2aChildAt', 'planOnly must be a boolean');
  }
  const feeSources = obj.feeSources;
  if (!Array.isArray(feeSources) || feeSources.length === 0 || feeSources.length > 32) {
    throw new WasmError('planAndSignP2aChildAt', 'feeSources must contain 1..=32 entries');
  }
  const outpointRe = /^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/;
  const parsed = feeSources.map((raw, i) => {
    const e = raw as Record<string, unknown>;
    const outpoint = e.outpoint;
    if (typeof outpoint !== 'string' || !outpointRe.test(outpoint)) {
      throw new WasmError('planAndSignP2aChildAt', `feeSources[${i}].outpoint is malformed`);
    }
    const scriptPubKey = e.scriptPubKey;
    if (typeof scriptPubKey !== 'string' || !/^[0-9a-f]+$/.test(scriptPubKey)) {
      throw new WasmError(
        'planAndSignP2aChildAt',
        `feeSources[${i}].scriptPubKey is not lowercase hex`,
      );
    }
    const valueSat = e.valueSat;
    if (typeof valueSat !== 'number' || !Number.isInteger(valueSat)) {
      throw new WasmError(
        'planAndSignP2aChildAt',
        `feeSources[${i}].valueSat must be a non-negative integer`,
      );
    }
    const confirmations = e.confirmations;
    if (typeof confirmations !== 'number' || !Number.isInteger(confirmations)) {
      throw new WasmError(
        'planAndSignP2aChildAt',
        `feeSources[${i}].confirmations must be a non-negative integer`,
      );
    }
    return { outpoint, valueSat, scriptPubKey, confirmations };
  });
  return {
    transition,
    parentSignedHex,
    feeAccount,
    feeIndex,
    changeScriptPubKey,
    targetSatPerVbyte,
    minimumPackageSatPerVbyte,
    minimumChangeSat,
    planOnly: obj.planOnly as boolean,
    feeSources: parsed,
  };
}


interface FakePort extends WasmPort {
  ensureCalls: number;
  reset(): void;
  /** When true, `buildManifest` returns a DIFFERENT Protected script than
   * `compileGraph`, driving the runtime prevout-blindness ContractViolation. */
  protectScriptMismatch: boolean;
  /** When set, `buildManifest` throws a `WasmError` (promotion step 3). */
  buildManifestError: string | null;
  /** When true, `verifyManifest` returns a DIFFERENT manifestHash than
   * `buildManifest` (promotion step 5 re-verification). */
  reverifyMismatch: boolean;
  /** When set, `buildManifest` uses this fixed vaultId (lets a test pre-insert
   * a colliding manifest for promotion step 7). */
  fixedVaultId: string | null;
  /** When true, `seedMatch` reports `guardianKeyIsForeign: false`. */
  guardianKeyNotForeign: boolean;
  /** Force one of the six seed-match report conditions to be violated. */
  seedMatchViolation:
    | 'none'
    | 'fingerprint'
    | 'withdrawal'
    | 'phoneCancel'
    | 'guardianForeign'
    | 'spendingNotMatched'
    | 'safetyNotMatched';
  // -----------------------------------------------------------------------
  // Task 017 knobs (all reset by `reset()`).
  // -----------------------------------------------------------------------
  /** When set, `vaultPlan` throws this WasmError message. */
  vaultPlanError: string | null;
  /** When set, `signTransitionAt` throws this WasmError message (e.g. a
   * `LeafKeyMismatch` string). When null the fake rejects only when the
   * requested coordinates disagree with the manifest's committed origins. */
  signTransitionError: string | null;
  /** When set, `planAndSignP2aChildAt` throws this WasmError message (e.g.
   * `InsufficientLiquidity` / `UneconomicalChange` strings). */
  planError: string | null;
  /** Override the planned childFeeSat (drives the sanity-cap refusals). */
  childFeeSatOverride: number | null;
  /** Force `planAndSignP2aChildAt` to reject with one of the frozen
   * validation messages regardless of input (drives the rejection table). */
  forcedPlanValidationError: string | null;
  // -----------------------------------------------------------------------
  // Task 020 knobs (all reset by `reset()`).
  // -----------------------------------------------------------------------
  /** When set, `compileBucket` throws this WasmError message. */
  compileBucketError: string | null;
  /** When set, `compileDeposit` throws this WasmError message. */
  compileDepositError: string | null;
  /** When set, `signDepositSweep` throws this WasmError message. */
  signDepositSweepError: string | null;
  /** When set, `signDepositSweep` throws one of the frozen validation
   * messages regardless of input (drives the rejection table). */
  forcedSignDepositSweepError: string | null;
  /** Count of genuine "signatures produced" by `signDepositSweep` (incremented
   * only after every validation passes) — the spy surface the required test 9
   * uses to assert ZERO signing calls on every rejection path. */
  signDepositSweepSignCount: number;
  /** When true, `compileDeposit` returns `sweep: null` even for a nonempty
   * plan (drives the all-or-nothing bucket-row write test from the "no
   * transaction" angle). */
  compileDepositSweepNull: boolean;
  // -----------------------------------------------------------------------
  // Task 023 knobs (all reset by `reset()`).
  // -----------------------------------------------------------------------
  /** When set, `addressToScriptPubKey` throws this WasmError message. */
  addressToScriptPubKeyError: string | null;
  // -----------------------------------------------------------------------
  // Task 024 knobs (all reset by `reset()`).
  // -----------------------------------------------------------------------
  /** When set, `generateMnemonic` throws this WasmError message (drives the
   * create-new-wallet flow's entropy-source-failure rendering). */
  generateMnemonicError: string | null;
  // -----------------------------------------------------------------------
  // Task 025 knobs (all reset by `reset()`).
  // -----------------------------------------------------------------------
  /** When set, `planAndSignSpend` throws this WasmError message. */
  planAndSignSpendError: string | null;
  /** When set, `planAndSignSpend` throws one of the frozen validation
   * messages regardless of input (drives the rejection table). */
  forcedPlanAndSignSpendError: string | null;
  /** Count of genuine "signatures produced" by `planAndSignSpend` (incremented
   * only after every validation passes) — the spy surface the required tests
   * use to assert ZERO signing calls on every rejection path. */
  planAndSignSpendSignCount: number;
}

// ---------------------------------------------------------------------------
// Task 019/020 — fake bucketization planner and sweep-signer helpers.
//
// `compileBucket`/`compileDeposit` mirror the real `vault-core` bindings'
// STRUCTURE (deterministic planner, sweep template, per-bucket graphs). The
// one checked fixture value is the minimum viable bucket amount for the app's
// policy shape (P2TR terminals, fallback fee 1000, delays 3/3): the real
// `vault-core` binding computes 4050 (verified by the Rust bucket tests). The
// sweep-fee estimator is a faithful closed-form of `fees.rs`'s
// weight-prediction convention (version 2, all-P2TR shape, one 64-byte
// key-path witness per input). The real binding remains the authority; the
// jsdom suite proves the ENGINE against this double and the Rust suite + live
// harness prove the real binding.
// ---------------------------------------------------------------------------

/** The checked minimum viable bucket fixture for the app's policy shape. */
const MIN_VIABLE_P2TR_FIXTURE = 4050;

// ---------------------------------------------------------------------------
// Task 023 — fake `address_to_script_pubkey` mirror.
//
// The real binding is the authority (proven by the Rust suite + the live
// harness); this double mirrors its BEHAVIOR deterministically for the jsdom
// engine/UI tests: strict two-field requests, a typed `mainnet is not
// supported` rejection, uppercase-mixed bech32/base58 rejection (BIP-173/350,
// no case-folding), and `require_network`-style consistency (an address whose
// encoding implies a different network than requested is a typed rejection).
// The scriptPubKey is a deterministic SHA-256 of the address (the real hex is
// irrelevant to the engine tests; the real binding supplies it live).
// ---------------------------------------------------------------------------

/** The network an address's encoding implies (HRP/prefix), or null when
 * unclassifiable (which the mirror treats as parse-invalid). */
function impliedNetwork(address: string): 'regtest' | 'signet' | 'mainnet' | null {
  const lower = address.toLowerCase();
  if (lower.startsWith('bcrt')) return 'regtest';
  if (lower.startsWith('tb')) return 'signet';
  if (lower.startsWith('bc')) return 'mainnet';
  const first = address[0];
  if (first === '1' || first === '3') return 'mainnet';
  if (first === 'm' || first === 'n' || first === '2') return 'regtest';
  return null;
}
/** The checked minimum viable bucket fixture for the golden P2WPKH/1760
 * shape (Task 019's own `bucket_tests` value). */
const MIN_VIABLE_WPKH_FIXTURE = 6294;

function varintLen(n: number): number {
  return n < 253 ? 1 : n < 65_536 ? 3 : 5;
}

/** The closed-form predicted vsize of the frozen sweep template for
 * `inputCount` inputs and `outputCount` outputs: version 2, one 64-byte
 * key-path witness per input, all 34-byte P2TR outputs. Mirrors
 * `fees.rs::transaction_weight_wu` exactly (`base*4 + marker/flag + witness`). */
function sweepEstimatedVsize(inputCount: number, outputCount: number): number {
  const base =
    4 + varintLen(inputCount) + inputCount * 41 + varintLen(outputCount) + outputCount * 43 + 4;
  const witness = inputCount * 66;
  const weight = base * 4 + 2 + witness;
  return Math.ceil(weight / 4);
}

function sweepFeeSat(inputCount: number, bucketCount: number, hasChange: boolean, target: number): number {
  const outputCount = bucketCount + (hasChange ? 1 : 0);
  return sweepEstimatedVsize(inputCount, outputCount) * target;
}

// ---------------------------------------------------------------------------
// Task 025 — fake `plan_and_sign_spend` mirror. The real binding is the
// authority (proven by the Rust suite + the live harness); this double mirrors
// its deterministic behavior for the jsdom engine/UI tests: largest-first
// selection with the same weight-prediction convention, the same dust-change
// folding (below 330 sats into the fee), SendMax consuming every candidate,
// and the same typed rejections (non-P2TR input, same-script destination,
// role outside 1/2/6, insufficient funds, change-script mismatch).
// ---------------------------------------------------------------------------

/** The dust threshold the real `plan_spend` uses (DEFAULT_DUST_THRESHOLD_SAT). */
const SPEND_DUST_THRESHOLD_SAT = 330;

/** The predicted signed weight (WU) of an ordinary send: version 2, one
 * 64-byte key-path witness per input, the actual output scripts (script
 * length is what weight cares about). Mirrors `fees.rs::transaction_weight_wu`
 * exactly (`base*4 + marker/flag + witness`). */
function spendEstimatedWeightWU(inputCount: number, outputScriptLens: number[]): number {
  const outputLen = outputScriptLens.reduce((a, b) => a + b, 0);
  const base =
    4 +
    varintLen(inputCount) +
    inputCount * 41 +
    varintLen(outputScriptLens.length) +
    outputScriptLens.length * 8 +
    outputLen +
    4;
  return base * 4 + 2 + inputCount * 66;
}

function spendEstimatedVsize(inputCount: number, outputScriptLens: number[]): number {
  return Math.ceil(spendEstimatedWeightWU(inputCount, outputScriptLens) / 4);
}

/** The deterministic `plan_spend` mirror (largest-first + dust folding). */
function planSpendFixture(
  inputs: Array<{ outpoint: string; valueSat: number; scriptPubKey: string }>,
  destinationScriptPubKey: string,
  amount: { type: 'exact'; sat: number } | { type: 'sendMax' },
  target: number,
  changeScriptPubKey: string,
): {
  selectedInputs: string[];
  destinationSat: number;
  changeSat: number;
  hasChangeOutput: boolean;
  feeSat: number;
  expectedSignedWeightWu: number;
  expectedSignedVsize: number;
  effectiveTargetSatPerVbyte: number;
} {
  const destLen = destinationScriptPubKey.length / 2;
  const changeLen = changeScriptPubKey.length / 2;
  // Largest-first, deterministic outpoint tie-break (mirrors `plan_spend`).
  const sorted = [...inputs].sort(
    (a, b) =>
      b.valueSat - a.valueSat ||
      (a.outpoint < b.outpoint ? -1 : a.outpoint > b.outpoint ? 1 : 0),
  );
  const totalOf = (k: number): number => sorted.slice(0, k).reduce((a, i) => a + i.valueSat, 0);

  if (amount.type === 'sendMax') {
    const n = sorted.length;
    const total = totalOf(n);
    const vsize = spendEstimatedVsize(n, [destLen]);
    const fee = vsize * target;
    if (total < fee) {
      throw new WasmError('planAndSignSpend', 'insufficient funds to cover the amount plus fee');
    }
    return {
      selectedInputs: sorted.map((i) => i.outpoint),
      destinationSat: total - fee,
      changeSat: 0,
      hasChangeOutput: false,
      feeSat: fee,
      expectedSignedWeightWu: spendEstimatedWeightWU(n, [destLen]),
      expectedSignedVsize: vsize,
      effectiveTargetSatPerVbyte: target,
    };
  }

  const amountSat = amount.sat;
  for (let k = 1; k <= sorted.length; k++) {
    const total = totalOf(k);
    const vsizeWithChange = spendEstimatedVsize(k, [destLen, changeLen]);
    const feeWithChange = vsizeWithChange * target;
    if (total < amountSat + feeWithChange) continue;
    const change = total - amountSat - feeWithChange;
    if (change >= SPEND_DUST_THRESHOLD_SAT) {
      return {
        selectedInputs: sorted.slice(0, k).map((i) => i.outpoint),
        destinationSat: amountSat,
        changeSat: change,
        hasChangeOutput: true,
        feeSat: feeWithChange,
        expectedSignedWeightWu: spendEstimatedWeightWU(k, [destLen, changeLen]),
        expectedSignedVsize: vsizeWithChange,
        effectiveTargetSatPerVbyte: target,
      };
    }
    // Dust (or zero) change folded into the fee: one destination output, the
    // actual fee is sum(inputs) - amount (always >= the no-change fee).
    const vsizeNoChange = spendEstimatedVsize(k, [destLen]);
    return {
      selectedInputs: sorted.slice(0, k).map((i) => i.outpoint),
      destinationSat: amountSat,
      changeSat: 0,
      hasChangeOutput: false,
      feeSat: total - amountSat,
      expectedSignedWeightWu: spendEstimatedWeightWU(k, [destLen]),
      expectedSignedVsize: vsizeNoChange,
      effectiveTargetSatPerVbyte: target,
    };
  }
  throw new WasmError('planAndSignSpend', 'insufficient funds to cover the amount plus fee');
}

/** The deterministic fixed-point `plan_for_count` mirror. Returns `null` when
 * this count admits no self-consistent equal split (a 2-cycle or fee
 * underflow), exactly like the real `plan_for_count`. */
function planForCount(
  ingress: number,
  inputCount: number,
  target: number,
  candidate: number,
): { bucket: number; remainder: number } | null {
  let hasChange = false;
  for (let step = 0; step < 4; step++) {
    const fee = sweepFeeSat(inputCount, candidate, hasChange, target);
    const net = ingress - fee;
    if (net < 0) return null;
    // Exact integer division (net - net % candidate is exactly divisible by
    // candidate; no floating-point rounding, matching the Rust integer
    // division `net / candidate`).
    const bucket = (net - (net % candidate)) / candidate;
    const remainder = net % candidate;
    if ((remainder > 0) === hasChange) return { bucket, remainder };
    hasChange = remainder > 0;
  }
  return null;
}

/** The deterministic `plan_deposit_buckets` mirror (six-step procedure). */
function planBucketsFixture(
  ingress: number,
  inputCount: number,
  target: number,
  minViable: number,
): { buckets: number[]; remainderSat: number } {
  if (ingress === 0) throw new WasmError('compileBucket', 'ingress amount must be nonzero');
  let candidate = 4;
  for (;;) {
    if (candidate === 0) return { buckets: [], remainderSat: ingress };
    const r = planForCount(ingress, inputCount, target, candidate);
    if (r && r.bucket >= minViable) {
      return { buckets: Array.from({ length: candidate }, () => r.bucket), remainderSat: r.remainder };
    }
    candidate -= 1;
  }
}

/** Parse + validate a `compile_bucket` request, mirroring the real binding. */
function validateCompileBucketRequest(requestJson: string): {
  ingressAmountSat: number;
  targetSatPerVbyte: number;
  inputCount: number;
  policy: Record<string, unknown>;
} {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('compileBucket', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  const ingressAmountSat = obj.ingressAmountSat;
  if (typeof ingressAmountSat !== 'number' || !Number.isInteger(ingressAmountSat) || ingressAmountSat < 0) {
    throw new WasmError('compileBucket', 'ingressAmountSat must be a non-negative integer');
  }
  const targetSatPerVbyte = obj.targetSatPerVbyte;
  if (typeof targetSatPerVbyte !== 'number' || !Number.isInteger(targetSatPerVbyte)) {
    throw new WasmError('compileBucket', 'targetSatPerVbyte must be a non-negative integer');
  }
  if (targetSatPerVbyte < 1 || targetSatPerVbyte > 500) {
    throw new WasmError('compileBucket', 'targetSatPerVbyte must be 1..=500');
  }
  const inputCount = obj.inputCount;
  if (typeof inputCount !== 'number' || !Number.isInteger(inputCount) || inputCount < 1 || inputCount > 32) {
    throw new WasmError('compileBucket', 'inputCount must be 1..=32');
  }
  const policy = obj.policy;
  if (typeof policy !== 'object' || policy === null) {
    throw new WasmError('compileBucket', 'missing request field: policy');
  }
  const network = (policy as Record<string, unknown>).network;
  if (network !== 'regtest' && network !== 'signet') {
    throw new WasmError('compileBucket', `unsupported network: ${String(network)}`);
  }
  return { ingressAmountSat, targetSatPerVbyte, inputCount, policy: policy as Record<string, unknown> };
}

/** The min-viable fixture for the app's actual policy shapes. */
function minViableFixture(policy: Record<string, unknown>): number {
  const spending = typeof policy.spendingScriptPubKey === 'string' ? policy.spendingScriptPubKey : '';
  return spending.startsWith('5120') ? MIN_VIABLE_P2TR_FIXTURE : MIN_VIABLE_WPKH_FIXTURE;
}

/** Parse + validate a `compile_deposit` request, mirroring the real binding's
 * structural checks (ingress inputs 1..=32, plan 0..=4 buckets, policy count
 * match, change-script present iff remainder > 0). */
function validateCompileDepositRequest(requestJson: string): {
  ingressInputs: Array<{ outpoint: string; valueSat: number; scriptPubKey: string }>;
  plan: { buckets: Array<{ amountSat: number }>; remainderSat: number };
  bucketPolicies: Array<Record<string, unknown>>;
  changeScriptPubKey: string | null;
} {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('compileDeposit', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  const ingressInputsRaw = obj.ingressInputs;
  if (!Array.isArray(ingressInputsRaw) || ingressInputsRaw.length === 0 || ingressInputsRaw.length > 32) {
    throw new WasmError('compileDeposit', 'ingressInputs must contain 1..=32 entries');
  }
  const ingressInputs = ingressInputsRaw.map((raw, i) => {
    const e = raw as Record<string, unknown>;
    const outpoint = e.outpoint;
    if (typeof outpoint !== 'string') throw new WasmError('compileDeposit', `ingressInputs[${i}] missing field: outpoint`);
    const valueSat = e.valueSat;
    if (typeof valueSat !== 'number' || !Number.isInteger(valueSat)) {
      throw new WasmError('compileDeposit', `ingressInputs[${i}].valueSat must be a non-negative integer`);
    }
    const scriptPubKey = e.scriptPubKey;
    if (typeof scriptPubKey !== 'string') {
      throw new WasmError('compileDeposit', `ingressInputs[${i}] missing field: scriptPubKey`);
    }
    return { outpoint, valueSat, scriptPubKey };
  });
  const planRaw = obj.plan;
  if (typeof planRaw !== 'object' || planRaw === null) {
    throw new WasmError('compileDeposit', 'missing request field: plan');
  }
  const plan = planRaw as Record<string, unknown>;
  const bucketsRaw = plan.buckets;
  if (!Array.isArray(bucketsRaw) || bucketsRaw.length > 4) {
    throw new WasmError('compileDeposit', 'plan.buckets must contain 0..=4 entries');
  }
  const buckets = bucketsRaw.map((raw, i) => {
    const e = raw as Record<string, unknown>;
    const amountSat = e.amountSat;
    if (typeof amountSat !== 'number' || !Number.isInteger(amountSat)) {
      throw new WasmError('compileDeposit', `plan.buckets[${i}].amountSat must be a non-negative integer`);
    }
    return { amountSat };
  });
  const remainderSat = plan.remainderSat;
  if (typeof remainderSat !== 'number' || !Number.isInteger(remainderSat) || remainderSat < 0) {
    throw new WasmError('compileDeposit', 'plan.remainderSat must be a non-negative integer');
  }
  const bucketPoliciesRaw = obj.bucketPolicies;
  if (!Array.isArray(bucketPoliciesRaw)) {
    throw new WasmError('compileDeposit', 'missing request field: bucketPolicies');
  }
  if (bucketPoliciesRaw.length !== buckets.length) {
    throw new WasmError(
      'compileDeposit',
      `bucket policy count mismatch: ${buckets.length} buckets but ${bucketPoliciesRaw.length} policies`,
    );
  }
  for (const raw of bucketPoliciesRaw) {
    const e = raw as Record<string, unknown>;
    if ('protectedOutpoint' in e) {
      throw new WasmError(
        'compileDeposit',
        'bucketPolicies[i].protectedOutpoint is filled by compile_deposit and must not be supplied',
      );
    }
    if ('protectedAmountSat' in e) {
      throw new WasmError(
        'compileDeposit',
        'bucketPolicies[i].protectedAmountSat is filled by compile_deposit and must not be supplied',
      );
    }
  }
  const change = obj.changeScriptPubKey;
  const changeScriptPubKey =
    change === null || change === undefined ? null : typeof change === 'string' ? change : null;
  return {
    ingressInputs,
    plan: { buckets, remainderSat },
    bucketPolicies: bucketPoliciesRaw as Array<Record<string, unknown>>,
    changeScriptPubKey,
  };
}

/** Parse + validate a `sign_deposit_sweep` request, mirroring the real
 * binding's strict required/known-field validation and its script-mismatch
 * check against the derived `(account, IngressExternal, index)` key. */
function validateSignDepositSweepRequest(requestJson: string): {
  unsignedHex: string;
  inputs: DepositSweepInputJson[];
} {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('signDepositSweep', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  for (const name of ['unsignedHex', 'inputs']) {
    if (!(name in obj)) {
      throw new WasmError('signDepositSweep', `missing request field: ${name}`);
    }
  }
  for (const name of Object.keys(obj)) {
    if (name !== 'unsignedHex' && name !== 'inputs') {
      throw new WasmError('signDepositSweep', `unknown request field: ${name}`);
    }
  }
  const unsignedHex = obj.unsignedHex;
  if (typeof unsignedHex !== 'string') {
    throw new WasmError('signDepositSweep', 'request field unsignedHex must be a string');
  }
  const inputsRaw = obj.inputs;
  if (!Array.isArray(inputsRaw) || inputsRaw.length === 0 || inputsRaw.length > 32) {
    throw new WasmError('signDepositSweep', 'inputs must contain 1..=32 entries');
  }
  const inputs = inputsRaw.map((raw, i) => {
    const e = raw as Record<string, unknown>;
    if (typeof e !== 'object' || e === null) {
      throw new WasmError('signDepositSweep', `inputs[${i}] must be an object`);
    }
    if ('role' in e) {
      throw new WasmError(
        'signDepositSweep',
        `inputs[${i}].role is fixed at 0 (IngressExternal) and must not be supplied`,
      );
    }
    for (const name of Object.keys(e)) {
      if (!['outpoint', 'valueSat', 'scriptPubKey', 'account', 'index'].includes(name)) {
        throw new WasmError('signDepositSweep', `inputs[${i}] unknown request field: ${name}`);
      }
    }
    for (const name of ['outpoint', 'valueSat', 'scriptPubKey', 'account', 'index']) {
      if (!(name in e)) {
        throw new WasmError('signDepositSweep', `inputs[${i}] missing field: ${name}`);
      }
    }
    const outpoint = e.outpoint;
    if (typeof outpoint !== 'string') {
      throw new WasmError('signDepositSweep', `inputs[${i}].outpoint must be a string`);
    }
    const valueSat = e.valueSat;
    if (typeof valueSat !== 'number' || !Number.isInteger(valueSat) || valueSat < 0) {
      throw new WasmError('signDepositSweep', `inputs[${i}].valueSat must be a non-negative integer`);
    }
    const scriptPubKey = e.scriptPubKey;
    if (typeof scriptPubKey !== 'string') {
      throw new WasmError('signDepositSweep', `inputs[${i}].scriptPubKey must be a string`);
    }
    const account = e.account;
    if (typeof account !== 'number' || !Number.isInteger(account) || account < 0) {
      throw new WasmError('signDepositSweep', `inputs[${i}].account must be a non-negative integer`);
    }
    if (account >= 0x8000_0000) {
      throw new WasmError('signDepositSweep', `inputs[${i}].account must be unhardened (got ${account})`);
    }
    const index = e.index;
    if (typeof index !== 'number' || !Number.isInteger(index) || index < 0) {
      throw new WasmError('signDepositSweep', `inputs[${i}].index must be a non-negative integer`);
    }
    if (index >= 0x8000_0000) {
      throw new WasmError('signDepositSweep', `inputs[${i}].index must be unhardened (got ${index})`);
    }
    return { outpoint, valueSat, scriptPubKey, account, index };
  });
  return { unsignedHex, inputs };
}

/** Strict validation for `plan_and_sign_spend`, mirroring the real binding's
 * messages: required/known fields, Spending-balance roles 1/2/6 only,
 * unhardened coordinates, an exact-or-sendMax amount, and the change-script
 * checked against the change signer's derived role-6 key. */
function validatePlanAndSignSpendRequest(requestJson: string): {
  inputs: Array<{
    outpoint: string;
    valueSat: number;
    scriptPubKey: string;
    account: number;
    role: number;
    index: number;
  }>;
  destinationScriptPubKey: string;
  amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
  targetSatPerVbyte: number;
  changeScriptPubKey: string;
  planOnly: boolean;
} {
  let value: unknown;
  try {
    value = JSON.parse(requestJson);
  } catch {
    throw new WasmError('planAndSignSpend', 'invalid request JSON');
  }
  const obj = value as Record<string, unknown>;
  for (const name of [
    'inputs',
    'destinationScriptPubKey',
    'amount',
    'targetSatPerVbyte',
    'changeSigner',
    'changeScriptPubKey',
    'planOnly',
  ]) {
    if (!(name in obj)) {
      throw new WasmError('planAndSignSpend', `missing request field: ${name}`);
    }
  }
  for (const name of Object.keys(obj)) {
    if (
      ![
        'inputs',
        'destinationScriptPubKey',
        'amount',
        'targetSatPerVbyte',
        'changeSigner',
        'changeScriptPubKey',
        'planOnly',
      ].includes(name)
    ) {
      throw new WasmError('planAndSignSpend', `unknown request field: ${name}`);
    }
  }
  const inputsRaw = obj.inputs;
  if (!Array.isArray(inputsRaw) || inputsRaw.length === 0 || inputsRaw.length > 32) {
    throw new WasmError('planAndSignSpend', 'inputs must contain 1..=32 entries');
  }
  const inputs = inputsRaw.map((raw, i) => {
    const e = raw as Record<string, unknown>;
    if (typeof e !== 'object' || e === null) {
      throw new WasmError('planAndSignSpend', `inputs[${i}] must be an object`);
    }
    for (const name of Object.keys(e)) {
      if (!['outpoint', 'valueSat', 'scriptPubKey', 'account', 'role', 'index'].includes(name)) {
        throw new WasmError('planAndSignSpend', `inputs[${i}] unknown request field: ${name}`);
      }
    }
    for (const name of ['outpoint', 'valueSat', 'scriptPubKey', 'account', 'role', 'index']) {
      if (!(name in e)) {
        throw new WasmError('planAndSignSpend', `inputs[${i}] missing field: ${name}`);
      }
    }
    const outpoint = e.outpoint;
    if (typeof outpoint !== 'string') {
      throw new WasmError('planAndSignSpend', `inputs[${i}].outpoint must be a string`);
    }
    const valueSat = e.valueSat;
    if (typeof valueSat !== 'number' || !Number.isInteger(valueSat) || valueSat < 0) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].valueSat must be a non-negative integer`);
    }
    const scriptPubKey = e.scriptPubKey;
    if (typeof scriptPubKey !== 'string') {
      throw new WasmError('planAndSignSpend', `inputs[${i}].scriptPubKey must be a string`);
    }
    const account = e.account;
    if (typeof account !== 'number' || !Number.isInteger(account) || account < 0) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].account must be a non-negative integer`);
    }
    if (account >= 0x8000_0000) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].account must be unhardened (got ${account})`);
    }
    const role = e.role;
    if (typeof role !== 'number' || !Number.isInteger(role) || role < 0) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].role must be a non-negative integer`);
    }
    if (role !== 1 && role !== 2 && role !== 6) {
      throw new WasmError(
        'planAndSignSpend',
        `inputs[${i}].role must be one of the Spending-balance roles 1, 2, 6 (got ${role})`,
      );
    }
    const index = e.index;
    if (typeof index !== 'number' || !Number.isInteger(index) || index < 0) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].index must be a non-negative integer`);
    }
    if (index >= 0x8000_0000) {
      throw new WasmError('planAndSignSpend', `inputs[${i}].index must be unhardened (got ${index})`);
    }
    return { outpoint, valueSat, scriptPubKey, account, role, index };
  });
  const destinationScriptPubKey = obj.destinationScriptPubKey;
  if (typeof destinationScriptPubKey !== 'string') {
    throw new WasmError('planAndSignSpend', 'request field destinationScriptPubKey must be a string');
  }
  const amountRaw = obj.amount;
  if (typeof amountRaw !== 'object' || amountRaw === null || Array.isArray(amountRaw)) {
    throw new WasmError('planAndSignSpend', 'request field amount must be an object');
  }
  const amountObj = amountRaw as Record<string, unknown>;
  let amount: { type: 'exact'; sat: number } | { type: 'sendMax' };
  if (amountObj.type === 'exact') {
    const sat = amountObj.sat;
    if (typeof sat !== 'number' || !Number.isInteger(sat) || sat < 0) {
      throw new WasmError(
        'planAndSignSpend',
        'amount.sat must be a non-negative integer for an exact amount',
      );
    }
    if ('sendMax' in amountObj) {
      throw new WasmError('planAndSignSpend', 'amount must not carry sendMax for an exact amount');
    }
    amount = { type: 'exact', sat };
  } else if (amountObj.type === 'sendMax') {
    if ('sat' in amountObj) {
      throw new WasmError('planAndSignSpend', 'amount must not carry sat for sendMax');
    }
    amount = { type: 'sendMax' };
  } else {
    throw new WasmError('planAndSignSpend', `unknown amount type \"${String(amountObj.type)}\"`);
  }
  const targetSatPerVbyte = obj.targetSatPerVbyte;
  if (
    typeof targetSatPerVbyte !== 'number' ||
    !Number.isInteger(targetSatPerVbyte) ||
    targetSatPerVbyte < 1 ||
    targetSatPerVbyte > 500
  ) {
    throw new WasmError('planAndSignSpend', 'targetSatPerVbyte must be 1..=500');
  }
  const changeSigner = obj.changeSigner;
  if (typeof changeSigner !== 'object' || changeSigner === null || Array.isArray(changeSigner)) {
    throw new WasmError('planAndSignSpend', 'request field changeSigner must be an object');
  }
  const cs = changeSigner as Record<string, unknown>;
  if ('role' in cs) {
    throw new WasmError(
      'planAndSignSpend',
      'changeSigner.role is fixed at 6 (SpendingReceive) and must not be supplied',
    );
  }
  if (!('account' in cs) || typeof cs.account !== 'number' || !Number.isInteger(cs.account) || cs.account < 0) {
    throw new WasmError('planAndSignSpend', 'missing request field: changeSigner.account');
  }
  if (cs.account >= 0x8000_0000) {
    throw new WasmError('planAndSignSpend', `changeSigner.account must be unhardened (got ${cs.account})`);
  }
  if (!('index' in cs) || typeof cs.index !== 'number' || !Number.isInteger(cs.index) || cs.index < 0) {
    throw new WasmError('planAndSignSpend', 'missing request field: changeSigner.index');
  }
  if (cs.index >= 0x8000_0000) {
    throw new WasmError('planAndSignSpend', `changeSigner.index must be unhardened (got ${cs.index})`);
  }
  const changeScriptPubKey = obj.changeScriptPubKey;
  if (typeof changeScriptPubKey !== 'string') {
    throw new WasmError('planAndSignSpend', 'request field changeScriptPubKey must be a string');
  }
  const derivedChange = fixtureEntry(cs.account, 6, cs.index, 'regtest').p2trScriptPubKey;
  if (changeScriptPubKey !== derivedChange) {
    throw new WasmError(
      'planAndSignSpend',
      "changeScriptPubKey is not this wallet's SpendingReceive script",
    );
  }
  const planOnly = obj.planOnly;
  if (typeof planOnly !== 'boolean') {
    throw new WasmError('planAndSignSpend', 'planOnly must be a boolean');
  }
  return {
    inputs,
    destinationScriptPubKey,
    amount,
    targetSatPerVbyte,
    changeScriptPubKey,
    planOnly,
  };
}


function makeFake(): FakePort {
  let ensureCalls = 0;
  let ensured = false;

  async function ensure(): Promise<void> {
    // Idempotent, mirroring the real loader's dedup: the first `ensure()`
    // counts one instantiation; subsequent calls (including concurrent
    // callers) reuse it.
    if (!ensured) {
      ensured = true;
      ensureCalls += 1;
    }
  }

  function parseManifest(manifestJson: string, operation: string): Record<string, unknown> {
    let manifest: unknown;
    try {
      manifest = JSON.parse(manifestJson);
    } catch {
      throw new WasmError(operation, 'manifest is not valid JSON');
    }
    if (typeof manifest !== 'object' || manifest === null) {
      throw new WasmError(operation, 'manifest must be a JSON object');
    }
    return manifest as Record<string, unknown>;
  }

  const state: FakePort = {
    protectScriptMismatch: false,
    buildManifestError: null,
    reverifyMismatch: false,
    fixedVaultId: null,
    guardianKeyNotForeign: false,
    seedMatchViolation: 'none',
    vaultPlanError: null,
    signTransitionError: null,
    planError: null,
    childFeeSatOverride: null,
    forcedPlanValidationError: null,
    compileBucketError: null,
    compileDepositError: null,
    signDepositSweepError: null,
    forcedSignDepositSweepError: null,
    signDepositSweepSignCount: 0,
    compileDepositSweepNull: false,
    addressToScriptPubKeyError: null,
    generateMnemonicError: null,
    planAndSignSpendError: null,
    forcedPlanAndSignSpendError: null,
    planAndSignSpendSignCount: 0,

    async ensure() {
      await ensure();
    },
    get ensureCalls() {
      return ensureCalls;
    },
    reset() {
      ensureCalls = 0;
      ensured = false;
      state.protectScriptMismatch = false;
      state.buildManifestError = null;
      state.reverifyMismatch = false;
      state.fixedVaultId = null;
      state.guardianKeyNotForeign = false;
      state.seedMatchViolation = 'none';
      state.vaultPlanError = null;
      state.signTransitionError = null;
      state.planError = null;
      state.childFeeSatOverride = null;
      state.forcedPlanValidationError = null;
      state.compileBucketError = null;
      state.compileDepositError = null;
      state.signDepositSweepError = null;
      state.forcedSignDepositSweepError = null;
      state.signDepositSweepSignCount = 0;
      state.compileDepositSweepNull = false;
      state.addressToScriptPubKeyError = null;
      state.generateMnemonicError = null;
      state.planAndSignSpendError = null;
      state.forcedPlanAndSignSpendError = null;
      state.planAndSignSpendSignCount = 0;
    },

    async versionInfo() {
      await ensure();
      return { coreVersion: '0.1.0', capabilities: ['core-version', 'wasm-bridge'] };
    },

    async verifyManifest(manifestJson: string): Promise<VerifyManifestResult> {
      await ensure();
      const manifest = parseManifest(manifestJson, 'verifyManifest');
      const vaultId = manifest.vaultId;
      if (typeof vaultId !== 'string' || !/^[0-9a-f]{64}$/.test(vaultId)) {
        throw new WasmError('verifyManifest', 'manifest has no valid vaultId');
      }
      const manifestHash = manifest.manifestHash;
      if (typeof manifestHash !== 'string' || !/^[0-9a-f]{64}$/.test(manifestHash)) {
        throw new WasmError('verifyManifest', 'manifest has no valid manifestHash');
      }
      return {
        ok: true,
        policyId: typeof manifest.policyId === 'string' ? manifest.policyId : GOLDEN_POLICY_ID,
        vaultId,
        // Flip the first hex digit so the mismatch is guaranteed regardless of
        // the (timestamp-derived, run-varying) hash content; the old
        // `slice(0, 63) + '0'` produced NO mismatch whenever the hash already
        // ended in '0', which made the reverify tests flaky.
        manifestHash: this.reverifyMismatch
          ? (manifestHash[0] === '0' ? '1' : '0') + manifestHash.slice(1)
          : manifestHash,
      };
    },

    async deriveKeys(mnemonic: string, _passphrase: string): Promise<DeriveKeysResult> {
      await ensure();
      if (mnemonic === GOLDEN_MNEMONIC) {
        return {
          ok: true,
          masterFingerprint: GOLDEN_FINGERPRINT,
          keys: (signingGolden as { derivation: { keys: DeriveKeysResult['keys'] } }).derivation.keys,
        };
      }
      // A different mnemonic deterministically derives a different fingerprint
      // (lets tests exercise the fingerprint-binding rejection).
      return { ok: true, masterFingerprint: '00000000', keys: [] };
    },

    async deriveKeysAt(
      mnemonic: string,
      _passphrase: string,
      requestJson: string,
    ): Promise<DeriveKeysAtResult> {
      await ensure();
      const { network, keys } = validateDeriveKeysAtRequest(requestJson);
      const isGolden = mnemonic === GOLDEN_MNEMONIC;
      return {
        ok: true,
        masterFingerprint: isGolden ? GOLDEN_FINGERPRINT : '00000000',
        network,
        keys: keys.map((k) => fixtureEntry(k.account, k.role, k.index, network)),
      };
    },

    async compileGraph(requestJson: string): Promise<CompiledGraphJson> {
      await ensure();
      const req = parseGraphRequest(requestJson);
      const spending = req.spendingScriptPubKey as string;
      const digest = await sha256hex(spending);
      const scriptPubKey = `5120${digest}`;
      // The fake models prevout-blindness: the Protected script/address are a
      // function of the request only, never of `protectedOutpoint`, so draft
      // compile and promotion produce the same script.
      const address = `${req.network === 'signet' ? 'tb1p' : 'bcrt1p'}${digest.slice(0, 58)}`;
      return {
        states: [{ id: 'protected', scriptPubKey, address }],
        // Every other field is poisoned so the draft-compile discard rule is
        // provable: the app must never read them.
        transitions: [{ txid: POISON }],
        request: { protectedOutpoint: POISON },
        txids: [POISON],
        futureStateOutpoints: { protected: POISON },
        spendingOutpoint: POISON,
        safetyOutpoints: [POISON],
        ctvPreimages: { begin: POISON },
      };
    },

    async buildManifest(
      requestJson: string,
      originsJson: string,
      metadataJson: string,
    ): Promise<BuildManifestResult> {
      await ensure();
      if (this.buildManifestError) {
        throw new WasmError('buildManifest', this.buildManifestError);
      }
      const req = parseGraphRequest(requestJson);
      const spending = req.spendingScriptPubKey as string;
      const digest = await sha256hex(spending);
      // The prevout-blindness knob: at promotion the advisory graph's
      // Protected script must byte-equal the draft's stored script; forcing a
      // different script drives the runtime ContractViolation.
      const scriptPubKey = this.protectScriptMismatch
        ? `5120${digest.slice(0, 63)}1`
        : `5120${digest}`;
      const address = `${req.network === 'signet' ? 'tb1p' : 'bcrt1p'}${digest.slice(0, 58)}`;
      const vaultId =
        this.fixedVaultId ?? (await sha256hex(`${String(req.protectedOutpoint)}|${originsJson}|${metadataJson}`));
      const policyId = await sha256hex(`${spending}|${originsJson}`);
      const manifestNoHash = {
        schema: 'latch.vault.manifest',
        version: 1,
        policyId,
        vaultId,
        network: req.network,
        policy: {
          policySchemaVersion: 1,
          graphKind: 'two-stage',
          protectedAmountSat: req.protectedAmountSat,
          spendingScriptPubKey: req.spendingScriptPubKey,
          safetyScriptPubKey: req.safetyScriptPubKey,
          withdrawalKey: req.withdrawalKey,
          phoneCancelKey: req.phoneCancelKey,
          guardianCancelKey: req.guardianCancelKey,
          cooling1DelayBlocks: req.cooling1DelayBlocks,
          cooling2DelayBlocks: req.cooling2DelayBlocks,
          beginFallbackFeeSat: req.beginFallbackFeeSat,
          cooling1AdvanceFallbackFeeSat: req.cooling1AdvanceFallbackFeeSat,
          cooling2AdvanceFallbackFeeSat: req.cooling2AdvanceFallbackFeeSat,
          protectedPanicFallbackFeeSat: req.protectedPanicFallbackFeeSat,
          cooling1PanicFallbackFeeSat: req.cooling1PanicFallbackFeeSat,
          cooling2PanicFallbackFeeSat: req.cooling2PanicFallbackFeeSat,
        },
        funding: { protectedOutpoint: req.protectedOutpoint },
        origins: JSON.parse(originsJson),
        metadata: JSON.parse(metadataJson),
        graph: {
          states: [{ id: 'protected', scriptPubKey, address }],
          transitions: [],
        },
      };
      const manifestHash = await sha256hex(`${vaultId}|${JSON.stringify(manifestNoHash)}`);
      const manifestJson = JSON.stringify({ ...manifestNoHash, manifestHash });
      return {
        ok: true,
        policyId,
        vaultId,
        manifestHash,
        canonicalHex: '00',
        manifestJson,
      };
    },

    async observe(
      manifestJson: string,
      config: ObservationConfigJson,
      events: unknown[],
      observedOutput: ObservedOutputJson | null,
    ): Promise<ObserveResult> {
      await ensure();
      validateConfig(config);
      const manifest = parseManifest(manifestJson, 'observe');
      const fundingOutpoint =
        typeof manifest.funding === 'object' &&
        manifest.funding !== null &&
        typeof (manifest.funding as Record<string, unknown>).protectedOutpoint === 'string'
          ? ((manifest.funding as Record<string, unknown>).protectedOutpoint as string)
          : 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0';
      const fundingTxid = fundingOutpoint.split(':')[0];
      // The protected (funding) script comes from the manifest's OWN advisory
      // graph (the fake's buildManifest writes it), never reimplemented; it
      // falls back to the golden fixture's script for manifests the fake did
      // not build (e.g. the Task 015 import path).
      const graphStates = (manifest.graph as { states?: Array<Record<string, unknown>> } | undefined)
        ?.states;
      const protectedScriptPubKey =
        graphStates && graphStates[0] && typeof graphStates[0].scriptPubKey === 'string'
          ? (graphStates[0].scriptPubKey as string)
          : (
              observationGolden as {
                rescanPlan: { fromHeight0: { protectedScriptPubKey: string } };
              }
            ).rescanPlan.fromHeight0.protectedScriptPubKey;
      const vaultId =
        typeof manifest.vaultId === 'string'
          ? manifest.vaultId
          : 'e70001a4f28ea3acfdd8559ff7c1a4ad5e7f048101cf4e444156b7df789833d2';

      let tipHeight = 0;
      let fundingHeight = 0;
      let reorg: unknown = null;
      let fundingOutputVerified = true;
      let fundingOutputError: string | null = null;
      type FundingState = 'none' | 'mempool' | 'confirmed' | 'spent';
      const facts: { funding: FundingState } = { funding: 'none' };

      const timeline = (events as Array<Record<string, unknown>>).map((e) => {
        const type = e.type as string;
        if (type === 'blockConnected') {
          tipHeight = Math.max(tipHeight, Number(e.height) || 0);
        } else if (type === 'blockDisconnected') {
          tipHeight = Math.max(0, tipHeight - 1);
        } else if (type === 'transactionMempoolSeen') {
          if (e.txid === fundingTxid) facts.funding = 'mempool';
        } else if (type === 'transactionConfirmed') {
          if (e.txid === fundingTxid) {
            facts.funding = 'confirmed';
            fundingHeight = Number(e.height) || 0;
          }
        } else if (type === 'outpointSpent') {
          if (e.outpoint === fundingOutpoint) facts.funding = 'spent';
        } else if (type === 'transactionReplaced') {
          facts.funding = 'spent';
        }
        return { event: e, outcome: { outcome: 'applied' } };
      });

      if (observedOutput) {
        if (observedOutput.scriptPubKey !== protectedScriptPubKey) {
          fundingOutputVerified = false;
          fundingOutputError = 'funding output does not match the protected script';
        }
      }

      const funding = facts.funding;
      const confirmations = funding === 'confirmed' ? tipHeight - fundingHeight + 1 : 0;
      let viewState: string;
      if (fundingOutputError) {
        viewState = 'conflicted';
      } else if (!config.chainDataComplete) {
        viewState = 'unknown';
      } else if (funding === 'none') {
        viewState = 'draft';
      } else if (funding === 'mempool') {
        viewState = 'securing_mempool';
      } else if (funding === 'spent') {
        viewState = 'withdrawal_mempool';
      } else if (confirmations < config.protectionDepth) {
        viewState = 'securing_confirmed';
      } else {
        viewState = 'protected';
      }

      const planBase = (observationGolden as {
        rescanPlan: { fromHeight0: Record<string, unknown> };
      }).rescanPlan.fromHeight0;
      const rescanPlan = { ...planBase, vaultId };
      const summary = {
        viewState,
        tipHeight: tipHeight > 0 ? tipHeight : null,
        activeState: viewState === 'protected' ? 'protected' : null,
        activeStateConfirmationHeight: funding === 'confirmed' ? fundingHeight : null,
        csv:
          funding === 'confirmed'
            ? { blocksRemaining: Math.max(0, config.protectionDepth - confirmations) }
            : null,
        protectionConfirmations: funding === 'confirmed' ? confirmations : null,
        protectionBlocksRemaining:
          funding === 'confirmed'
            ? Math.max(0, config.protectionDepth - confirmations)
            : null,
        pendingTransition: null,
        statuses: [],
        conflicts: [],
        reorg,
        fundingOutputVerified,
      };

      return {
        viewState,
        summary,
        rescanPlan: rescanPlan as ObserveResult['rescanPlan'],
        timeline,
        fundingOutputVerified,
        fundingOutputError,
      };
    },

    async seedMatch(
      manifestJson: string,
      mnemonic: string,
      _passphrase: string,
    ): Promise<SeedMatchResult> {
      await ensure();
      const manifest = parseManifest(manifestJson, 'seedMatch');
      if (mnemonic !== GOLDEN_MNEMONIC) {
        return { ok: true, report: { matches: false } };
      }
      // Task 018: mirror the real `seed_match` binding's FIRST rejection — a
      // manifest whose committed withdrawal origin fingerprint differs from
      // the unlocking seed's fingerprint is a non-match (the real binding
      // rejects with `MasterFingerprintMismatch`; the fake signals the same
      // partition through `report.matches === false`). This is what makes the
      // seed-match partition (one kit, one matching + one non-matching
      // manifest, same import) constructible in the jsdom suite.
      const origins0 = (manifest.origins ?? {}) as Record<string, unknown>;
      const withdrawalOrigin0 = origins0.withdrawal as { masterFingerprint?: string } | undefined;
      if (
        withdrawalOrigin0 &&
        typeof withdrawalOrigin0.masterFingerprint === 'string' &&
        withdrawalOrigin0.masterFingerprint !== GOLDEN_FINGERPRINT
      ) {
        return { ok: true, report: { matches: false } };
      }
      const origins = (manifest.origins ?? {}) as Record<string, unknown>;
      const policy = (manifest.policy ?? {}) as Record<string, unknown>;
      const origin = (slot: string): { path?: string; masterFingerprint?: string } | null => {
        const o = origins[slot];
        return typeof o === 'object' && o !== null ? (o as Record<string, unknown>) : null;
      };
      const withdrawalOrigin = origin('withdrawal');
      const phoneCancelOrigin = origin('phoneCancel');
      const spendingOrigin = origin('spendingDestination');
      const safetyOrigin = origin('safetyDestination');
      const scriptToKey = (script: unknown): string => {
        if (typeof script !== 'string' || !script.startsWith('5120')) return '00';
        return script.slice(4);
      };
      // Mirror the real binding: `seed_match` reports paths as hardened number
      // arrays ([0x8000_0056, 0x8000_0001, 0x8000_0000, role, index]), the
      // same vocabulary as `derive_keys_at`.
      const pathArr = (p?: string): number[] =>
        (p ?? 'm')
          .replace(/^m\//, '')
          .split('/')
          .map((seg) => (seg.endsWith("'") ? 0x8000_0000 + Number(seg.slice(0, -1)) : Number(seg)));
      const matched = (o: { path?: string } | null, key: string) =>
        o ? { matched: { path: pathArr(o.path), xOnlyPublicKey: key } } : 'notRecorded';

      const violation = state.seedMatchViolation;
      const guardianForeign = state.guardianKeyNotForeign ? false : true;
      return {
        ok: true,
        report: {
          masterFingerprint:
            violation === 'fingerprint' ? '00000000' : GOLDEN_FINGERPRINT,
          withdrawal:
            violation === 'withdrawal'
              ? { path: pathArr("m/86'/1'/0'/3/999"), xOnlyPublicKey: '00' }
              : {
                  path: pathArr(withdrawalOrigin?.path),
                  xOnlyPublicKey: String(policy.withdrawalKey ?? '00'),
                },
          phoneCancel:
            violation === 'phoneCancel'
              ? { path: pathArr("m/86'/1'/0'/4/999"), xOnlyPublicKey: '00' }
              : {
                  path: pathArr(phoneCancelOrigin?.path),
                  xOnlyPublicKey: String(policy.phoneCancelKey ?? '00'),
                },
          spendingDestination:
            violation === 'spendingNotMatched'
              ? 'notRecorded'
              : matched(spendingOrigin, scriptToKey(policy.spendingScriptPubKey)),
          safetyDestination:
            violation === 'safetyNotMatched'
              ? 'notRecorded'
              : matched(safetyOrigin, scriptToKey(policy.safetyScriptPubKey)),
          guardianKeyIsForeign: violation === 'guardianForeign' ? false : guardianForeign,
        },
      };
    },

    async vaultPlan(manifestJson: string): Promise<VaultPlanResult> {
      await ensure();
      if (state.vaultPlanError) {
        throw new WasmError('vaultPlan', state.vaultPlanError);
      }
      const manifest = parseManifest(manifestJson, 'vaultPlan');
      const vaultId = String(manifest.vaultId);
      if (!/^[0-9a-f]{64}$/.test(vaultId)) {
        throw new WasmError('vaultPlan', 'manifest has no valid vaultId');
      }
      // The real binding rejects an unverifiable manifest; the fake mirrors
      // that by requiring the declared identifiers to be well formed.
      if (
        typeof manifest.manifestHash !== 'string' ||
        !/^[0-9a-f]{64}$/.test(manifest.manifestHash)
      ) {
        throw new WasmError('vaultPlan', 'manifest has no valid manifestHash');
      }
      if (typeof manifest.policyId !== 'string' || !/^[0-9a-f]{64}$/.test(manifest.policyId)) {
        throw new WasmError('vaultPlan', 'manifest has no valid policyId');
      }
      const policyId = manifest.policyId;
      const manifestHash = manifest.manifestHash;
      return {
        ok: true,
        vaultId,
        policyId,
        manifestHash,
        graph: buildVaultPlanGraph(manifest),
      };
    },

    async signTransitionAt(
      manifestJson: string,
      mnemonic: string,
      _passphrase: string,
      requestJson: string,
    ): Promise<SignTransitionResult> {
      await ensure();
      if (mnemonic !== GOLDEN_MNEMONIC) {
        throw new WasmError('signTransitionAt', 'seed mismatch');
      }
      const { kind, role, account, index } = validateSignTransitionAtRequest(requestJson);
      if (state.signTransitionError) {
        throw new WasmError('signTransitionAt', state.signTransitionError);
      }
      const manifest = parseManifest(manifestJson, 'signTransitionAt');
      // The fake mirrors the real binding's key-mismatch refusal: the
      // requested (account, index) must match the manifest's committed origin
      // for the derived role, else the verbatim LeafKeyMismatch.
      const origins = (manifest.origins ?? {}) as Record<string, unknown>;
      const slot = role === 4 ? 'phoneCancel' : 'withdrawal';
      const origin = origins[slot] as { path?: string } | undefined;
      const expectedIndex = (origin?.path ?? '').split('/').pop();
      if (account !== 0 || String(index) !== expectedIndex) {
        throw new WasmError(
          'signTransitionAt',
          `leaf key mismatch for ${kind} in state ${kind.startsWith('panic-') ? (kind === 'panic-protected' ? 'protected' : kind === 'panic-cooling1' ? 'cooling1' : 'cooling2') : kind === 'begin' ? 'protected' : kind === 'advance-cooling1' ? 'cooling1' : 'cooling2'}: expected key for ${slot} at index ${expectedIndex}`,
        );
      }
      const w = FROZEN_SIGNING_WEIGHTS[kind] ?? { wu: 615, vsize: 154 };
      const txid = GOLDEN_TRANSITION_TXIDS[kind] ?? '00'.repeat(32);
      const kindIndex = TRANSITION_KINDS.indexOf(kind as (typeof TRANSITION_KINDS)[number]);
      // The fake's signed parent is valid lowercase hex whose second nibble
      // encodes the kind index, so the fake's parent-binding check can
      // distinguish one transition's parent from another's.
      const signedRawHex = `f${kindIndex}${txid}${'00'.repeat(32)}`;
      const stateName =
        kind === 'begin' || kind === 'panic-protected'
          ? 'protected'
          : kind === 'advance-cooling1' || kind === 'panic-cooling1'
            ? 'cooling1'
            : 'cooling2';
      const leaf =
        kind === 'begin'
          ? 'begin'
          : kind.startsWith('advance-')
            ? kind
            : 'cancel-phone';
      return {
        ok: true,
        transition: kind,
        state: stateName,
        leaf,
        path: `m/86'/1'/0'/${role}/${index}`,
        txid,
        signedRawHex,
        tapleafHash: '11'.repeat(32),
        sighash: '22'.repeat(32),
        signature: '33'.repeat(64),
        witnessItems: ['44'.repeat(64), '55'.repeat(68), '66'.repeat(33)],
        signedWeightWu: w.wu,
        signedVsize: w.vsize,
      };
    },

    async planAndSignP2aChildAt(
      _manifestJson: string,
      mnemonic: string,
      _passphrase: string,
      requestJson: string,
    ): Promise<P2aChildResult> {
      await ensure();
      if (mnemonic !== GOLDEN_MNEMONIC) {
        throw new WasmError('planAndSignP2aChildAt', 'seed mismatch');
      }
      if (state.forcedPlanValidationError) {
        throw new WasmError('planAndSignP2aChildAt', state.forcedPlanValidationError);
      }
      const parsed = validateP2aChildRequest(requestJson);
      if (state.planError) {
        throw new WasmError('planAndSignP2aChildAt', state.planError);
      }
      // The fake's parent binding: the second nibble of the signed parent
      // encodes the kind index; a parent from a different transition is
      // refused with the exact frozen message.
      if (parsed.parentSignedHex.length >= 2) {
        const kindIndex = Number.parseInt(parsed.parentSignedHex[1], 16);
        const expectedIndex = TRANSITION_KINDS.indexOf(
          parsed.transition as (typeof TRANSITION_KINDS)[number],
        );
        if (kindIndex !== expectedIndex) {
          throw new WasmError(
            'planAndSignP2aChildAt',
            `parentSignedHex does not match the compiled ${parsed.transition} transition`,
          );
        }
      }
      // The golden fee-source script (the fake's derived (0,5,0) key); the
      // change script must equal it.
      const feeScript = F['0:5:0']?.spk;
      if (parsed.changeScriptPubKey !== feeScript) {
        throw new WasmError(
          'planAndSignP2aChildAt',
          "changeScriptPubKey is not this wallet's fee-source script",
        );
      }
      const plan = (signingGolden as {
        p2aChild: { plan: P2aChildPlanJson };
      }).p2aChild.plan;
      const childFeeSat =
        state.childFeeSatOverride !== null ? state.childFeeSatOverride : plan.childFeeSat;
      const effectiveTarget = Math.max(
        parsed.targetSatPerVbyte,
        parsed.minimumPackageSatPerVbyte,
      );
      const planOut: P2aChildPlanJson = {
        ...plan,
        childFeeSat,
        effectiveTargetSatPerVbyte: effectiveTarget,
        selectedFeeSources: parsed.feeSources.map((f) => f.outpoint),
      };
      if (parsed.planOnly) {
        return {
          ok: true,
          transition: parsed.transition,
          plan: planOut,
        };
      }
      const childTxid = `77${'0'.repeat(62)}`;
      return {
        ok: true,
        transition: parsed.transition,
        plan: planOut,
        childHex: `f9${childTxid}${'00'.repeat(32)}`,
        childTxid,
        signatures: ['88'.repeat(64)],
        signedWeightWu: plan.expectedSignedChildWeightWu,
        signedVsize: plan.expectedSignedChildVsize,
      };
    },

    async compileBucket(requestJson: string): Promise<CompileBucketResult> {
      await ensure();
      if (state.compileBucketError) {
        throw new WasmError('compileBucket', state.compileBucketError);
      }
      const parsed = validateCompileBucketRequest(requestJson);
      const minViable = minViableFixture(parsed.policy);
      const plan = planBucketsFixture(
        parsed.ingressAmountSat,
        parsed.inputCount,
        parsed.targetSatPerVbyte,
        minViable,
      );
      return {
        ok: true,
        buckets: plan.buckets.map((amountSat) => ({ amountSat })),
        remainderSat: plan.remainderSat,
      };
    },

    async compileDeposit(requestJson: string): Promise<CompileDepositResult> {
      await ensure();
      if (state.compileDepositError) {
        throw new WasmError('compileDeposit', state.compileDepositError);
      }
      const parsed = validateCompileDepositRequest(requestJson);
      // Zero-bucket plan: the frozen no-sweep case (sweep: null, no buckets).
      if (parsed.plan.buckets.length === 0) {
        return { ok: true, sweep: null, buckets: [] };
      }
      const totalIngress = parsed.ingressInputs.reduce((acc, i) => acc + i.valueSat, 0);
      const bucketSum = parsed.plan.buckets.reduce((acc, b) => acc + b.amountSat, 0);
      const feeSat = totalIngress - (bucketSum + parsed.plan.remainderSat);
      const txid = await sha256hex(
        `${parsed.ingressInputs.map((i) => i.outpoint).join('|')}|${bucketSum}|${parsed.plan.remainderSat}`,
      );
      const unsignedHex = `02${txid}${parsed.plan.buckets.length.toString(16).padStart(2, '0')}00`;
      // Precompute each bucket's deterministic protected script/address (the
      // map callback must stay synchronous).
      const bucketScripts = await Promise.all(
        parsed.plan.buckets.map(async (b) => {
          const digest = await sha256hex(String(b.amountSat));
          return { scriptPubKey: `5120${digest.slice(0, 64)}`, address: `bcrt1p${digest.slice(0, 58)}` };
        }),
      );
      const buckets = parsed.plan.buckets.map((b, i) => {
        const policy = parsed.bucketPolicies[i];
        return {
          request: {
            network: policy.network ?? 'regtest',
            protectedOutpoint: `${txid}:${i}`,
            protectedAmountSat: b.amountSat,
            spendingScriptPubKey: policy.spendingScriptPubKey ?? '0014' + '22'.repeat(20),
            safetyScriptPubKey: policy.safetyScriptPubKey ?? '0014' + '11'.repeat(20),
            withdrawalKey: policy.withdrawalKey ?? '00'.repeat(32),
            phoneCancelKey: policy.phoneCancelKey ?? '00'.repeat(32),
            guardianCancelKey: policy.guardianCancelKey ?? '00'.repeat(32),
            cooling1DelayBlocks: policy.cooling1DelayBlocks ?? 3,
            cooling2DelayBlocks: policy.cooling2DelayBlocks ?? 3,
            beginFallbackFeeSat: policy.beginFallbackFeeSat ?? 1000,
            cooling1AdvanceFallbackFeeSat: policy.cooling1AdvanceFallbackFeeSat ?? 1000,
            cooling2AdvanceFallbackFeeSat: policy.cooling2AdvanceFallbackFeeSat ?? 1000,
            protectedPanicFallbackFeeSat: policy.protectedPanicFallbackFeeSat ?? 1000,
            cooling1PanicFallbackFeeSat: policy.cooling1PanicFallbackFeeSat ?? 1000,
            cooling2PanicFallbackFeeSat: policy.cooling2PanicFallbackFeeSat ?? 1000,
          },
          states: [
            {
              id: 'protected',
              scriptPubKey: bucketScripts[i].scriptPubKey,
              address: bucketScripts[i].address,
              amountSat: b.amountSat,
            },
          ],
          transitions: [],
        };
      });
      const sweep = state.compileDepositSweepNull
        ? null
        : { unsignedHex, txid, feeSat };
      return { ok: true, sweep, buckets };
    },

    async signDepositSweep(
      mnemonic: string,
      _passphrase: string,
      requestJson: string,
    ): Promise<SignDepositSweepResult> {
      await ensure();
      if (state.forcedSignDepositSweepError) {
        throw new WasmError('signDepositSweep', state.forcedSignDepositSweepError);
      }
      const parsed = validateSignDepositSweepRequest(requestJson);
      if (state.signDepositSweepError) {
        throw new WasmError('signDepositSweep', state.signDepositSweepError);
      }
      if (mnemonic !== GOLDEN_MNEMONIC) {
        throw new WasmError('signDepositSweep', 'seed mismatch');
      }
      // The script-mismatch rejection (mirrors the real binding's
      // derive-and-compare-before-signing): every input's script must equal
      // the derived (account, role 0, index) P2TR script.
      parsed.inputs.forEach((input, i) => {
        const derived = fixtureEntry(input.account, 0, input.index, 'regtest').p2trScriptPubKey;
        if (input.scriptPubKey !== derived) {
          throw new WasmError(
            'signDepositSweep',
            `scriptPubKey for input ${i} is not this wallet's IngressExternal script`,
          );
        }
      });
      // Only now is a signature "produced" (the spy surface for test 9).
      state.signDepositSweepSignCount += 1;
      const txid = `9a${'0'.repeat(62)}`;
      return {
        ok: true,
        signedHex: `02${txid}${'00'.repeat(20)}`,
        txid,
        signatures: parsed.inputs.map((_, i) => `aa${(i + 1).toString().padStart(126, '0')}`),
      };
    },

    async addressToScriptPubKey(requestJson: string): Promise<AddressToScriptPubKeyResult> {
      await ensure();
      if (state.addressToScriptPubKeyError) {
        throw new WasmError('addressToScriptPubKey', state.addressToScriptPubKeyError);
      }
      let value: unknown;
      try {
        value = JSON.parse(requestJson);
      } catch (err) {
        throw new WasmError('addressToScriptPubKey', `invalid request JSON: ${String(err)}`);
      }
      if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        throw new WasmError('addressToScriptPubKey', 'request must be a JSON object');
      }
      const obj = value as Record<string, unknown>;
      const extra = Object.keys(obj).filter((k) => k !== 'address' && k !== 'network');
      if (extra.length > 0) {
        throw new WasmError('addressToScriptPubKey', `unknown request field: ${extra[0]}`);
      }
      if (typeof obj.network !== 'string') {
        throw new WasmError('addressToScriptPubKey', 'missing request field: network');
      }
      if (obj.network === 'mainnet') {
        throw new WasmError('addressToScriptPubKey', 'mainnet is not supported');
      }
      if (obj.network !== 'regtest' && obj.network !== 'signet') {
        throw new WasmError('addressToScriptPubKey', `unsupported network: ${String(obj.network)}`);
      }
      if (typeof obj.address !== 'string' || obj.address.length === 0) {
        throw new WasmError(
          'addressToScriptPubKey',
          'request field address must be a non-empty string',
        );
      }
      const address = obj.address;
      const network = obj.network as 'regtest' | 'signet';
      // Mirror `Address::from_str`: uppercase-mixed bech32/base58 is rejected
      // (BIP-173/350); no case-folding is added.
      if (/[A-Z]/.test(address) && /[a-z]/.test(address)) {
        throw new WasmError('addressToScriptPubKey', 'invalid address: mixed case is not allowed');
      }
      // Mirror `require_network`: an address whose encoding implies a
      // different network than requested is a typed rejection (the
      // network-switch-staleness case lands here). The message mirrors the
      // real binding's verbatim `ParseError::NetworkValidation` text
      // ("invalid address: validation error").
      const implied = impliedNetwork(address);
      if (implied !== null && implied !== network) {
        throw new WasmError('addressToScriptPubKey', 'invalid address: validation error');
      }
      // Coarse plausibility mirror of a real parse (a real address is
      // 26..=90 bech32/base58 characters).
      if (address.length < 26 || address.length > 90 || !/^[a-zA-Z0-9]+$/.test(address)) {
        throw new WasmError('addressToScriptPubKey', 'invalid address: not a plausible address');
      }
      const digest = await sha256hex(address);
      return {
        ok: true,
        scriptPubKey: `5120${digest.slice(0, 64)}`,
        addressType: 'p2tr',
      };
    },

    async generateMnemonic(): Promise<GenerateMnemonicResult> {
      await ensure();
      if (state.generateMnemonicError) {
        throw new WasmError('generateMnemonic', state.generateMnemonicError);
      }
      return { ok: true, mnemonic: FAKE_GENERATED_MNEMONIC };
    },

    async planAndSignSpend(
      mnemonic: string,
      _passphrase: string,
      requestJson: string,
    ): Promise<PlanAndSignSpendResult> {
      await ensure();
      if (state.forcedPlanAndSignSpendError) {
        throw new WasmError('planAndSignSpend', state.forcedPlanAndSignSpendError);
      }
      const parsed = validatePlanAndSignSpendRequest(requestJson);
      if (state.planAndSignSpendError) {
        throw new WasmError('planAndSignSpend', state.planAndSignSpendError);
      }
      if (mnemonic !== GOLDEN_MNEMONIC) {
        throw new WasmError('planAndSignSpend', 'seed mismatch');
      }
      const plan = planSpendFixture(
        parsed.inputs.map((i) => ({
          outpoint: i.outpoint,
          valueSat: i.valueSat,
          scriptPubKey: i.scriptPubKey,
        })),
        parsed.destinationScriptPubKey,
        parsed.amount,
        parsed.targetSatPerVbyte,
        parsed.changeScriptPubKey,
      );
      const result = {
        ok: true as const,
        plan,
      };
      if (parsed.planOnly) {
        return result;
      }
      // Sign: verify each selected input's script against its derived
      // (account, role, index) key BEFORE any signature (mirrors the real
      // binding's derive-and-compare-before-signing).
      const selected = parsed.inputs.filter((i) => plan.selectedInputs.includes(i.outpoint));
      selected.forEach((input, i) => {
        const derived = fixtureEntry(input.account, input.role, input.index, 'regtest').p2trScriptPubKey;
        if (input.scriptPubKey !== derived) {
          throw new WasmError(
            'planAndSignSpend',
            `input script mismatch at ${i}: expected ${input.scriptPubKey} derived ${derived}`,
          );
        }
      });
      state.planAndSignSpendSignCount += 1;
      const txid = `ab${'0'.repeat(62)}`;
      return {
        ok: true,
        plan,
        signedHex: `02${txid}${'00'.repeat(20)}`,
        txid,
        signatures: selected.map((_, i) => `bb${(i + 1).toString().padStart(126, '0')}`),
        signedWeightWu: plan.expectedSignedWeightWu,
        signedVsize: plan.expectedSignedVsize,
      };
    },
  };
  return state;
}

export const fakeWasmPort: FakePort = makeFake();
