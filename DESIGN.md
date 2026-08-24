# CTV Vault Wallet — Prototype Design

Status: proposed architecture for implementation planning  
Last updated: 2026-08-11  
Target networks: Bitcoin Inquisition Regtest and Signet  
Mainnet: explicitly unsupported

## 1. Executive summary

This project is a mobile-first wallet prototype that demonstrates a concrete value proposition for BIP-119 `OP_CHECKTEMPLATEVERIFY` (CTV): the convenience of ordinary single-key mobile spending combined with delayed, independently cancellable withdrawals from protected savings.

The product presents two balances:

- **Spending** is an ordinary phone-controlled wallet balance.
- **Protected savings** consists of CTV-encumbered UTXOs. Moving a protected UTXO into Spending requires advancing it through a visible withdrawal pipeline. During that pipeline, either the phone or an optional guardian/watchtower can cancel the withdrawal to a fixed safety destination.

The prototype is a real wallet, not a transaction visualizer or scripted CLI demonstration. It constructs, signs, broadcasts, observes, and cancels actual CTV transactions on Bitcoin Inquisition. Regtest provides a fast deterministic development environment; Signet provides a public environment where other developers can try the wallet.

The architecture deliberately isolates consensus-sensitive code in a pure Rust library. The web wallet calls that library through WebAssembly, while native backend and guardian services use the same Rust implementation directly. This is the primary seam that allows work to be divided among smaller implementation agents without duplicating transaction logic.

Version zero makes the following simplifying choices:

- Mobile-first installable web app rather than a native application.
- P2TR script-path vault outputs with an intentionally unspendable internal key.
- One input per CTV transition, always at input index zero.
- Two cooling stages in the default UI; the compiler accepts a configurable nonzero number of stages.
- Whole-bucket withdrawals. Deposits may be split into a small number of independently vaulted buckets.
- Cancellation is an any-of policy: phone, guardian, or both may have independent cancel leaves.
- Every cancel leaf commits to the same fixed safety output for that state.
- Cancellation terminates in the safety wallet. Re-vaulting after cancellation is deferred.
- Every precommitted vault transition is a version-3 transaction with a 240-satoshi
  Pay-to-Anchor (P2A) output and a small committed fallback fee. Normal broadcast
  uses a dynamically priced CPFP child and package relay. Zero-satoshi ephemeral-dust
  anchors are deferred until their cancellation interactions are fully validated.
- Ordinary fresh receive addresses first. BIP-352 Silent Payments are deferred.
- No mainnet mode, no real-money safety claims, and prominent prototype warnings.

## 2. Product thesis

### 2.1 User promise

The wallet's intended promise is:

> A phone key is sufficient for normal use. Compromising that key can begin a savings withdrawal, but it cannot immediately steal protected funds. The legitimate owner or an independent guardian has a bounded window in which to move those funds to safety.

This is not identical to multisig security. A multisig can resist a one-key compromise without requiring detection. A vault resists theft only if an authorized cancellation occurs before the withdrawal delay expires. The prototype must communicate that distinction honestly.

### 2.2 Why the GUI is part of the protocol demonstration

The important behavior of a vault happens over time. A CLI can prove that a script validates, but it does not help a user understand:

- which funds are immediately spendable;
- which funds are protected;
- whether a withdrawal is expected or suspicious;
- how much time remains to react;
- who can cancel;
- where funds go after cancellation; or
- what happens when a phone is lost or compromised.

The mobile UI makes these states and choices tangible. The application must therefore treat state presentation, countdowns, notifications, and recovery actions as core functionality rather than polish.

### 2.3 Primary demonstration story

The canonical demonstration is:

1. Create a wallet on Regtest.
2. Configure a phone cancel key, a guardian, and a safety destination.
3. Receive coins into Savings.
4. Observe the payment move from **Detected** to **Protecting** to **Protected**.
5. Initiate a legitimate withdrawal and advance it through both cooling stages.
6. Receive the matured bucket in Spending and make an ordinary payment.
7. Run the attack simulation: use the compromised phone key to start a second withdrawal.
8. Observe the alert in a separate guardian console.
9. Cancel from the guardian console.
10. Confirm that the committed cancellation moves funds to the configured safety destination and that the attacker cannot redirect them.

The same sequence must work on Signet, except that blocks are mined externally and the UI never exposes Regtest-only controls.

## 3. Goals and non-goals

### 3.1 Goals

- Demonstrate CTV with actual consensus validation on Bitcoin Inquisition.
- Provide a polished mobile-sized experience usable from a shared URL.
- Separate ordinary spending from protected savings.
- Automatically vault eligible incoming Savings payments when the app is active.
- Allow a user to start and advance delayed withdrawals using only the phone key.
- Allow the phone and an optional guardian to cancel independently.
- Ensure cancel authorities cannot alter the safety destination.
- Make every state and deadline understandable without exposing Bitcoin transaction internals.
- Teach the CTV security model through a consumer-facing Learn experience and attack walkthrough.
- Keep exact scripts, hashes, manifests, and raw transactions available through developer artifacts and service APIs without making them a wallet screen.
- Export and import a contract recovery kit.
- Make Regtest setup reproducible with a single documented command.
- Make module interfaces precise enough for independent implementation and contract testing.

### 3.2 Non-goals for the prototype

- Mainnet support or a hidden mainnet configuration.
- Protecting real bitcoin.
- A formal security audit or production-readiness claim.
- Arbitrary partial withdrawals from a single vault UTXO.
- Infinite or cyclic re-vaulting.
- Hardware-wallet signing.
- Silent Payments receive scanning.
- Production push notifications or reliable mobile background execution.
- A production custodial relationship, identity verification, or recovery-service billing.
- Multiple guardian thresholds or arbitrary Miniscript cancel policies.
- A general Sapio-like contract language.
- A general-purpose Bitcoin wallet supporting every script type.
- Production-grade dynamic fee management.

## 4. Vocabulary

The implementation and UI must use these terms consistently.

| Term | Meaning |
| --- | --- |
| Ingress | A conventional phone-controlled output that has been received but not yet swept into a vault. |
| Spending | Ordinary phone-controlled P2TR outputs that can be spent immediately. |
| Vault bucket | One independently vaulted, amount-specific savings UTXO and its finite transaction graph. |
| Protected | A confirmed vault bucket that has not begun withdrawal. |
| Cooling stage | A CTV-controlled state between Protected and Spending. |
| Advance | Spend a cooling-stage output to the next committed stage after its CSV delay. |
| Cancel | Spend a Protected or cooling-stage output through an authorized CTV leaf to the safety destination. |
| Phone key | A key derived from the local wallet seed and used for a specific role. |
| Cancel authority | A public key with a Taproot leaf that authorizes a fixed cancellation template. |
| Guardian | An optional remote cancel authority and monitoring service. It is not automatically the safety destination. |
| Safety destination | The fixed scriptPubKey receiving funds after cancellation. It may be self-custodial or managed. |
| Panic transaction | The CTV-committed cancellation transaction from a particular state to its safety destination. |
| Contract manifest | Canonical public data needed to reconstruct, inspect, and monitor one vault bucket. |
| Recovery kit | One or more manifests plus wallet metadata needed to rediscover and safely operate existing contracts. It does not contain the phone seed. |
| Chain observation | Untrusted evidence received from a node gateway about blocks, transactions, and mempool state. |

## 5. System context

```mermaid
flowchart LR
    User[Wallet user] --> Web[Mobile PWA]
    RecoveryUser[Recovery operator] --> Safety[Safety wallet or managed custodian]
    GuardianUser[Guardian operator] --> GuardianUI[Guardian console]

    Web -->|WASM calls| CoreWasm[vault-core WASM]
    Web -->|HTTP + SSE| Gateway[Node gateway]
    GuardianUI --> Guardian[Guardian service]
    Guardian -->|native Rust| CoreNative[vault-core]
    Gateway --> InqA[Bitcoin Inquisition node]
    Guardian --> InqB[Bitcoin Inquisition node]

    InqA --> Network[Regtest or Signet]
    InqB --> Network
    Guardian -->|committed panic transaction| Safety
```

The gateway and guardian may share a Bitcoin Inquisition node in local development. They are separate trust domains and must support separate nodes in configuration so a compromised or unavailable wallet backend does not blind the guardian.

## 6. Trust boundaries and threat model

### 6.1 Protected assets

- Phone seed and derived private keys.
- Guardian private key.
- Recovery/safety private keys, held outside this application unless using a demo custodian.
- Vault manifests and transaction graph metadata, which are not signing secrets but are privacy-sensitive and required for convenient recovery.
- Accurate knowledge of the current chain and mempool state.

### 6.2 Trusted components

For consensus correctness, only locally executed `vault-core` code and Bitcoin Inquisition validation are trusted.

The browser trusts its local execution environment with the phone seed. This is acceptable for a test-network prototype but is not a production mobile security boundary.

A guardian is trusted for availability and timely cancellation, not custody. CTV constrains its cancellation signature to the panic transaction.

The safety wallet is trusted to secure funds after cancellation. Its policy is outside the vault wallet's consensus logic.

### 6.3 Untrusted or partially trusted components

- The node gateway may omit, delay, reorder, or fabricate observations. The client treats its events as hints and reconciles them against RPC-derived transaction/block data.
- The guardian may refuse to act or may nuisance-cancel. It must not be able to redirect funds.
- The P2P network may delay transactions or apply unexpected relay policy.
- Senders may send dust, low-fee replaceable transactions, or conflicting transactions to ingress addresses.
- Wall-clock estimates are advisory. CSV maturity is determined from chain state.

### 6.4 Threat cases

| Threat | Expected result |
| --- | --- |
| Phone withdrawal key compromised | Attacker can initiate and advance withdrawals as delays mature. Owner or guardian can cancel before final release. |
| Phone cancel key compromised | Attacker can nuisance-cancel only to the committed safety destination. |
| Entire phone application compromised | Attacker can initiate, advance, or nuisance-cancel. It cannot redirect a CTV transition or spend the safety output without its separate keys. Independent monitoring is required. |
| Guardian key compromised | Attacker can nuisance-cancel registered vault states but cannot redirect funds. |
| Gateway compromised | Attacker can mislead or censor the UI but cannot sign. Client must allow backend replacement and raw transaction export. |
| Guardian unavailable | Phone cancellation remains available if configured. Security degrades to user monitoring. |
| Phone lost | Guardian can cancel if configured. Without another cancel authority, protected funds may become inaccessible. Onboarding must make this explicit. |
| Safety keys compromised | Vault funds are not directly spendable by those keys, but any cancellation that reaches the safety destination becomes stealable. Keep cancel authority and destination control separate when possible. |
| Chain reorganization | Confirmation-dependent states and CSV deadlines roll back and are recomputed. |
| Malicious or incorrect deposit amount | Sender pays only an ordinary ingress address. The app creates a fresh amount-specific vault after observing the actual amount. |
| Fee market changes after vault creation | The parent has only a small fallback fee. The broadcaster constructs a fresh P2A child at the current feerate and submits the parent/child package. |

### 6.5 Security invariants

These invariants are mandatory and should become executable tests:

1. Every protected or cooling-stage output has no known Taproot key-path private key.
2. Every nonterminal spend path either validates a committed CTV template or is rejected.
3. Every cancel path pays its primary value only to the manifest's safety scriptPubKey.
4. No cancel authority can select an arbitrary output at signing time.
5. Every normal withdrawal transition creates exactly one next-state primary output.
6. Every vault transition uses a single input at index zero in version zero.
7. All scriptSigs are empty.
8. Amount conservation is checked for every edge before a graph is returned.
9. Every nonterminal output remains above the configured minimum viable amount.
10. Manifests are canonical, versioned, hashed, and independently recomputable.
11. Import never trusts serialized scripts or hashes without recomputing them from typed policy inputs.
12. A UI state never declares a CSV transition mature based only on wall-clock time.

## 7. Repository architecture

The proposed monorepo layout is:

```text
ctv-vault-wallet/
├── Cargo.toml
├── package.json
├── DESIGN.md
├── README.md
├── crates/
│   ├── vault-core/          # Pure transaction, script, policy, and state logic
│   ├── vault-wasm/          # Narrow wasm-bindgen adapter around vault-core
│   └── api-types/           # Versioned Rust HTTP/event DTOs and OpenAPI schema
├── services/
│   ├── node-gateway/        # Bitcoin Inquisition RPC facade and chain observer
│   └── guardian/            # Vault registration, monitoring, cancel signing/broadcast
├── apps/
│   └── web/                 # Mobile-first PWA and guardian demo console
├── infra/
│   ├── docker/              # Pinned Bitcoin Inquisition and service images
│   └── config/              # Regtest and Signet example configurations
├── test-vectors/
│   ├── bip119/              # Vendored/pinned upstream vector metadata
│   └── project/             # Canonical manifest and graph golden vectors
└── tests/
    ├── integration/         # Rust service/node integration tests
    └── e2e/                 # Browser-level Regtest scenarios
```

### 7.1 Dependency direction

Dependencies must point inward:

```text
web ──> vault-wasm ──> vault-core
web ──> generated API client ──> api-types schema
node-gateway ──> api-types
guardian ──> api-types + vault-core
vault-core ──> rust-bitcoin/secp256k1 only
```

`vault-core` must never depend on a web framework, database, Bitcoin RPC client, filesystem, clock, or async runtime. This makes it deterministic and easy to test.

### 7.2 Technology choices

The implementation plan should treat these as defaults rather than reopen them in
each work package:

| Area | Choice | Reason |
| --- | --- | --- |
| Workspace | Rust Cargo workspace plus a pnpm workspace | One lockfile per ecosystem and straightforward package-level commands. |
| Consensus-sensitive core | Stable Rust, `rust-bitcoin`, and `secp256k1` | Strong types, native/WASM reuse, and byte-level control over scripts. |
| Browser binding | `wasm-bindgen` | A deliberately thin generated TypeScript boundary over `vault-core`. |
| Web application | React, TypeScript, and Vite | Mature PWA and component-testing ecosystem with an easy later Capacitor wrapper. |
| Browser persistence | IndexedDB through Dexie | Explicit transactions and migrations without a remote database dependency. |
| Service runtime | Tokio and Axum | Small Rust HTTP/SSE services that can reuse workspace types. |
| Bitcoin RPC | `bitcoincore-rpc` | Typed access to Bitcoin Inquisition's Bitcoin Core-compatible RPC. |
| Service persistence | SQLite with checked-in migrations | Reproducible single-node prototype services with inspectable local state. |
| API contract | Rust DTOs plus generated, checked OpenAPI and TypeScript artifacts | One reviewable contract used by services, mocks, and the web app. |
| Rust tests | Built-in test harness plus property tests | Fast unit tests and generated invariant coverage. |
| Web tests | Vitest, Testing Library, and Playwright | Component, contract, and two-browser-context lifecycle coverage. |
| Local orchestration | Docker Compose behind a `just` command surface | Reproducible node/services while keeping developer commands stable. |

Exact dependency versions belong in committed lockfiles. Bootstrap pins a Rust
toolchain, Node LTS line, pnpm version, and Bitcoin Inquisition image digest before
parallel feature work begins.

### 7.3 Stable command surface

The root workspace exposes a small command contract that integration tasks may rely
on even if internal tooling changes:

```text
just setup             # install/check toolchains and generate API/WASM artifacts
just up                 # start the full Regtest development stack
just down               # stop it without deleting state
just reset-regtest      # explicitly delete and recreate only local demo chain state
just test-core          # Rust core and vector tests
just test-services      # service unit/API contract tests
just test-integration   # Bitcoin Inquisition lifecycle tests
just test-web           # browser unit/component tests
just test-e2e           # full two-context Playwright suite
just check              # formatting, lint, generation drift, and all fast tests
```

`reset-regtest` is intentionally separate and visibly destructive. CI calls the same
commands rather than maintaining a second orchestration path.

## 8. Cryptographic roles and key derivation

### 8.1 Phone seed

The prototype creates a BIP-39 mnemonic and derives BIP-32 keys. Only test-network use is allowed. The exact derivation scheme is project-specific and recorded in the recovery kit.

Proposed derivation form:

```text
m / 86' / 1' / account' / role / index
```

`coin_type = 1` is used for both Regtest and Signet. Proposed role numbers:

| Role | Value | Purpose |
| --- | ---: | --- |
| ingress_external | 0 | Fresh addresses for Savings ingress. |
| ingress_change | 1 | Change from ordinary ingress/spending transactions. |
| spending | 2 | Final hot outputs released by vaults. |
| withdrawal | 3 | Authorizes beginning and advancing a withdrawal. |
| phone_cancel | 4 | Authorizes committed panic transactions. |
| fee_source | 5 | Confirmed wallet UTXOs used to fund P2A CPFP children; the P2A output itself is keyless. |

This is not advertised as BIP-86 compatibility beyond its use of Taproot keys. Every derived public key in a manifest includes its full origin path.

### 8.2 Cancel authorities

A policy contains one or more cancel-authority public keys. Version zero supports:

- the phone cancel key;
- zero or one guardian key; and
- future extension keys preserved as typed entries but not exposed in the initial UI.

Each authority gets a separate Taproot leaf. Version zero uses any-of semantics. Threshold cancellation is deferred.

### 8.3 Safety destination

The safety destination is a scriptPubKey, not necessarily a key owned by the wallet. It may represent:

- a P2TR hardware wallet;
- a multisig or Miniscript wallet;
- a managed custodian's unique account-specific address; or
- a Regtest demo recovery wallet.

The manifest stores the exact scriptPubKey and a human-readable address when the script has one. The application must verify that the address network matches the active network.

### 8.4 Taproot internal key

Vault and cooling-stage outputs use a documented NUMS internal key with no known discrete logarithm. No key-path spend is intentionally available. The exact byte value and construction are consensus-critical project constants with golden-vector tests.

The implementation must not silently substitute a wallet key as the internal key.

## 9. Vault policy model

The core compiler accepts a typed policy rather than arbitrary Script:

```rust
struct VaultPolicyV1 {
    network: Network,
    bucket_amount_sat: u64,
    withdrawal_key: XOnlyPublicKey,
    final_spending_key: XOnlyPublicKey,
    cancel_authorities: Vec<CancelAuthority>,
    safety_script_pubkey: ScriptBuf,
    stages: Vec<CoolingStage>,
    fee_policy: PackageFeePolicy,
}

struct CoolingStage {
    relative_delay_blocks: u16,
    require_phone_signature: bool,
}

struct CancelAuthority {
    id: String,
    kind: CancelAuthorityKind,
    public_key: XOnlyPublicKey,
}

struct PackageFeePolicy {
    parent: ParentFeePolicy,
    child_target_sat_per_vbyte: u64,
    minimum_package_sat_per_vbyte: u64,
}

enum ParentFeePolicy {
    StandardP2A {
        anchor_value_sat: u64,
        fallback_sat_per_vbyte: u64,
    },
}
```

Validation rules include:

- at least one cooling stage;
- at least one cancel authority;
- nonzero, BIP-68-compatible block delays;
- unique cancel authority IDs and keys;
- supported network is Regtest or Signet;
- safe output and all next-state outputs remain economically spendable;
- no amount arithmetic overflow or underflow;
- policy complexity remains below explicit limits;
- version-zero graph uses exactly one input per transition.

The UI default is two stages. Regtest demo defaults may use three blocks per stage. Signet demo defaults should be short enough to demonstrate but long enough to observe, and must be clearly labeled as demonstration settings rather than a secure recommendation.

## 10. BIP-119 implementation

### 10.1 Template hash

`vault-core` implements the BIP-119 `DefaultCheckTemplateVerifyHash` directly and validates it against the upstream BIP vectors.

For the P2TR-only version-zero policy, every scriptSig is empty, so the optional scriptSigs hash field is omitted. The general implementation still handles the optional field so the vector tests cover the complete BIP.

The preimage is:

```text
i32_le(transaction.version)
u32_le(transaction.lock_time)
[sha256(serialized scriptSigs), only if any scriptSig is nonempty]
u32_le(input_count)
sha256(concat(u32_le(input.sequence) for each input))
u32_le(output_count)
sha256(concat(consensus_serialize(output) for each output))
u32_le(executing_input_index)
```

The result is the untagged SHA-256 of that preimage.

### 10.2 Opcode representation

CTV uses opcode byte `0xb3`, historically `OP_NOP4`. The project defines one local consensus constant named `OP_CHECKTEMPLATEVERIFY` and byte-level golden tests. Library display names must not affect serialization.

### 10.3 Reference tests

The core test suite must include:

- every applicable upstream BIP-119 vector;
- positive and negative hash vectors constructed by the project;
- mutation tests for every committed field;
- confirmation that changing a prevout does not change the CTV hash;
- confirmation that changing an output amount or script does change the hash;
- confirmation that changing input count, sequence, or input index changes the hash;
- exact script hex snapshots.

## 11. Taproot script templates

### 11.1 Begin-withdrawal leaf

The Protected output has one leaf for beginning the committed withdrawal:

```text
<withdrawal_xonly_pubkey>
OP_CHECKSIGVERIFY
<32-byte begin_withdrawal_template_hash>
OP_CHECKTEMPLATEVERIFY
```

The begin-withdrawal transaction creates the first cooling-stage output.

### 11.2 Advance leaf

Every cooling stage has an advance leaf:

```text
<relative_delay_blocks>
OP_CHECKSEQUENCEVERIFY
OP_DROP
<withdrawal_xonly_pubkey>
OP_CHECKSIGVERIFY
<32-byte next_stage_template_hash>
OP_CHECKTEMPLATEVERIFY
```

For the final stage, the committed transaction creates a normal P2TR output controlled by `final_spending_key`.

### 11.3 Cancel leaves

Protected and cooling-stage outputs contain one leaf per cancel authority:

```text
<cancel_authority_xonly_pubkey>
OP_CHECKSIGVERIFY
<32-byte panic_template_hash_for_this_state>
OP_CHECKTEMPLATEVERIFY
```

Every cancel leaf on the same state uses the same panic template hash. Only the signature key and resulting Taproot control block differ.

### 11.4 Witnesses

A signed script-path witness contains:

```text
<schnorr signature>
<leaf script>
<control block>
```

CTV leaves are finalized locally; the generic Bitcoin Core wallet is not expected to understand them.

### 11.5 Taproot tree layout

Tree layout affects control-block sizes and output keys, so it is part of the manifest format. Version zero uses a deterministic tree builder. Leaves are sorted by a stable role identifier before tree construction; equal-weight deterministic balancing is preferred over probability-weighted Huffman layout for reproducibility.

The compiler records for every leaf:

- role (`begin`, `advance`, or `cancel`);
- authority ID, if any;
- script bytes;
- tapleaf hash;
- control block;
- CTV template hash; and
- expected witness weight.

## 12. Transaction graph

### 12.1 High-level graph

For a two-stage policy:

```mermaid
flowchart LR
    I[Ingress UTXO] -->|sweep| V[Protected bucket]
    V -->|phone begin| S1[Cooling stage 1]
    S1 -->|CSV + phone advance| S2[Cooling stage 2]
    S2 -->|CSV + phone advance| H[Spending P2TR]

    V -->|phone or guardian cancel| R0[Safety output]
    S1 -->|phone or guardian cancel| R1[Safety output]
    S2 -->|phone or guardian cancel| R2[Safety output]
```

Each arrow after the ingress sweep is a separately CTV-committed transaction template.

### 12.2 Transaction defaults

Version-zero templates use:

- transaction version 3, opting into TRUC policy;
- locktime 0;
- one input;
- CTV executing input index 0;
- empty scriptSig;
- deterministic output ordering;
- `SIGHASH_DEFAULT` Schnorr signatures;
- BIP-68 block delays, not time-based delays.

The begin-withdrawal and panic transactions use an RBF-signaling sequence that does not activate a relative lock. Advance transactions use the exact BIP-68 sequence corresponding to their stage delay. Because CTV commits to sequences, these values are immutable after compilation.

### 12.3 Output ordering

The primary next-state, hot, or safety output is always output zero. Output one is
the 240-satoshi P2A output with scriptPubKey `OP_1 <0x4e73>` (hex `51024e73`).
Additional outputs are not supported in version zero.

### 12.4 Reverse graph compilation

The graph is compiled from terminal outputs backward:

1. Derive the final Spending scriptPubKey.
2. Build the final advance transaction template and obtain its CTV hash.
3. Build the final cooling-stage Taproot output using that hash and its panic hash.
4. Repeat backward through earlier cooling stages.
5. Build the begin-withdrawal template that creates stage one.
6. Build the Protected Taproot output.
7. Construct the ingress sweep that funds one or more Protected outputs.

This order avoids hash cycles and makes every dependency explicit.

### 12.5 Deterministic descendant transaction IDs

After the ingress sweep transaction is finalized, its txid is known because SegWit witnesses do not affect txids. Every descendant transaction has fixed non-witness data and a known parent outpoint, so all descendant txids can be computed before confirmation.

This permits:

- complete manifest generation before broadcast;
- guardian registration before the vault confirms;
- pre-signing guardian panic transactions; and
- monitoring future stage outpoints before they exist.

The implementation must test this property across browser and native builds.

## 13. Amount and fee accounting

### 13.1 Amount schedule

Let `A0` be a bucket's Protected amount. For each normal transition `i`:

```text
A(i + 1) = A(i) - normal_fallback_fee(i) - 240 sat
```

For cancellation from state `i`:

```text
recovery_amount(i) = A(i) - panic_fallback_fee(i) - 240 sat
```

The committed parent pays a small fallback fee and carries a standard non-dust P2A
output. Most inclusion fee is paid exogenously by a dynamically constructed child.
Every amount is an integer number of satoshis, and every subtraction uses checked
arithmetic.

### 13.2 P2A packages

Every CTV transition is a version-3 parent containing exactly one 240-satoshi P2A
output. A transition is normally broadcast together with a version-3 CPFP child that:

- spends the parent's P2A output with an empty witness;
- adds one or more confirmed fee-source inputs controlled by the broadcaster;
- returns change to the broadcaster when economical;
- is no larger than 1,000 virtual bytes; and
- pays enough for the parent and child together to meet the selected package feerate.

The required child fee is calculated using checked integer arithmetic. Each
transaction's weight is the standard consensus weight: the witness-stripped
serialization (without the SegWit marker/flag) counted four times, plus the
two-byte marker/flag and the serialized witness data counted once. Its integer
vsize is `ceil(weight_wu / 4)`, the value the node reports. The package is
priced at the target feerate applied to the *sum of each transaction's
individually rounded integer vsize* (not a single rounding of the combined
weight):

```text
package_vsize = ceil(parent_weight_wu / 4) + ceil(child_weight_wu / 4)
required_package_fee = ceil(package_vsize * target_sat_per_vbyte)
child_fee = max(0, required_package_fee - parent_fee)
```

The gateway uses `submitpackage` for the parent and child and reports the result for
each transaction. The fallback fee permits diagnostic or emergency standalone relay
under the pinned node's normal minimum, but the application should normally submit a
package.

### 13.3 Replacement and cancellation behavior

P2A is keyless, so any party may attach a child. Version-3 TRUC topology bounds the
pinning surface to one unconfirmed parent and one unconfirmed child. A wallet or
guardian can replace its fee child with a higher-fee child under the node's package
replacement policy.

If a withdrawal parent and its fee child are already in the mempool, urgent
cancellation spends the previously confirmed state and package-replaces the withdrawal
cluster; it does not try to spend the withdrawal's unconfirmed next-state output. The
cancellation parent is submitted with its own P2A child. Once a stage confirms, its
normal cancellation path is available. This replacement behavior is a mandatory
adversarial integration test.

The application maintains confirmed fee-source UTXOs separately from protected value.
It must warn before a withdrawal when neither the phone nor guardian has enough
confirmed fee liquidity to submit a cancellation package.

### 13.4 Why zero-satoshi ephemeral anchors are deferred

Bitcoin Core's ephemeral-dust policy requires the dust-creating transaction to pay
exactly zero fee. While it is unconfirmed, a child spending any parent output must
also consume the ephemeral dust output. Combined with TRUC's one-parent/one-child
limit, this creates distinct confirmed-parent and unconfirmed-parent cancellation
shapes and can prevent a cancellation from having its own fee-bump child. Version zero
uses standard 240-satoshi P2A outputs to avoid encoding those timing-dependent shapes
into every vault. A future zero-satoshi mode requires dedicated positive, negative,
pinning, and urgent-cancellation Regtest tests.

### 13.4 Minimum viable bucket

The compiler calculates the minimum bucket amount required to:

- pay every normal-path fee;
- leave a non-dust final Spending output;
- pay the most expensive panic-path fee; and
- leave a non-dust safety output from every state.

Ingress amounts below this threshold remain in Spending/Ingress and are not automatically vaulted.

## 14. Bucketization

### 14.1 Rationale

CTV cannot add an arbitrary partial-withdrawal amount after a vault is funded. Version zero obtains withdrawal flexibility by creating several independent buckets at deposit time.

### 14.2 Default strategy

For an eligible Savings ingress UTXO:

1. Estimate the ingress sweep fee.
2. Determine the net vaultable amount.
3. Choose up to four equal buckets.
4. Reduce bucket count until every bucket exceeds the minimum viable bucket amount.
5. Put any non-viable remainder into ordinary phone-controlled change.
6. Compile an independent graph for each bucket, using distinct derived keys and manifest IDs.

The exact deterministic split function lives in `vault-core` and has property tests. The UI presents one aggregate Protected balance and exposes bucket details only in an advanced view.

### 14.3 Withdrawal selection

Users choose a requested amount. The client performs deterministic bucket selection and displays the exact amount that can enter the withdrawal pipeline. Version zero never silently withdraws more than the displayed amount.

If no exact bucket combination exists, the UI offers the nearest lower and higher combinations and explains that protected savings is divided into discrete vault buckets.

## 15. Contract manifest

### 15.1 Purpose

The manifest is the canonical portable representation of one vault bucket. It contains no private keys. It is sufficient to:

- recompute all scripts, hashes, and transactions;
- locate known and future outpoints;
- show the graph;
- create signatures when combined with the correct private keys;
- register a guardian; and
- recover chain state after reinstalling the application.

### 15.2 Identity and canonicalization

`vault_id` is the SHA-256 of a domain-separated canonical serialization of the manifest's immutable policy and graph fields. JSON presentation is not itself hashed because JSON object ordering and number representation are not a safe consensus encoding.

The core defines a stable binary canonical encoding for hashing and a separately versioned JSON encoding for interchange.

### 15.3 Illustrative JSON shape

```json
{
  "schema": "ctv-vault-manifest",
  "version": 1,
  "vaultId": "hex",
  "network": "regtest",
  "createdAt": "2026-08-11T00:00:00Z",
  "bucketAmountSat": 250000,
  "funding": {
    "txid": "hex",
    "vout": 0,
    "amountSat": 250000
  },
  "keys": {
    "withdrawal": { "xonly": "hex", "origin": "m/86'/1'/0'/3/7" },
    "finalSpending": { "xonly": "hex", "origin": "m/86'/1'/0'/2/7" },
    "cancelAuthorities": [
      { "id": "phone", "kind": "phone", "xonly": "hex" },
      { "id": "guardian-demo", "kind": "guardian", "xonly": "hex" }
    ]
  },
  "safety": {
    "scriptPubKeyHex": "hex",
    "address": "bcrt1p..."
  },
  "policy": {
    "stages": [
      { "relativeDelayBlocks": 3, "requirePhoneSignature": true },
      { "relativeDelayBlocks": 3, "requirePhoneSignature": true }
    ],
    "feePolicy": {
      "kind": "standardP2A",
      "anchorValueSat": 240,
      "fallbackSatPerVbyte": 1,
      "childTargetSatPerVbyte": 2
    }
  },
  "states": [],
  "transitions": [],
  "manifestHash": "hex"
}
```

Actual `states` and `transitions` contain amounts, scriptPubKeys, leaf scripts, control blocks, unsigned transaction hex, txids when resolvable, CTV hashes, expected weights, and required signer roles.

### 15.4 Import verification

Import performs:

1. schema and version validation;
2. network validation;
3. policy validation;
4. complete graph recompilation;
5. byte-for-byte comparison of scripts, templates, hashes, amounts, and IDs;
6. derivation check for every phone-owned public key when the seed is available; and
7. chain rescan from the funding transaction or a supplied birthday height.

Any mismatch quarantines the manifest and exposes a diagnostic; it is never partially accepted.

## 16. Wallet and vault state model

### 16.1 Separation of manifest and observation

Immutable contract data and mutable chain state are separate:

```rust
struct VaultManifest { /* immutable graph */ }
struct VaultObservation { /* chain-dependent facts */ }
```

The visible state is produced by a pure reducer:

```text
reduce(manifest, ordered_chain_events) -> VaultViewState
```

This reducer exists in `vault-core` and is shared between native tests and the browser.

### 16.2 Visible states

| State | Meaning |
| --- | --- |
| draft | Graph compiled locally but sweep not broadcast. |
| securing_mempool | Ingress sweep seen in mempool. |
| securing_confirmed | Sweep confirmed but below configured protection depth. |
| protected | Protected output confirmed and unspent. |
| withdrawal_mempool | Begin or advance transaction seen but unconfirmed. |
| cooling_locked | Current stage confirmed and its CSV delay has not matured. |
| cooling_ready | Current stage confirmed and may advance. |
| cancellation_mempool | Panic transaction seen but unconfirmed. |
| recovered | Safety output confirmed. |
| released | Final Spending output confirmed. |
| spent | Released output subsequently spent. |
| conflicted | A known transition conflicts with observed spending. |
| reorging | Previously confirmed evidence was disconnected and reconciliation is in progress. |
| unknown | Required chain data is unavailable. |

### 16.3 Event types

The gateway emits hints using versioned events:

- `tip.changed`
- `transaction.mempool_seen`
- `transaction.confirmed`
- `transaction.replaced`
- `transaction.removed`
- `block.disconnected`
- `outpoint.spent`
- `backend.health_changed`

Events have monotonically increasing gateway-local cursors for reconnection, but the cursor is not chain consensus. On reconnect or cursor loss, the client performs a full reconciliation for watched txids/outpoints.

### 16.4 CSV maturity

For block-based relative locks, the reducer derives maturity from the confirmation height of the UTXO being spent and the current best height. Tests must cover the exact BIP-68/BIP-112 boundary. The UI shows blocks remaining as authoritative. On Signet it may show an explicitly estimated wall-clock duration secondarily; Regtest instead points to manual demo mining controls.

## 17. Component design

### 17.1 `vault-core`

Responsibilities:

- BIP-119 template hashing.
- Policy validation.
- Deterministic key-role metadata, excluding secret storage.
- Script and Taproot tree construction.
- Reverse transaction-graph compilation.
- Amount conservation and P2A package-fee accounting.
- Bucketization and bucket selection.
- Taproot sighash construction and signature insertion through an abstract signer interface.
- Manifest canonical encoding, hashing, JSON import/export, and validation.
- Pure chain-event reducer.
- Human-readable transaction/graph inspection models.

Non-responsibilities:

- Storing seeds.
- Making network requests.
- Calling Bitcoin Core RPC.
- Persisting manifests.
- Scheduling background jobs.
- Rendering UI.

Suggested internal modules:

```text
vault-core/src/
├── bip119.rs
├── policy.rs
├── keys.rs
├── scripts.rs
├── taproot.rs
├── fees.rs
├── graph.rs
├── bucket.rs
├── signing.rs
├── manifest.rs
├── observation.rs
├── reducer.rs
└── inspect.rs
```

### 17.2 `vault-wasm`

Responsibilities:

- Expose a small JSON-compatible API to the browser.
- Convert Rust errors into stable typed error objects.
- Keep private key bytes within WASM memory only for the duration of an operation.
- Produce TypeScript declarations.

Initial exported operations:

```text
validate_policy(policy_json)
compile_bucket(policy_json)
compile_deposit(deposit_request_json)
derive_wallet_public_data(seed_bytes, request_json)
sign_transition(seed_bytes, manifest_json, transition_id)
validate_manifest(manifest_json)
reduce_observations(manifest_json, observations_json)
inspect_manifest(manifest_json)
```

The binding layer contains no independent Bitcoin logic. Native-vs-WASM parity tests call both surfaces with the same golden inputs.

### 17.3 Web wallet

Responsibilities:

- Onboarding and test-network warnings.
- Local seed creation, encryption, unlock, and role-based derivation requests.
- IndexedDB persistence of encrypted seed data, manifests, observations, and service registrations.
- Receive-address presentation.
- Ingress detection and sweep orchestration while the app is active.
- Protected/Spending balance aggregation.
- Withdrawal and cancellation signing flows.
- State-specific UX, deadlines, and alerts.
- Recovery-kit export/import.
- Consumer Learn experience and attack walkthrough.
- Developer diagnostics export, without a consumer inspector route.
- Regtest-only mining and attack-simulation controls.

The web app never sends seed or private-key material to a backend.

The prototype must clearly state that browser background execution is unreliable. “Automatic” vaulting means immediately while the app is active and upon the next synchronization when it is reopened.

### 17.4 Node gateway

Responsibilities:

- Connect to one Bitcoin Inquisition node by RPC.
- Verify the configured network and CTV deployment status at startup.
- On Signet, report whether an Inquisition-aware peer is connected.
- Expose normalized chain, transaction, fee, and broadcast APIs.
- Maintain watch registrations for addresses, txids, and outpoints.
- Emit SSE chain-event hints with resumable cursors.
- Provide Regtest-only block generation and faucet endpoints.
- Reject Regtest-only operations on Signet.
- Store no private wallet keys.

The gateway may use SQLite for watches and event cursors. Chain truth remains in Bitcoin Inquisition, not the gateway database.

### 17.5 Guardian service

Responsibilities:

- Own a guardian Schnorr key.
- Allocate or accept a safety destination according to provider mode.
- Register manifests before or after funding broadcast.
- Independently validate manifests using `vault-core`.
- Verify every panic output matches the registered safety script.
- Pre-sign panic transactions once outpoints are known.
- Monitor all current and future outpoints in a registered graph.
- Alert when a normal withdrawal transition appears.
- Broadcast a signed panic transaction on manual request.
- Record an append-only audit log.
- Optionally use a separate Bitcoin Inquisition node.

The first version does not attempt to decide automatically whether a withdrawal is authorized. A demo console offers explicit cancellation. Automated authorization policies and out-of-band user authentication are later work.

### 17.6 Guardian demo console

The guardian console may live in the same web application under a separate route/build entry, but it communicates only with the guardian service. It displays:

- registered vaults;
- active or suspicious withdrawal transitions;
- blocks remaining before release;
- committed safety destination;
- validation status; and
- a cancel action with broadcast result.

The attack demo should use two independent browser contexts so the phone and guardian roles are visibly separate.

## 18. HTTP and event interfaces

All APIs are namespaced under `/v1`. An OpenAPI document is the source of truth for HTTP payloads. Generated TypeScript clients are checked into or generated during the build.

### 18.1 Node gateway endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/network` | Network, tip, node version, CTV activation, peer health. |
| GET | `/v1/fees` | Prototype fee recommendation and relay minimum. |
| POST | `/v1/transactions/broadcast` | Broadcast one raw transaction. |
| POST | `/v1/transactions/test` | Proxy `testmempoolaccept` with normalized errors. |
| GET | `/v1/transactions/{txid}` | Raw/decoded transaction and confirmation status. |
| GET | `/v1/outpoints/{txid}/{vout}` | UTXO/spend status. |
| POST | `/v1/watches` | Register txids, outpoints, or scripts for event hints. |
| DELETE | `/v1/watches/{id}` | Remove a watch. |
| GET | `/v1/events` | SSE event stream, accepting `Last-Event-ID`. |
| POST | `/v1/regtest/faucet` | Fund an address; Regtest only. |
| POST | `/v1/regtest/mine` | Mine blocks; Regtest only. |

Broadcast endpoints return the node txid or a structured rejection containing RPC code, reject reason, and whether retrying may help.

### 18.2 Guardian endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/v1/provider` | Guardian public key, capabilities, network, service identity. |
| POST | `/v1/recovery-allocations` | Allocate unique demo-custody safety scripts. |
| POST | `/v1/vaults` | Register and independently validate a manifest. |
| GET | `/v1/vaults/{vaultId}` | Registration, validation, and observed state. |
| GET | `/v1/vaults` | List registered vaults for the demo account. |
| POST | `/v1/vaults/{vaultId}/cancel` | Select current state, sign if needed, and broadcast panic. |
| GET | `/v1/events` | Guardian SSE alerts and audit events. |

Registration returns a signed receipt containing the manifest hash, guardian identity, validation result, safety script hash, and registration time.

### 18.3 Authentication

Regtest development may use a configured demo token. Signet mode requires an application-generated account key that signs registration and mutation requests. This authentication protects privacy and nuisance operations; it is not a Bitcoin spending authority.

Production identity, 2FA, rate limiting, and account recovery are deferred.

## 19. Persistence

### 19.1 Browser storage

IndexedDB stores:

- wallet profile and network;
- encrypted phone seed envelope;
- key-derivation counters;
- manifests;
- chain observations and reconciliation cursor;
- gateway and guardian registrations;
- user-facing activity records; and
- settings.

The prototype password/PIN envelope is explicitly not presented as hardware-grade key protection. A schema version and migration mechanism are required from the first release.

### 19.2 Gateway storage

SQLite stores watch registrations, last processed block, event cursor, and cached normalized observations. The database may be deleted and rebuilt from registered watch targets and the node.

### 19.3 Guardian storage

SQLite stores:

- provider key reference;
- registered manifests and validation receipts;
- future outpoint watch set;
- pre-signed panic transactions;
- observed transitions; and
- append-only audit records.

Guardian private keys must not be stored in ordinary database rows. The Regtest demo may load a seed from a mounted file; Signet configuration should support an external secret mechanism.

## 20. Network modes

### 20.1 Regtest

Regtest is the default development mode. Infrastructure starts:

- Bitcoin Inquisition pinned to an exact release/image digest;
- node gateway;
- guardian service with a distinct demo key;
- web app; and
- optional recovery-wallet fixture.

Regtest conveniences:

- faucet button;
- mine one or many blocks;
- reset chain data;
- short default CSV delays;
- attack simulation; and
- deterministic end-to-end test seeds.

### 20.2 Signet

Signet uses Bitcoin Inquisition and the default Signet chain. Node configuration includes an Inquisition-aware peer such as `inquisition.bitcoin-signet.net`. Startup health verifies:

- chain is Signet;
- CTV is active;
- node is sufficiently synchronized;
- an Inquisition-aware peer is reachable for relay; and
- wallet backend never exposes Regtest controls.

Signet funds come from external faucets or ordinary wallet transfers. Faucet availability is not a core dependency.

### 20.3 Network isolation

Manifests, wallet profiles, databases, and derived addresses are network-scoped. The UI must never display a Regtest manifest while connected to Signet or vice versa. Broadcast performs a final network and script-prefix consistency check.

## 21. User experience specification

`DESIGN_SYSTEM.md` is the canonical contract for visual tokens, components, navigation, product language, accessibility, and state presentation. The primary mobile navigation is **Home · Savings · Activity · Learn**, with Settings as a labeled top-bar action.

### 21.1 Onboarding

Required stages:

1. Choose Regtest or Signet and accept the “test networks only” warning.
2. Create or restore the phone seed and explain two-part recovery.
3. Configure and verify a safety destination.
4. Enable phone cancellation and optionally pair a guardian, verifying its identity/public key.
5. Choose delays and review the plain-language defaults for new savings.
6. Finish setup and receive test sats.

After the first bucket is created, the app separately requires an initial recovery-kit export. The kit gains new manifests as buckets are created, so the UI surfaces **Recovery kit update needed** rather than treating export as a one-time onboarding event.

The application must not describe the phone seed as sufficient to restore vaulted funds without manifests.

Safety destination, guardian key, delays, stage count, and phone-cancel authority are fixed per compiled bucket. Settings label them **Default for new savings**. Pairing or service registration may be retried for a key already committed to an existing bucket, but changing a default never claims to retroactively alter that bucket.

### 21.2 Home

Home shows:

- Spending balance;
- Protected savings balance;
- Protecting balance;
- Withdrawing balance;
- active alerts;
- Receive, Save, Withdraw, and Send actions; and
- network status.

Technical UTXO counts remain secondary.

### 21.3 Receive

The user chooses:

- **Receive to Spending**, which displays a normal fresh P2TR address; or
- **Receive to Savings**, which displays a fresh ingress address and explains that funds are temporarily phone-controlled, then become protected after a sweep and the required confirmation while the app is active or after its next synchronization.

Savings receipt states:

```text
Waiting for payment
→ Payment detected
→ Preparing protection
→ Vault sweep broadcast
→ Confirming protection
→ Protected
```

If the app was closed when payment arrived, it protects the payment when next opened and synchronized.

### 21.4 Withdraw

The amount picker snaps to available bucket combinations. Before signing, it displays:

- exact amount entering the pipeline;
- expected final Spending amount and the separate estimated fee-source cost;
- number of stages;
- total minimum block delay;
- phone and guardian cancellation availability;
- safety destination label; and
- a statement that the destination of the final hot output was fixed when the selected bucket was created.

### 21.5 Withdrawal detail

The detail screen is timeline-oriented:

```text
Protected ──▶ Stage 1 ──▶ Stage 2 ──▶ Spending
                 ▲ cancel available ▲
```

It shows current transaction state, confirmations, authoritative blocks remaining, next action, and an always-visible Cancel button when the phone is an authority. Signet may add an explicitly estimated duration; Regtest points to the manual demo-mining action instead.

### 21.6 Cancellation

Cancellation confirmation states:

- the safety destination;
- whether funds will remain available in this app;
- the committed recovery amount and separate estimated fee-source cost;
- the fact that cancellation cannot be undone after confirmation; and
- whether a guardian may also cancel independently.

The UI uses **Cancel withdrawal** in normal language. **Panic transaction** remains developer vocabulary in logs, fixtures, and API data only.

### 21.7 How protected savings works

The Learn tab replaces the proposed developer inspector with an approachable explanation titled **How protected savings works** and headed **Rules limit the path. Time gives you a chance to act.** It explains:

- the temporary phone-controlled ingress and active-app limitation;
- CTV's fixed transaction plan for each compiled bucket;
- cooling stages measured in blocks;
- independent phone or guardian cancellation;
- the safety destination fixed for that bucket;
- separate confirmed fee funds and the P2A fee-boost mechanism; and
- the limits of the model, including monitoring, timely cancellation, guardian refusal or nuisance cancellation, and the distinction from multisig.

On Regtest it offers a **Walk through an attack demo** action. Exact manifest hashes, policy and key origins, scripts, template preimages, Taproot control blocks, raw transactions, relay results, and explorer URLs remain available in structured developer diagnostics, service APIs, checked fixtures, and documentation. They are not a product route.

### 21.8 Accessibility and mobile behavior

- Minimum touch targets and readable countdowns.
- Status is never communicated by color alone.
- Destructive cancellation requires clear confirmation but remains fast to access.
- App remains usable at common narrow phone widths.
- Offline or stale-chain state is visually unmistakable.
- The service worker may cache the shell but must never imply fresh chain state while offline.

## 22. Recovery design

### 22.1 Two-part recovery

Recovery requires:

1. the phone seed, for phone-owned keys; and
2. the recovery kit, for contract graphs and watched outpoints.

The kit contains no seed. The app encourages storing the two separately.

### 22.2 Export

The initial export is a versioned JSON file with a checksum and optional password encryption. Plaintext export is allowed only after a privacy warning because manifests reveal balances, destinations, and future transaction structure.

QR export is limited to small registration/identity payloads; a complete multi-vault kit may be too large for a single QR code.

### 22.3 Restore

Restore flow:

1. restore or create the phone seed;
2. import the recovery kit;
3. validate and recompile every manifest;
4. report which manifests match the seed and which are watch-only;
5. query funding and descendant transactions;
6. reduce observations to current states; and
7. recreate gateway and guardian watches.

Watch-only import is useful for guardian/recovery inspection and must not expose signing actions.

## 23. Privacy model

The prototype makes explicit privacy tradeoffs:

- The node gateway learns watched addresses, txids, and outpoints.
- A guardian learns the full registered contract graph and safety destination.
- A managed safety provider can associate recovered outputs with an account.
- Manifests are privacy-sensitive even though they contain no private keys.
- Signet activity is public and intended for demonstration.

The architecture keeps key material client-side and allows the gateway and guardian to use different nodes. Private compact-filter scanning and Silent Payments are later work.

## 24. Testing strategy

### 24.1 Core unit tests

- BIP-119 upstream vectors.
- Script hex snapshots.
- Taproot output key and control-block snapshots.
- Amount conservation for every transition.
- Fee and weight calculations.
- Policy validation failures.
- Manifest canonical encoding and round trips.
- Bucket split/selection properties.
- Pure reducer state transitions.
- Reorg rollback behavior.

### 24.2 Property tests

For generated valid policies and amounts:

- compilation is deterministic;
- no edge creates value;
- every amount remains within bounds;
- every cancel output script equals the safety script;
- mutating a committed output invalidates its CTV hash;
- manifest JSON round-trip preserves canonical identity;
- recompilation after import is byte-identical; and
- native and WASM results are identical.

### 24.3 Bitcoin Inquisition integration tests

Against a fresh Regtest node:

1. Confirm CTV activation/availability.
2. Fund ingress.
3. Broadcast bucketizing sweep.
4. Confirm Protected outputs.
5. Broadcast begin withdrawal.
6. Prove an early advance is rejected.
7. Mine the exact maturity boundary.
8. Broadcast advance and final release.
9. Cancel independently from every state using the phone.
10. Cancel independently from every state using the guardian.
11. Prove an altered safety output is rejected.
12. Prove an altered amount, sequence, output count, or input index is rejected.
13. Test mempool replacement/conflict reporting.
14. Disconnect blocks and verify state rollback.
15. Restart every service and recover from persisted data.

### 24.4 API contract tests

- OpenAPI schema matches service behavior.
- Generated TypeScript client decodes every response and event.
- Stable error codes for node rejection, invalid manifest, wrong network, immature CSV, unknown watch, and guardian refusal.
- SSE resume and full-reconciliation fallback.

### 24.5 Browser end-to-end tests

Using two isolated browser contexts:

- onboarding and wallet unlock;
- Regtest faucet and Savings receive;
- automatic sweep and state progression;
- aggregate balance correctness;
- legitimate two-stage withdrawal;
- phone cancellation;
- guardian registration and cancellation;
- attack simulation;
- recovery-kit export, storage reset, import, and state restoration;
- stale/offline gateway behavior; and
- mobile viewport snapshots for primary states.

### 24.6 Signet smoke tests

Signet tests are intentionally small and manual/periodic:

- node synchronized and CTV active;
- Inquisition-aware peer connected;
- one vault fund, withdraw, and cancel lifecycle;
- explorer links resolve; and
- no Regtest controls are reachable.

## 25. Observability and diagnostics

Services emit structured logs with:

- request or event correlation ID;
- network;
- vault ID, never private keys;
- txid/outpoint;
- state transition;
- node RPC method and normalized result;
- guardian validation/broadcast action; and
- manifest version.

Metrics worth exposing locally:

- node tip and sync lag;
- registered watches;
- event-stream clients;
- vaults by observed state;
- transaction broadcast success/failure;
- guardian alerts and cancellations;
- reconciliation duration; and
- RPC latency/error counts.

The web app includes a downloadable diagnostics bundle containing public configuration, manifests only with explicit approval, recent normalized events, and software versions. It never includes seed or decrypted private key material.

## 26. Task-decomposition boundaries

The following work packages are designed to be independently assignable after their input/output contracts are frozen.

### 26.1 Core primitives package

Scope:

- BIP-119 hash implementation and vectors.
- Script builders and opcode serialization.
- Taproot leaf/tree utilities.

Contract output:

- Rust APIs plus golden vectors consumed by later packages.

Independent acceptance:

- pure unit/vector tests; no node or UI required.

### 26.2 Graph compiler package

Scope:

- typed policy validation;
- reverse graph construction;
- amount/fee accounting;
- manifest generation; and
- deterministic txid derivation after funding is known.

Contract input:

- core primitives API.

Independent acceptance:

- project golden manifests and property tests.

### 26.3 Signing and state package

Scope:

- Taproot sighash/signature insertion;
- witness finalization;
- observation model and reducer; and
- manifest import verification.

Independent acceptance:

- signed transaction fixtures and reducer tables.

### 26.4 WASM adapter package

Scope:

- stable browser bindings;
- typed errors; and
- native/WASM parity harness.

Independent acceptance:

- Node/browser tests that reproduce core golden vectors.

### 26.5 Node gateway package

Scope:

- RPC facade;
- network/CTV health;
- watches and SSE;
- broadcast/test endpoints; and
- Regtest faucet/mining.

Independent acceptance:

- runs against a pinned Inquisition Regtest node using mocked manifests.

### 26.6 Guardian package

Scope:

- provider identity;
- manifest validation;
- panic pre-signing;
- monitoring;
- manual cancellation; and
- audit log.

Independent acceptance:

- works from golden manifests and a pinned Regtest node without the wallet UI.

### 26.7 Web foundation package

Scope:

- PWA shell;
- routing and responsive layout;
- IndexedDB repositories;
- encrypted seed envelope;
- API/event clients; and
- network state.

Independent acceptance:

- component tests with mocked WASM and HTTP interfaces.

### 26.8 Wallet feature packages

Separately assignable vertical features:

- onboarding and safety configuration;
- Spending receive/send;
- Savings receive and auto-sweep;
- home balance aggregation;
- withdrawal creation and stage advancement;
- phone cancellation;
- guardian setup and console;
- recovery-kit export/import;
- Learn/attack walkthrough; and
- attack simulation.

Each feature must consume frozen mock interfaces before full integration.

### 26.9 Integration package

Scope:

- reproducible infrastructure;
- API schema generation checks;
- Regtest lifecycle harness;
- browser E2E suite;
- Signet deployment configuration; and
- release/demo documentation.

This package owns cross-component failures; individual packages retain their unit and contract tests.

## 27. Integration sequence

The future implementation plan should preserve this order:

1. Freeze policy, manifest, API, and error schemas.
2. Establish pinned toolchains and Bitcoin Inquisition Regtest infrastructure.
3. Implement and independently verify BIP-119/core script primitives.
4. Compile one hard-coded one-stage bucket and spend it on Regtest.
5. Generalize to configurable stages, cancellation authorities, and manifests.
6. Add signing, native/WASM parity, and reducer logic.
7. Run a dedicated live CTV script conformance harness: every begin, advance,
   phone-cancel, and guardian-cancel branch plus deliberate mis-spends on an
   isolated Inquisition Regtest node, independent of the application stack.
8. Implement gateway and guardian against golden manifests.
9. Build the web shell against mocks.
10. Integrate Savings ingress and full legitimate withdrawal.
11. Integrate phone and guardian cancellation.
12. Add recovery, Learn content, attack simulation, and developer diagnostics export.
13. Run adversarial/reorg/restart suites.
14. Deploy and smoke-test Signet mode.

No UI task should invent transaction logic, and no service task should define its own manifest interpretation.

## 28. Definition of prototype complete

The prototype is complete when all of the following are true:

- A new developer can start the full Regtest system from a clean checkout using documented commands.
- The app is usable at a phone viewport and installable as a PWA.
- A user can create a wallet and configure a safety destination.
- A user can connect the demo guardian or choose phone-only cancellation.
- An incoming Savings payment is detected, bucketized, swept, confirmed, and shown as Protected.
- The exact CTV transaction graph is inspectable and matches the manifest.
- A user can move a bucket through two CSV cooling stages into Spending.
- An advance one block before maturity is rejected and at maturity is accepted.
- The phone can cancel from Protected and from every cooling stage.
- The guardian can independently cancel from Protected and from every cooling stage.
- All cancellations pay only the committed safety script.
- The attack simulation visibly demonstrates detection and recovery.
- Exporting, deleting local app data, restoring the seed and recovery kit, and rescanning restores the correct vault state.
- The automated Regtest integration and browser E2E suites pass.
- A small end-to-end lifecycle succeeds on Signet using Bitcoin Inquisition.
- Mainnet configuration is absent and test-network warnings are prominent.

## 29. Deferred extensions

The architecture reserves, but version zero does not implement:

- BIP-352 Silent Payments ingress. Silent Payments create unique Taproot outputs from a static address but require receiver scanning, which is a meaningful light-client and privacy project of its own.
- Zero-satoshi ephemeral-dust anchors and more complex fee-bump topologies than
  one-parent/one-child TRUC packages.
- A finite “abort back into a fresh vault generation” DAG.
- Structured-liquidity allowances that periodically release small hot balances.
- Different guardian availability at different stages.
- Multiple guardians and threshold cancel policies.
- Hardware-wallet and PSBT workflows.
- Native mobile secure storage and push notifications.
- Compact-filter or private backend operation.
- Managed-custody account identity and recovery procedures.
- Arbitrary CTV DAG policies similar to MCCV.
- Direct exact-amount vault invoices for advanced senders.

## 30. Open design questions and recommended defaults

These questions should be closed before converting the architecture into the final task plan.

| Question | Recommended prototype default |
| --- | --- |
| How many stages? | Two in UI; core supports a bounded vector. |
| What Regtest delays? | Three blocks per stage. |
| What Signet delays? | A short demonstration preset chosen before launch and labeled insecure. |
| How many buckets? | Up to four equal viable buckets per Savings ingress. |
| Can phone and guardian both cancel? | Yes, separate any-of leaves committing to the same panic transaction. |
| Can the user re-vault after a false alarm? | Not inside the CTV graph in v0; funds terminate at safety and may be deposited again manually. |
| Is the final withdrawal destination arbitrary? | No. It is a fresh phone Spending key fixed when the bucket is compiled. Arbitrary payments happen afterward. |
| Are stages automatic? | No. Each advance requires a phone signature and explicit action. |
| Does the guardian auto-cancel? | No. It alerts and exposes an explicit cancel action. |
| Is guardian custody required? | No. Safety script may be user-controlled. Demo managed recovery is optional. |
| Fee-bump mechanism? | A 240-sat P2A on every committed transition, relayed with a dynamically funded version-3 child package. |
| Can the browser secure funds while closed? | No guarantee. It sweeps while active and at next synchronization. |
| Which backend owns truth? | Bitcoin Inquisition. Gateway and guardian databases are rebuildable indexes. |

## 31. Primary references

- [BIP-119: CHECKTEMPLATEVERIFY](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki)
- [BIP-119 test vectors](https://github.com/bitcoin/bips/tree/master/bip-0119)
- [Jeremy Rubin: Building Vaults on Bitcoin](https://rubin.io/bitcoin/2021/12/07/advent-10/)
- [Jeremy Rubin: Contracting Primitives and Upgrades to Bitcoin](https://rubin.io/bitcoin/2021/12/05/advent-8/)
- [Bitcoin Optech: OP_CHECKTEMPLATEVERIFY](https://bitcoinops.org/en/topics/op_checktemplateverify/)
- [Bitcoin Inquisition 29.4](https://github.com/bitcoin-inquisition/bitcoin/releases/tag/v29.4-inq)
- [Bitcoin Inquisition Signet announcement and peer configuration](https://gnusha.org/pi/bitcoindev/Y5gCqsCaT0rVKrmX@erisian.com.au/)
- [BIP-352: Silent Payments](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki)
- [BIP-431: Topology Restrictions for Pinning](https://github.com/bitcoin/bips/blob/master/bip-0431.mediawiki)
- [BIP-433: Pay to Anchor](https://github.com/bitcoin/bips/blob/master/bip-0433.mediawiki)
- [Bitcoin Core package relay policy](https://github.com/bitcoin/bitcoin/blob/master/doc/policy/packages.md)
- [rust-bitcoin `ScriptBuf`](https://docs.rs/bitcoin/latest/bitcoin/struct.ScriptBuf.html)
- [rust-bitcoin `TaprootBuilder`](https://docs.rs/bitcoin/latest/bitcoin/taproot/struct.TaprootBuilder.html)
- [wasm-bindgen](https://docs.rs/wasm-bindgen/latest/wasm_bindgen/)
- [bitcoincore-rpc](https://docs.rs/bitcoincore-rpc/latest/bitcoincore_rpc/)
