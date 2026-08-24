# CTV Vault Wallet

Prototype mobile-first Bitcoin vault wallet demonstrating BIP-119 CTV vaults,
multi-stage CSV withdrawal delays, independent phone or guardian cancellation,
and P2A package relay on Bitcoin Inquisition Regtest and Signet. It is not a
mainnet wallet.

## Run the local demo

`just demo` starts a persistent, project-local stack: Bitcoin Inquisition
Regtest, node-gateway, guardian (allocate mode), and the Vite web app. Open
http://127.0.0.1:5173/, then create or restore a wallet. The Regtest demo
controls can fund addresses and mine blocks; the same operations are available
from the terminal:

```sh
just demo-faucet <regtest-address> 100000
just demo-mine 1
```

Use `just demo-status`, `just demo-logs gateway`, `just demo-stop`, and
`just demo-reset` to inspect or reset the stack. All node and tool state lives
under `.local/`; the default Bitcoin data directory and nothing outside the
repository root are used or modified.

## Documentation

- [Quickstart](docs/quickstart.md) — run, fund, mine, and reset the local stack.
- [Screenshot tour](docs/screenshot-tour.md) — a visual walk through the product flows.
- [Architecture and implementation record](DESIGN.md) — protocol, security, and product decisions.
- [Design system](DESIGN_SYSTEM.md) — tokens, components, states, language, and accessibility rules.
- [Regtest harness](infra/README.md) — the pinned Bitcoin Inquisition environment.
- [`tasks/`](tasks/) — detailed implementation and investigation records.

The locked visual direction is **Field Notes**. Open
[`ui-design-system.html`](ui-design-system.html) for the component specimen and
[`ui-mocks.html`](ui-mocks.html) for the complete wallet flow. The other
`ui-theme-*` and `ui-mocks-pi.html` files are exploration artifacts, not
implementation references.

## Verification

Run the repository-wide gate before integrating a change:

```sh
just check
```

The project also provides opt-in, isolated live harnesses. Each starts its own
project-local Inquisition Regtest node and preserves machine-readable evidence
under `.local/`.

```sh
# Core protocol and services
just regtest-ctv-conformance
just regtest-graph-live
just regtest-gateway-live
just regtest-gateway-live-lifecycle
just regtest-guardian-live
just regtest-guardian-live-lifecycle

# Browser and wallet flows
just web-live-smoke
just web-live-protect
just web-live-withdraw
just web-live-recovery
just web-live-deposit
just web-live-send
```

For the standard development workflow, `just setup` verifies the pinned
toolchain and installs repository-local dependencies, `just web-dev` starts
the app, and `just regtest-smoke` runs the compact CTV/P2A chain smoke test.

## Repository layout

| Path | Purpose |
| --- | --- |
| `crates/vault-core` | Deterministic CTV graph, manifests, signing, observation, and bucketization primitives. |
| `services/node-gateway` | Chain-facing RPC facade, watches, and SSE event stream. |
| `services/guardian` | Independent guardian registration, monitoring, and cancellation service. |
| `apps/web` | Mobile-first React wallet and Playwright coverage. |
| `infra` | Pinned Inquisition installation and isolated live harnesses. |
| `tasks` | Detailed feature specifications, validation criteria, and investigation records. |

## Safety boundaries

- Regtest and Signet only; mainnet is intentionally unsupported.
- The web wallet keeps phone-held secrets in an encrypted browser envelope.
- The guardian is an independent cancellation authority, not a multisig cosigner.
- Live harnesses use isolated, loopback-bound ports and project-local data.
