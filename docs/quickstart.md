# Quickstart

Run the complete Latch prototype locally with a project-local Bitcoin
Inquisition Regtest node. The demo never uses your default Bitcoin data
directory or a real network.

## Start

From the repository root:

```sh
just demo
```

The first run downloads the pinned Inquisition binary and compiles the Rust
services, so it can take a few minutes. When it prints `demo ready`, open
<http://127.0.0.1:5173/>.

Create a new wallet, save its recovery phrase, set a password, then use the
Savings flow to create a vault. On the pending-vault screen, choose **Fund from
the Regtest faucet**, then **Mine 1 block**. A faucet-funded vault keeps its
exact requested protected amount and, when the fee reserve is empty, also gets
a separate 250,000-sat Regtest fee-reserve payment. That reserve is what lets
withdrawals attach a CPFP fee boost and lets the phone pay for cancellation.

## Fund and mine from a terminal

The UI has the same controls. If you prefer the terminal, copy a Regtest
address from the app and run:

```sh
just demo-faucet <regtest-address> 100000
just demo-mine 1
```

The faucet creates mature local coins automatically when necessary. Payments
appear after they are mined.

## Useful commands

```sh
just demo-status              # show node and service status
just demo-logs gateway         # tail a service log (gateway, guardian, web)
just demo-stop                # stop all demo processes, retain state
just demo-reset               # stop and erase only project-local demo/Regtest state
```

`just demo` is idempotent: it reuses a running project-local stack. Use
