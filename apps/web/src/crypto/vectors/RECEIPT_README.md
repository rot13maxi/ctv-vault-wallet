# Captured real-guardian receipt vector

A real `GuardianReceipt` captured from the real Rust guardian, together with
the matching `/v1/provider` payload and the manifest it binds.

- Harness recipe: `just regtest-guardian-live` (captured via a one-off capture
  script that starts the dedicated inquisition node + real node-gateway + real
  guardian with the frozen Task 014 test secret `00…03`, and registers the
  checked golden manifest).
- Capture date: 2026-08-14
- Baseline commit: `d6f50e4`
- Guardian service id: `latch-guardian-8d286fff13e8f6d1`
- Guardian x-only public key:
  `f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9`

The vector verifies through the browser's BIP-340 verifier (test 19), and
flipping each of the eight preimage fields independently causes verification
to fail. Live values are not frozen as semantic constants — the vector is a
captured artifact, valid forever precisely because it is self-contained.
