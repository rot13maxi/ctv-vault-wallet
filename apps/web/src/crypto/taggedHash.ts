// BIP-340-style tagged hash: `H(tag, msg) = sha256(sha256(tag) || sha256(tag)
// || msg)`. This is the identical construction `manifest.rs` uses for
// `policy_id` / `vault_id` / `manifest_hash`, and the guardian uses for
// `service_id` and the receipt (services/guardian/src/identity.rs). A test
// reproduces the checked golden manifest's `policy_id` from its section-`P`
// hex through this helper, proving equivalence with the Rust construction.

import { sha256 } from './sha256';

export async function taggedHash(tag: string, msg: Uint8Array): Promise<Uint8Array> {
  const tagBytes = new TextEncoder().encode(tag);
  const tagHash = await sha256(tagBytes);
  const preimage = new Uint8Array(64 + msg.length);
  preimage.set(tagHash, 0);
  preimage.set(tagHash, 32);
  preimage.set(msg, 64);
  return sha256(preimage);
}
