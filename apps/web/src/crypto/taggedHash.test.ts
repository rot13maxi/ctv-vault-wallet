// Tagged-hash equivalence (Task 015 frozen test 18).
//
// The browser's `taggedHash` must reproduce the checked golden manifest's
// `policy_id` from its section-`P` hex, proving equivalence with the Rust
// construction in `manifest.rs` (and with the guardian's `identity.rs`
// `tagged_hash`, which is proven equivalent by the same fixture).

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { taggedHash } from './taggedHash';
import { hexToBytes, bytesToHex } from './hex';

const GOLDEN = join(
  process.cwd(),
  '../../crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json',
);

describe('taggedHash equivalence', () => {
  it('reproduces the golden manifest policy_id from its section-P hex', async () => {
    const fixture = JSON.parse(readFileSync(GOLDEN, 'utf8')) as {
      canonical: { policySectionHex: string; policyId: string };
    };
    const pBytes = hexToBytes(fixture.canonical.policySectionHex);
    const digest = await taggedHash('Latch/VaultPolicyId/v1', pBytes);
    expect(bytesToHex(digest)).toBe(fixture.canonical.policyId);
  });

  it('matches the two-hash construction shape', async () => {
    const digest = await taggedHash('BIP0340/challenge', new Uint8Array(32));
    expect(digest.length).toBe(32);
  });
});
