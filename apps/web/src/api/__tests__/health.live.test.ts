// Live health verification (opt-in, gated by RUN_LIVE=1).
//
// Starts both Task 002 services (node-gateway, guardian), calls `/healthz` on
// each through the generated client, validates the returned body with the
// generated zod decoder, and stops both processes. Skipped by default so the
// normal `test-web` gate does not require built service binaries.
//
// Run: RUN_LIVE=1 pnpm --dir apps/web exec vitest run src/api/__tests__/health.live.test.ts
//
// Requires: `cargo build -p node-gateway -p guardian` first (binaries in
// target/debug).

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ApiClient } from '../generated/client';
import { HealthResponseSchema } from '../generated/decoders';

const ROOT = join(process.cwd(), '../..');
const BIN = join(ROOT, 'target', 'debug');

const enabled = process.env.RUN_LIVE === '1';

let gatewayPort = 0;
let guardianPort = 0;
let gateway: ChildProcess | undefined;
let guardian: ChildProcess | undefined;
let guardianKeyDir: string | undefined;

function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const srv = createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as { port: number }).port;
      srv.close(() => resolve(port));
    });
  });
}

// Write a throwaway guardian cancel-key file matching the frozen identity.rs
// format: exactly 64 lowercase hex characters followed by a single newline,
// mode 0600 (no group/other bits). The scalar is 31 random bytes prefixed
// with 0x42, which keeps it provably in [1, n-1] (a valid secp256k1 secret).
// Returns the key file path; the owning temp dir is removed in afterAll.
function writeGuardianKeyFile(dir: string): string {
  const path = join(dir, 'key');
  const scalar = Buffer.concat([Buffer.from([0x42]), randomBytes(31)]);
  writeFileSync(path, `${scalar.toString('hex')}\n`, { mode: 0o600 });
  return path;
}

async function waitForHealth(baseUrl: string): Promise<void> {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(`${baseUrl}/healthz`);
      if (r.ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`no health at ${baseUrl}`);
}

function stop(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null) return resolve();
    child.once('exit', () => resolve());
    child.kill('SIGTERM');
    setTimeout(() => {
      if (child.exitCode === null) child.kill('SIGKILL');
    }, 2000);
  });
}

describe('live health services via generated client', () => {
  beforeAll(async () => {
    if (!enabled) return;
    gatewayPort = await freePort();
    guardianPort = await freePort();

    gateway = spawn(join(BIN, 'node-gateway'), [], {
      env: { ...process.env, VAULT_NETWORK: 'regtest', VAULT_BIND: '127.0.0.1', VAULT_PORT: String(gatewayPort) },
      stdio: 'ignore',
    });
    guardianKeyDir = mkdtempSync(join(tmpdir(), 'guardian-live-key-'));
    const guardianKeyFile = writeGuardianKeyFile(guardianKeyDir);
    guardian = spawn(join(BIN, 'guardian'), [], {
      env: {
        ...process.env,
        VAULT_NETWORK: 'regtest',
        VAULT_BIND: '127.0.0.1',
        VAULT_PORT: String(guardianPort),
        GUARDIAN_KEY_FILE: guardianKeyFile,
      },
      stdio: 'ignore',
    });
  }, 30000);

  afterAll(async () => {
    if (gateway) await stop(gateway);
    if (guardian) await stop(guardian);
    if (guardianKeyDir) rmSync(guardianKeyDir, { recursive: true, force: true });
  });

  it('serves a contract-valid /healthz from both services', async () => {
    if (!enabled) return;
    const gatewayUrl = `http://127.0.0.1:${gatewayPort}`;
    const guardianUrl = `http://127.0.0.1:${guardianPort}`;
    await waitForHealth(gatewayUrl);
    await waitForHealth(guardianUrl);

    const gatewayClient = new ApiClient(gatewayUrl);
    const guardianClient = new ApiClient(guardianUrl);

    const g = await gatewayClient.getHealth();
    HealthResponseSchema.parse(g);
    expect(g.service).toBe('node_gateway');
    expect(g.schema).toBe('ctv-vault-health');
    expect(g.version).toBe(1);
    expect(typeof g.timeUnixMs).toBe('number');

    const gu = await guardianClient.getHealth();
    HealthResponseSchema.parse(gu);
    expect(gu.service).toBe('guardian');
    expect(gu.schema).toBe('ctv-vault-health');
    expect(gu.version).toBe(1);
    expect(typeof gu.timeUnixMs).toBe('number');
  }, 30000);
});
