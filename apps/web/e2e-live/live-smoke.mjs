// Task 015 frozen Live behavior — `just web-live-smoke` (opt-in, NOT part of
// `just check` or `just e2e`).
//
// Starts the real `node-gateway` and real `guardian` binaries on ephemeral
// ports with a throwaway guardian key file (the pattern
// `apps/web/src/api/__tests__/health.live.test.ts` establishes), points the
// Vite preview proxy at them via `LATCH_GATEWAY_ORIGIN` /
// `LATCH_GUARDIAN_ORIGIN`, runs a dedicated Playwright project
// (`playwright.live.config.ts` + `e2e-live/live-smoke.spec.ts`), collects the
// evidence report at `.local/web/last-web-live-smoke.json`, and tears down:
// both service processes stopped and both ports proven free; the recipe exits
// nonzero if either survives. No bitcoind, no Regtest harness, no long-lived
// listener of its own.
//
// Human output ends with:
//   WEB LIVE SMOKE PASS: 2 origins, 2 stream ids, 2 cursor gaps refused independently, 2 ports free

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import {
  mkdirSync,
  writeFileSync,
  readFileSync,
  existsSync,
} from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url)); // apps/web/e2e-live
const WEB = join(HERE, '..'); // apps/web
const ROOT = join(WEB, '..', '..'); // repo root
const BIN = join(ROOT, 'target', 'debug');
const STATE_DIR = join(ROOT, '.local', 'web');
const REPORT = join(STATE_DIR, 'last-web-live-smoke.json');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

function portInUse(port) {
  return new Promise((resolve) => {
    const srv = createServer();
    srv.once('error', () => resolve(true));
    srv.listen(port, '127.0.0.1', () => {
      srv.close(() => resolve(false));
    });
  });
}

// Throwaway guardian cancel-key file matching the frozen identity.rs format:
// exactly 64 lowercase hex characters + newline, mode 0600. The scalar is 31
// random bytes prefixed with 0x42, keeping it provably in [1, n-1].
function writeGuardianKeyFile() {
  mkdirSync(STATE_DIR, { recursive: true });
  const path = join(STATE_DIR, 'live-smoke-key');
  const scalar = Buffer.concat([Buffer.from([0x42]), randomBytes(31)]);
  writeFileSync(path, `${scalar.toString('hex')}\n`, { mode: 0o600 });
  return path;
}

async function waitFor(url, timeoutMs = 20_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (r.ok) return true;
    } catch {
      /* not up yet */
    }
    await sleep(150);
  }
  return false;
}

function stop(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', () => resolve());
    child.kill('SIGTERM');
    setTimeout(() => {
      if (child.exitCode === null) child.kill('SIGKILL');
    }, 2000);
  });
}

async function main() {
  mkdirSync(STATE_DIR, { recursive: true });

  // Preflight: both binaries must exist (the recipe builds them).
  const gwBin = join(BIN, 'node-gateway');
  const guBin = join(BIN, 'guardian');
  if (!existsSync(gwBin) || !existsSync(guBin)) {
    console.error(
      'WEB LIVE SMOKE FAIL: missing service binaries (target/debug/node-gateway, target/debug/guardian); run `cargo build -p node-gateway -p guardian` first',
    );
    process.exit(1);
  }

  const gatewayPort = await freePort();
  const guardianPort = await freePort();
  const previewPort = await freePort();
  const gwUrl = `http://127.0.0.1:${gatewayPort}`;
  const guUrl = `http://127.0.0.1:${guardianPort}`;
  const previewUrl = `http://127.0.0.1:${previewPort}`;

  const keyFile = writeGuardianKeyFile();
  const gateway = spawn(gwBin, [], {
    cwd: ROOT,
    stdio: 'inherit',
    env: {
      ...process.env,
      VAULT_NETWORK: 'regtest',
      VAULT_BIND: '127.0.0.1',
      VAULT_PORT: String(gatewayPort),
    },
  });
  const guardian = spawn(guBin, [], {
    cwd: ROOT,
    stdio: 'inherit',
    env: {
      ...process.env,
      VAULT_NETWORK: 'regtest',
      VAULT_BIND: '127.0.0.1',
      VAULT_PORT: String(guardianPort),
      GUARDIAN_KEY_FILE: keyFile,
    },
  });

  let preview = null;
  let playwrightExit = -1;
  let teardownClean = false;
  try {
    if (!(await waitFor(`${gwUrl}/healthz`))) {
      throw new Error('gateway did not become healthy');
    }
    if (!(await waitFor(`${guUrl}/healthz`))) {
      throw new Error('guardian did not become healthy');
    }

    preview = spawn(
      'pnpm',
      ['exec', 'vite', 'preview', '--host', '127.0.0.1', '--port', String(previewPort), '--strictPort'],
      {
        cwd: WEB,
        stdio: 'inherit',
        env: {
          ...process.env,
          LATCH_GATEWAY_ORIGIN: gwUrl,
          LATCH_GUARDIAN_ORIGIN: guUrl,
        },
      },
    );
    if (!(await waitFor(`${previewUrl}/`))) {
      throw new Error('preview server did not become ready');
    }

    const pw = spawnSync(
      'pnpm',
      ['exec', 'playwright', 'test', '-c', 'playwright.live.config.ts'],
      {
        cwd: WEB,
        stdio: 'inherit',
        env: {
          ...process.env,
          LIVE_PREVIEW_PORT: String(previewPort),
          LIVE_GATEWAY_PORT: String(gatewayPort),
          LIVE_GUARDIAN_PORT: String(guardianPort),
          LIVE_REPORT: REPORT,
        },
      },
    );
    playwrightExit = pw.status ?? -1;
  } catch (err) {
    console.error(`WEB LIVE SMOKE FAIL: ${err.message}`);
  } finally {
    // Teardown: stop the preview and both services, then prove both ports free.
    if (preview) await stop(preview);
    await stop(gateway);
    await stop(guardian);
    await sleep(300);
    const gwFree = !(await portInUse(gatewayPort));
    const guFree = !(await portInUse(guardianPort));
    teardownClean = gwFree && guFree;
    if (!teardownClean) {
      console.error(
        `WEB LIVE SMOKE FAIL: teardown left a port in use (gateway :${gatewayPort} ${gwFree ? 'free' : 'LEAKED'}, guardian :${guardianPort} ${guFree ? 'free' : 'LEAKED'})`,
      );
    }
  }

  // Read the report, merge the teardown phase, and print per-phase evidence.
  let report = null;
  if (existsSync(REPORT)) {
    try {
      report = JSON.parse(readFileSync(REPORT, 'utf8'));
    } catch {
      report = null;
    }
  }
  if (report) {
    report.phases = report.phases ?? {};
    report.phases.teardown = {
      pass: teardownClean,
      detail: `gateway :${gatewayPort} ${teardownClean ? 'free' : 'LEAKED'}; guardian :${guardianPort} ${teardownClean ? 'free' : 'LEAKED'}`,
    };
    report.ok = Object.values(report.phases).every((p) => p.pass);
    report.ports = {
      gateway: gatewayPort,
      guardian: guardianPort,
      preview: previewPort,
    };
    writeFileSync(REPORT, JSON.stringify(report, null, 2) + '\n');
    for (const [name, phase] of Object.entries(report.phases)) {
      console.log(
        `WEB LIVE SMOKE ${phase.pass ? 'PASS' : 'FAIL'}: ${name}${phase.detail ? ` — ${phase.detail}` : ''}`,
      );
    }
  }

  const phasesOk = report?.ok === true;
  const overall = playwrightExit === 0 && phasesOk && teardownClean;
  if (overall) {
    const sids = report?.evidence?.streamIds ?? {};
    console.log(
      'WEB LIVE SMOKE PASS: 2 origins, 2 stream ids, 2 cursor gaps refused independently, 2 ports free',
    );
    console.log(`  gateway stream id:  ${sids.gateway ?? '?'}`);
    console.log(`  guardian stream id: ${sids.guardian ?? '?'}`);
    console.log(`  evidence report:    ${REPORT}`);
    process.exit(0);
  }
  console.error(
    `WEB LIVE SMOKE FAIL: playwright=${playwrightExit} phases=${String(phasesOk)} teardown=${String(teardownClean)}`,
  );
  process.exit(1);
}

main();
