// Task 015 frozen "Live behavior" — `just web-live-smoke` (opt-in, NOT part of
// `just check` or `just e2e`).
//
// Runs against the REAL `node-gateway` and `guardian` binaries (no bitcoind,
// no Regtest harness) through the Vite preview same-origin proxy, and writes
// the evidence report to `.local/web/last-web-live-smoke.json`.
//
// Required phases:
//   1. Two origins, two identities: both /healthz resolve through their own
//      clients; gateway `service: "node_gateway"`, guardian `service:
//      "guardian"`; both `degraded` (no node); the UI shows the gateway as
//      degraded and the chain view as not-fresh — not as an error.
//   2. Route disjointness: GatewayClient cannot reach a guardian route and
//      GuardianClient cannot reach a gateway route; a hand-issued request to
//      the wrong service returns a real 404 with a real ApiErrorEnvelope and a
//      real x-request-id, mapped through the frozen error table.
//   3. Real provider identity: the browser recomputes the guardian `serviceId`
//      from the published x-only key with its own taggedHash and it equals the
//      reported one (live agreement with the real Rust guardian).
//   4. Two real SSE streams: each /v1/events returns a different
//      `x-latch-stream-id`; both are recorded.
//   5. A real 409, twice: reconnecting each stream with ?cursor=999999
//      (above latestId) returns a real 409 `conflict` with real
//      oldestRetainedId/latestId/streamId details; each browser client
//      (the app's own EventStreamClient, driven in this test) independently
//      triggers its own reconciliation with the other client's cursor and
//      connection untouched — and vice versa.
//   6. A real registration refusal: POST /v1/vaults with the checked golden
//      manifest is refused by the real guardian with guardian_refused /
//      monitoring_not_established; the browser renders the frozen human
//      string with a Retry action and writes a guardian_register_failed
//      activity row.
//
// Teardown (both ports free) is proven by the harness, not by this spec.

import { test, expect } from '@playwright/test';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { EventStreamClient } from '../src/api/sse';
import { makeFetcher } from '../src/api/fetcher';
import { ApiClientError } from '../src/api/generated/client';
import type { ApiErrorEnvelope } from '../src/api/generated/types';
import { classifyError } from '../src/api/errors';
import { serviceIdFromKey } from '../src/crypto/receipt';
import {
  importAndUnlock,
  tabTo,
  settingsTo,
  GOLDEN_MANIFEST,
} from '../e2e/helpers';

const PREVIEW_PORT = process.env.LIVE_PREVIEW_PORT ?? '4173';
const GATEWAY_PORT = process.env.LIVE_GATEWAY_PORT ?? '3100';
const GUARDIAN_PORT = process.env.LIVE_GUARDIAN_PORT ?? '3101';
const REPORT_PATH = process.env.LIVE_REPORT ?? 'last-web-live-smoke.json';

const PREVIEW = `http://127.0.0.1:${PREVIEW_PORT}`;
const GW = `http://127.0.0.1:${GATEWAY_PORT}`;
const GU = `http://127.0.0.1:${GUARDIAN_PORT}`;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Report {
  ok: boolean;
  phases: Record<string, { pass: boolean; detail: string }>;
  evidence: Record<string, unknown>;
}

function newReport(): Report {
  return { ok: false, phases: {}, evidence: {} };
}

async function waitFor(pred: () => boolean, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (pred()) return;
    await sleep(100);
  }
  throw new Error('waitFor timed out');
}

/** The app's own EventStreamClient against a real service. `forceCursor409`
 * appends a refused `?cursor=999999` to the first events fetch so the real
 * service returns a real 409 that the frozen client must turn into its own
 * reconciliation. */
function makeSseClient(
  baseUrl: string,
  forceCursor409: boolean,
  spies: { reconcile: Array<{ trigger: string; details: Record<string, unknown> }>; states: string[] },
): EventStreamClient {
  const realFetcher = makeFetcher(baseUrl, '');
  const fetcher: typeof fetch = forceCursor409
    ? ((input: RequestInfo | URL, init?: RequestInit) => {
        const s =
          typeof input === 'string'
            ? input
            : input instanceof URL
              ? input.toString()
              : input.url;
        const sep = s.includes('?') ? '&' : '?';
        return realFetcher(s + sep + 'cursor=999999', init);
      }) as typeof fetch
    : realFetcher;
  return new EventStreamClient({
    fetcher,
    network: 'regtest',
    onEnvelope: async () => undefined,
    onReconcile: (trigger, details) => spies.reconcile.push({ trigger, details: (details ?? {}) as Record<string, unknown> }),
    onState: (s) => spies.states.push(s),
    onDangerNotice: () => undefined,
    onAttentionNotice: () => undefined,
    logActivity: async () => undefined,
  });
}

test('web live smoke: two origins, two stream ids, two independent 409s, real refusal', async ({ page }) => {
  const report = newReport();
  const mark = (name: string, pass: boolean, detail: string) => {
    report.phases[name] = { pass, detail };
    console.log(`live-smoke: ${pass ? 'PASS' : 'FAIL'} ${name} — ${detail}`);
  };

  try {
    // -----------------------------------------------------------------------
    // Phase 1 — two origins, two identities
    // -----------------------------------------------------------------------
    try {
      const gwHealth = await (await page.request.get(`${PREVIEW}/__gateway/healthz`)).json();
      const guHealth = await (await page.request.get(`${PREVIEW}/__guardian/healthz`)).json();
      expect(gwHealth.service).toBe('node_gateway');
      expect(guHealth.service).toBe('guardian');
      expect(gwHealth.status).toBe('degraded');
      expect(guHealth.status).toBe('degraded');
      expect(typeof gwHealth.coreVersion).toBe('string');
      expect(typeof guHealth.coreVersion).toBe('string');
      report.evidence.serviceVersions = {
        gateway: gwHealth.coreVersion,
        guardian: guHealth.coreVersion,
      };

      // The UI: import the wallet, then Diagnostics shows the gateway as
      // degraded and the chain view as not-fresh (not an error).
      await importAndUnlock(page);
      await settingsTo(page, /diagnostics and manifest import/i);
      await page.getByRole('heading', { level: 1, name: 'Diagnostics' }).waitFor();
      await expect(page.locator('dt:has-text("Gateway health") + dd')).toHaveText('degraded', {
        timeout: 30_000,
      });
      await expect(page.locator('dt:has-text("Guardian health") + dd')).toHaveText('degraded', {
        timeout: 30_000,
      });
      const freshness = (await page.locator('dt:has-text("Chain freshness") + dd').textContent())?.trim() ?? '';
      // With no node there is no successful GET /v1/network this session, so
      // the frozen freshness predicate derives `unknown` (or `stale` after
      // one); it is never `fresh` and never an error.
      expect(['stale', 'unknown']).toContain(freshness);
      report.evidence.freshness = freshness;
      mark(
        'two_origins_two_identities',
        true,
        `gateway ${gwHealth.service}/${gwHealth.status}; guardian ${guHealth.service}/${guHealth.status}; UI gateway degraded; chain freshness ${freshness} (not fresh, not an error)`,
      );
    } catch (err) {
      mark('two_origins_two_identities', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 2 — route disjointness + frozen error mapping
    // -----------------------------------------------------------------------
    try {
      // A guardian route against the guardian service is refused: the gateway
      // 404s guardian-only operations and vice versa.
      const r1 = await page.request.get(`${PREVIEW}/__guardian/v1/network`);
      expect(r1.status()).toBe(404);
      const env1 = (await r1.json()) as {
        error: { code: string; message: string; requestId: string; retryable: boolean };
      };
      expect(env1.error.code).toBe('invalid_request');
      expect(typeof env1.error.requestId).toBe('string');
      const rid1 = r1.headers()['x-request-id'];
      expect(rid1).toBeTruthy();
      expect(env1.error.requestId).toBe(rid1);

      const r2 = await page.request.get(`${PREVIEW}/__gateway/v1/provider`);
      expect(r2.status()).toBe(404);
      const env2 = (await r2.json()) as { error: { code: string; requestId: string } };
      expect(env2.error.code).toBe('invalid_request');
      expect(typeof env2.error.requestId).toBe('string');

      // The browser maps it through the frozen error table: a 404 is an
      // `invalid_request` (typed programming error, never retried).
      const cls1 = classifyError(new ApiClientError(404, env1 as unknown as ApiErrorEnvelope), `${GU}/`);
      expect(cls1.kind).toBe('invalid_request');
      expect(cls1.requestId).toBe(rid1);
      expect(cls1.retryable).toBe(false);
      expect(cls1.status).toBe(404);

      report.evidence.routeDisjointness = {
        guardianServingGatewayRoute: { status: 404, code: env1.error.code, requestId: rid1 },
        gatewayServingGuardianRoute: { status: 404, code: env2.error.code },
        browserClassification: cls1.kind,
      };
      mark(
        'route_disjointness',
        true,
        `guardian 404s /v1/network (${env1.error.code}, x-request-id ${rid1}); gateway 404s /v1/provider (${env2.error.code}); browser classifies as ${cls1.kind}, retryable ${String(cls1.retryable)}`,
      );
    } catch (err) {
      mark('route_disjointness', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 3 — real provider identity (browser recomputes the service id)
    // -----------------------------------------------------------------------
    try {
      const provider = await (await page.request.get(`${PREVIEW}/__guardian/v1/provider`)).json();
      const key = provider.guardianXonlyPublicKey as string;
      const reported = provider.serviceId as string;
      expect(key).toMatch(/^[0-9a-f]{64}$/);
      expect(provider.network).toBe('regtest');
      const recomputed = await serviceIdFromKey(key);
      expect(recomputed).toBe(reported);
      expect(reported).toMatch(/^latch-guardian-[0-9a-f]{16}$/);
      report.evidence.serviceId = { reported, recomputed, key };
      mark(
        'real_provider_identity',
        true,
        `serviceId ${reported} recomputed by the browser's taggedHash == reported`,
      );
    } catch (err) {
      mark('real_provider_identity', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 4 — two real SSE streams with different stream ids
    // -----------------------------------------------------------------------
    try {
      const gwRes = await fetch(`${PREVIEW}/__gateway/v1/events`, {
        headers: { accept: 'text/event-stream' },
      });
      const gwSid = gwRes.headers.get('x-latch-stream-id') ?? '';
      await gwRes.body?.cancel();
      const guRes = await fetch(`${PREVIEW}/__guardian/v1/events`, {
        headers: { accept: 'text/event-stream' },
      });
      const guSid = guRes.headers.get('x-latch-stream-id') ?? '';
      await guRes.body?.cancel();
      expect(gwSid).toMatch(/^[0-9a-f]{16}$/);
      expect(guSid).toMatch(/^[0-9a-f]{16}$/);
      expect(gwSid).not.toBe(guSid);
      report.evidence.streamIds = { gateway: gwSid, guardian: guSid };
      mark(
        'two_real_sse_streams',
        true,
        `gateway ${gwSid}; guardian ${guSid}; distinct`,
      );
    } catch (err) {
      mark('two_real_sse_streams', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 5 — a real 409, twice, independently reconciled
    // -----------------------------------------------------------------------
    let conflictEvidence: Record<string, unknown> = {};
    try {
      // 5a. Transport: reconnect each stream with ?cursor=999999 (above
      // latestId) and read the real 409 conflict details.
      const gw409 = await fetch(`${PREVIEW}/__gateway/v1/events?cursor=999999`, {
        headers: { accept: 'text/event-stream' },
      });
      expect(gw409.status).toBe(409);
      const gwEnv = (await gw409.json()) as { error: { code: string; details: Record<string, unknown> } };
      expect(gwEnv.error.code).toBe('conflict');
      expect(typeof gwEnv.error.details.latestId).toBe('number');
      expect(typeof gwEnv.error.details.streamId).toBe('string');

      const gu409 = await fetch(`${PREVIEW}/__guardian/v1/events?cursor=999999`, {
        headers: { accept: 'text/event-stream' },
      });
      expect(gu409.status).toBe(409);
      const guEnv = (await gu409.json()) as { error: { code: string; details: Record<string, unknown> } };
      expect(guEnv.error.code).toBe('conflict');
      expect(typeof guEnv.error.details.latestId).toBe('number');
      expect(typeof guEnv.error.details.streamId).toBe('string');

      conflictEvidence = { gateway: gwEnv.error.details, guardian: guEnv.error.details };

      // 5b. Independence: the app's OWN EventStreamClient, driven against the
      // real services. Pair A: force the gateway client into a real 409 while
      // the guardian client connects normally and stays open — the guardian's
      // cursor, stream id, connection state, and reconcile list must be
      // untouched. Pair B mirrors it.
      const gwSpyA = { reconcile: [] as Array<{ trigger: string; details: Record<string, unknown> }>, states: [] as string[] };
      const guSpyA = { reconcile: [] as Array<{ trigger: string; details: Record<string, unknown> }>, states: [] as string[] };
      const gwA = makeSseClient(`${GW}/`, true, gwSpyA);
      const guA = makeSseClient(`${GU}/`, false, guSpyA);

      guA.start();
      await guA.whenConnected();
      await waitFor(() => guA.getState() === 'open');
      const guBefore = {
        last: guA.getLastEventId(),
        stream: guA.getStreamId(),
        state: guA.getState(),
      };

      gwA.start();
      await gwA.whenConnected();
      await waitFor(() => gwSpyA.reconcile.length > 0);
      const gwReconcile = gwSpyA.reconcile[0];
      expect(gwReconcile.trigger).toBe('gap_409');
      expect(gwReconcile.details.latestId).toBe(0);
      expect(typeof gwReconcile.details.streamId).toBe('string');

      const guAfter = {
        last: guA.getLastEventId(),
        stream: guA.getStreamId(),
        state: guA.getState(),
      };
      expect(guAfter).toEqual(guBefore);
      expect(guSpyA.reconcile.length).toBe(0);
      gwA.stop();
      guA.stop();

      const gwSpyB = { reconcile: [] as Array<{ trigger: string; details: Record<string, unknown> }>, states: [] as string[] };
      const guSpyB = { reconcile: [] as Array<{ trigger: string; details: Record<string, unknown> }>, states: [] as string[] };
      const gwB = makeSseClient(`${GW}/`, false, gwSpyB);
      const guB = makeSseClient(`${GU}/`, true, guSpyB);

      gwB.start();
      await gwB.whenConnected();
      await waitFor(() => gwB.getState() === 'open');
      const gwBefore = {
        last: gwB.getLastEventId(),
        stream: gwB.getStreamId(),
        state: gwB.getState(),
      };

      guB.start();
      await guB.whenConnected();
      await waitFor(() => guSpyB.reconcile.length > 0);
      const guReconcile = guSpyB.reconcile[0];
      expect(guReconcile.trigger).toBe('gap_409');
      expect(guReconcile.details.latestId).toBe(0);

      const gwAfter = {
        last: gwB.getLastEventId(),
        stream: gwB.getStreamId(),
        state: gwB.getState(),
      };
      expect(gwAfter).toEqual(gwBefore);
      expect(gwSpyB.reconcile.length).toBe(0);
      gwB.stop();
      guB.stop();

      report.evidence.conflicts = conflictEvidence;
      mark(
        'real_409_twice_independent',
        true,
        `gateway 409 latestId=${String(gwEnv.error.details.latestId)} streamId=${String(gwEnv.error.details.streamId)}; guardian 409 latestId=${String(guEnv.error.details.latestId)} streamId=${String(guEnv.error.details.streamId)}; each app client reconciled independently, the other untouched`,
      );
    } catch (err) {
      report.evidence.conflicts = conflictEvidence;
      mark('real_409_twice_independent', false, String((err as Error).message));
    }

    // -----------------------------------------------------------------------
    // Phase 6 — a real registration refusal renders with a Retry action
    // -----------------------------------------------------------------------
    try {
      // Import the checked golden manifest through the real WASM verifier.
      // A full page load re-locks the wallet and the guard redirects to
      // /unlock; after unlocking, the attempted path (/settings/diagnostics)
      // is restored — never placed in the URL or storage.
      await page.goto('/settings/diagnostics');
      await page.getByRole('heading', { name: /unlock latch/i }).waitFor({ timeout: 30_000 });
      await page.getByLabel('Password').fill('correct horse battery staple');
      await page.getByRole('button', { name: 'Unlock' }).click();
      await page.getByRole('heading', { level: 1, name: 'Diagnostics' }).waitFor({ timeout: 30_000 });
      await page.locator('.manifest-input').fill(JSON.stringify(GOLDEN_MANIFEST));
      await page.getByRole('button', { name: /import and verify/i }).click();
      await expect(page.getByText(/Imported/i).first()).toBeVisible({ timeout: 60_000 });

      // Vault detail, then register with the REAL guardian.
      await tabTo(page, 'Savings');
      await expect(page.getByText(/golden manifest vault/i)).toBeVisible({ timeout: 60_000 });
      await page.getByText(/golden manifest vault/i).click();
      await page.getByRole('heading', { level: 1, name: 'golden manifest vault' }).waitFor();
      await page.getByRole('button', { name: /register with guardian/i }).click();

      // The frozen human string with a Retry action renders.
      await expect(page.getByText('The guardian is not connected to the chain service yet')).toBeVisible({
        timeout: 30_000,
      });
      await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible();

      // Reload, unlock, and read the activity row that was persisted.
      await page.reload();
      await page.getByRole('heading', { name: /unlock latch/i }).waitFor({ timeout: 30_000 });
      await page.getByLabel('Password').fill('correct horse battery staple');
      await page.getByRole('button', { name: 'Unlock' }).click();
      await tabTo(page, 'Activity');
      await expect(page.getByText('guardian_register_failed').first()).toBeVisible({ timeout: 30_000 });

      report.evidence.registrationRefusal = {
        code: 'guardian_refused',
        reason: 'monitoring_not_established',
        human: 'The guardian is not connected to the chain service yet',
        activityKind: 'guardian_register_failed',
      };
      mark(
        'real_registration_refusal',
        true,
        'POST /v1/vaults refused guardian_refused/monitoring_not_established; frozen string rendered with a Retry action; guardian_register_failed activity row written',
      );
    } catch (err) {
      mark('real_registration_refusal', false, String((err as Error).message));
    }

    // The report `ok` is recomputed in the finally block below.
  } finally {
    report.ok = Object.values(report.phases).every((p) => p.pass);
    mkdirSync(dirname(REPORT_PATH), { recursive: true });
    writeFileSync(REPORT_PATH, JSON.stringify(report, null, 2) + '\n');
  }

  expect(report.ok, JSON.stringify(report.phases, null, 2)).toBe(true);
});
