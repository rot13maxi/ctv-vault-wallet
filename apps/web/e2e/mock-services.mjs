// The real mock services the e2e specs run against (Task 015 frozen origin
// contract: gateway 127.0.0.1:3100, guardian 127.0.0.1:3101, same-origin
// proxied through the vite preview server). All fixtures are the golden
// manifest/observation plus the captured real guardian receipt. A control
// server on 3199 lets specs mutate behavior: emit SSE frames (incremental
// test 33), mutate the receipt signature (test 31), and take a service
// offline (test 34). SSE is streamed with real `res.write` frames, so the
// incremental-delivery property is real, not simulated.
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..', '..', '..');

const GATEWAY_PORT = Number(process.env.LATCH_GATEWAY_ORIGIN?.split(':').pop() ?? 3100);
const GUARDIAN_PORT = Number(process.env.LATCH_GUARDIAN_ORIGIN?.split(':').pop() ?? 3101);
const CONTROL_PORT = 3199;

const GOLDEN = JSON.parse(
  readFileSync(join(ROOT, 'crates/vault-core/tests/fixtures/manifest/two_stage_manifest_golden.json'), 'utf8'),
);
const OBS = JSON.parse(
  readFileSync(join(ROOT, 'crates/vault-core/tests/fixtures/observation/two_stage_observation_golden.json'), 'utf8'),
);
const VECTOR = JSON.parse(
  readFileSync(join(__dirname, '..', 'src', 'crypto', 'vectors', 'guardian-receipt-vector.json'), 'utf8'),
);

const FUNDING_TXID = 'aa'.repeat(32);
const GOLDEN_TARGETS = OBS.rescanPlan.fromHeight0.targets;
const GOLDEN_VAULT_ID = GOLDEN.manifest.vaultId;

// --- mutable runtime state (control server + mine endpoint mutate this) ---
const state = {
  tipHeight: 101,
  blockCount: 0,
  mutateReceipt: false,
  gatewayDown: false,
  guardianDown: false,
  gatewayFrames: [], // queued SSE frames to emit
  gatewayClients: new Set(),
  guardianClients: new Set(),
  gatewayEventId: 1000,
  // Task 016 protect vertical: the in-browser-created draft's Protected
  // script/amount, registered by the spec after creation so the faucet and
  // the outpoint probe can pay the REAL script the WASM derived. Keyed by
  // txid so external funding at a nonzero vout can be exercised too.
  protectedOutpoints: new Map(), // txid -> [{ vout, scriptPubKeyHex, valueSat }]
  // Guardian registry simulation: vaultId -> status (auto-seeded on
  // registration, overridable via control for the divergence / lost specs).
  guardianVaults: new Map(),
  // Outpoint-probe request counter (external-funding bound assertion).
  outpointRequests: 0,
};

function guardianVaultStatus(vaultId) {
  return state.guardianVaults.get(vaultId) ?? null;
}

function registerProtectedOutpoint({ txid, vout, scriptPubKeyHex, valueSat, faucetAmountSat }) {
  // Replacing any earlier registration for this txid keeps a wrong-amount
  // spec able to re-register the correct amount for the same txid.
  state.protectedOutpoints.set(txid, [
    { vout, scriptPubKeyHex, valueSat, faucetAmountSat: faucetAmountSat ?? valueSat },
  ]);
}

function envelope(event, network = 'regtest') {
  state.gatewayEventId += 1;
  // The frame must satisfy the generated EventEnvelopeSchema (schemaVersion +
  // observedAtUnixMs are required) or the app's SSE client would drop the
  // connection and reconcile instead of applying the event.
  return `data: ${JSON.stringify({
    schemaVersion: 1,
    id: state.gatewayEventId,
    network,
    observedAtUnixMs: Date.now(),
    event,
  })}\n\n`;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on('error', reject);
  });
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'x-request-id': 'mock-' + state.gatewayEventId, ...headers });
  res.end(JSON.stringify(body));
}

const receipt = () =>
  state.mutateReceipt
    ? {
        ...VECTOR.receipt,
        receiptSignature:
          '0' + VECTOR.receipt.receiptSignature.slice(1), // single-bit flip of first nibble
      }
    : VECTOR.receipt;

const networkResponse = () => ({
  schemaVersion: 1,
  network: 'regtest',
  tipHeight: state.tipHeight,
  bestBlockHash: '11'.repeat(32),
  nodeVersion: 290400,
  nodeSubversion: '/Satoshi:29.4.0(inquisition)/',
  synchronized: true,
  ctv: { state: 'active', sinceHeight: 0 },
  peers: { total: 1, inquisitionCapable: 1 },
});

const healthResponse = (service) => ({
  schema: 'ctv-vault-health',
  version: 1,
  service,
  status: 'ok',
  network: 'regtest',
  coreVersion: '0.1.0',
  capabilities: [],
  timeUnixMs: Date.now(),
});

function installSseHandler(server, clients) {
  server.on('request', (req, res) => {
    if (req.url?.split('?')[0] !== '/v1/events') return;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
      'x-latch-stream-id': server.__streamId,
    });
    // Send the frozen keep-alive comment immediately so the read loop starts.
    res.write(': ping\n\n');
    const client = { write: (s) => res.write(s), end: () => res.end() };
    clients.add(client);
    req.on('close', () => clients.delete(client));
    // flush any pre-queued frames
    for (const f of state.gatewayFrames) client.write(f);
  });
}

// ---- gateway ----
const gateway = createServer(async (req, res) => {
  const path = req.url?.split('?')[0] ?? '/';
  if (path === '/v1/events') return; // handled by installSseHandler
  if (state.gatewayDown) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schema: 'ctv-vault-health', version: 1, service: 'node_gateway', status: 'unavailable' }));
    return;
  }
  if (path === '/healthz') return send(res, 200, healthResponse('node_gateway'));
  if (path === '/v1/network') return send(res, 200, networkResponse());
  if (path.startsWith('/v1/transactions/')) {
    const txid = path.split('/').pop();
    // Task 016: a spec-registered funding txid is in the mempool (unspent
    // outpoint, not yet confirmed); the reconcile emits transactionMempoolSeen
    // so the fold reports securing_mempool.
    if (state.protectedOutpoints.has(txid)) {
      return send(res, 200, { schemaVersion: 1, state: 'mempool', txid, confirmations: 0 });
    }
    if (txid === FUNDING_TXID)
      return send(res, 200, {
        schemaVersion: 1,
        state: 'confirmed',
        txid,
        confirmations: 100,
        confirmationHeight: 1,
        blockHash: '11'.repeat(32),
      });
    return send(res, 200, { schemaVersion: 1, state: 'not_found', txid, confirmations: 0 });
  }
  if (path.startsWith('/v1/outpoints/')) {
    state.outpointRequests += 1;
    const parts = path.split('/');
    const txid = parts[parts.length - 2];
    const vout = Number(parts[parts.length - 1]);
    // Task 016: an outpoint the spec registered (the draft's real Protected
    // script/amount) is served as unspent so the app's probe finds funding.
    const registered = state.protectedOutpoints.get(txid);
    const match = registered?.find((o) => o.vout === vout);
    if (match) {
      return send(res, 200, {
        schemaVersion: 1,
        state: 'unspent',
        outpoint: { txid, vout },
        valueSat: match.valueSat,
        scriptPubkeyHex: match.scriptPubKeyHex,
      });
    }
    if (registered) {
      // The txid is known but this vout is not part of it: unknown (the
      // probe counts it toward its two-consecutive-unknown bound).
      return send(res, 200, { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } });
    }
    if (txid === FUNDING_TXID)
      return send(res, 200, {
        schemaVersion: 1,
        state: 'unspent',
        outpoint: { txid, vout },
        valueSat: 250000,
        scriptPubkeyHex: '5120e4ef5c2f610fdae9c89a62e37cfd29fda7a651270b42f4d2de03f6a4a5696bcc',
      });
    return send(res, 200, { schemaVersion: 1, state: 'unknown', outpoint: { txid, vout } });
  }
  if (path === '/v1/watches' && req.method === 'POST') {
    // Echo the request's targets back verbatim (the app sends the frozen
    // WatchTarget vocabulary {kind:'txid'|'outpoint'|'script_pubkey'}); a
    // response whose targets fail the generated WatchResponse decoder would
    // fail every reconciliation at watch registration.
    const body = await readJson(req).catch(() => ({}));
    return send(res, 200, {
      schemaVersion: 1,
      id: 'watch-' + Date.now(),
      createdAtUnixMs: Date.now(),
      targets: Array.isArray(body.targets) ? body.targets : [],
    });
  }
  if (path.startsWith('/v1/watches/') && req.method === 'DELETE') {
    return send(res, 200, { schemaVersion: 1, deleted: true });
  }
  if (path === '/v1/regtest/mine') {
    const body = await readJson(req).catch(() => ({}));
    const blocks = Math.max(1, body.blocks ?? 1);
    const start = state.tipHeight;
    state.tipHeight += blocks;
    state.blockCount += blocks;
    // emit one block.connected frame per block (the app folds tip updates)
    for (let i = 1; i <= blocks; i++) {
      const frame = envelope({
        type: 'block_connected',
        height: start + i,
        blockHash: (i + 1).toString(16).padStart(2, '0').repeat(32),
      });
      for (const c of state.gatewayClients) c.write(frame);
    }
    return send(res, 200, {
      schemaVersion: 1,
      startHeight: start,
      endHeight: state.tipHeight,
      blockHashes: Array.from({ length: blocks }, () => 'aa'.repeat(32)),
    });
  }
  if (path === '/v1/regtest/faucet') {
    // Task 016: the faucet funds the spec-registered outpoint (the default
    // single funded outpoint) at the draft's exact amount; with no registered
    // draft the legacy 1000-sat response is kept for the Task 015 specs.
    // `faucetAmountSat` (defaulting to the outpoint's valueSat) lets a
    // wrong-amount spec pay the exact amount from the faucet while the
    // outpoint probe still sees the wrong value.
    const first = [...state.protectedOutpoints.values()][0]?.[0] ?? null;
    return send(res, 200, {
      schemaVersion: 1,
      txid: first ? [...state.protectedOutpoints.keys()][0] : 'bb'.repeat(32),
      vout: first?.vout ?? 0,
      amountSat: first?.faucetAmountSat ?? first?.valueSat ?? 1000,
    });
  }
  return send(res, 404, { schema: 'ctv-vault-health', version: 1, service: 'node_gateway', status: 'not_found' });
});
gateway.__streamId = 'gateway-mock';
installSseHandler(gateway, state.gatewayClients);

// ---- guardian ----
const guardian = createServer(async (req, res) => {
  const path = req.url?.split('?')[0] ?? '/';
  if (path === '/v1/events') return;
  if (state.guardianDown) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ schema: 'ctv-vault-health', version: 1, service: 'guardian', status: 'unavailable' }));
    return;
  }
  if (path === '/healthz') return send(res, 200, healthResponse('guardian'));
  if (path === '/v1/provider') {
    return send(res, 200, {
      schemaVersion: 1,
      serviceId: VECTOR.provider.serviceId,
      network: 'regtest',
      guardianXonlyPublicKey: VECTOR.provider.guardianXonlyPublicKey,
      capabilities: [],
    });
  }
  // Task 016: recovery allocations in `allocate` mode — a fresh safety
  // destination per request. The values are opaquely persisted on the draft
  // (TypeScript never decodes them), so any well-formed strings satisfy the
  // frozen contract; they must simply round-trip through the draft row.
  if (path === '/v1/recovery-allocations' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    const allocationId = 'alloc-' + Date.now().toString(16);
    // A distinct p2tr-looking script per request so two drafts never share a
    // safety script.
    const seed = (parseInt(body.accountPublicKey?.slice(0, 16) ?? '00', 16) + state.gatewayEventId).toString(16).padStart(64, '0');
    return send(res, 200, {
      schemaVersion: 1,
      allocationId,
      safetyAddress: 'bcrt1q' + seed.slice(0, 38),
      safetyScriptPubkeyHex: '5120' + seed,
    });
  }
  if (path === '/v1/vaults' && req.method === 'POST') {
    // Auto-seed the registry from the manifest the app registers, then return
    // the frozen captured receipt (which verifies against VECTOR.provider).
    const body = await readJson(req).catch(() => ({}));
    const vaultId = body.manifest?.vaultId ?? null;
    if (vaultId) state.guardianVaults.set(vaultId, 'monitoring');
    return send(res, 200, { schemaVersion: 1, status: 'monitoring', receipt: receipt() });
  }
  if (path === '/v1/vaults') {
    // Task 016: reflect the registry with the status the control server set
    // (default 'monitoring' after registration). The app keys upstream entries
    // by `receipt.vaultId`, so the captured real receipt carries the golden
    // vault id and the divergence/lost specs work against the one live vault.
    return send(res, 200, {
      schemaVersion: 1,
      vaults: [...state.guardianVaults.entries()].map(([vaultId, status]) => ({
        schemaVersion: 1,
        status,
        receipt: receipt(),
        currentTransitionId: null,
      })),
    });
  }
  if (path.startsWith('/v1/vaults/')) {
    const vaultId = path.split('/').pop();
    const status = guardianVaultStatus(vaultId);
    if (status) {
      return send(res, 200, {
        schemaVersion: 1,
        status,
        receipt: receipt(),
        currentTransitionId: null,
      });
    }
    // Confirm-before-condemning: a per-vault 404 carries the frozen
    // `unknown_watch` error envelope so the app marks the row 'lost'.
    return send(res, 404, {
      schemaVersion: 1,
      error: {
        code: 'unknown_watch',
        message: 'unknown vault id',
        retryable: false,
        requestId: 'mock-' + Date.now(),
        details: {},
      },
    });
  }
  return send(res, 404, { schema: 'ctv-vault-health', version: 1, service: 'guardian', status: 'not_found' });
});
guardian.__streamId = 'guardian-mock';
installSseHandler(guardian, state.guardianClients);

// ---- control ----
const control = createServer(async (req, res) => {
  const path = req.url?.split('?')[0] ?? '/';
  if (path === '/control/emit-gateway' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    for (const frame of body.frames ?? []) {
      for (const c of state.gatewayClients) c.write(frame);
    }
    return send(res, 200, { ok: true });
  }
  if (path === '/control/mutate-receipt' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    state.mutateReceipt = Boolean(body.flip);
    return send(res, 200, { ok: true, mutateReceipt: state.mutateReceipt });
  }
  if (path === '/control/down' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    if (body.gateway) state.gatewayDown = true;
    if (body.guardian) state.guardianDown = true;
    if (body.gateway) for (const c of state.gatewayClients) c.end();
    if (body.guardian) for (const c of state.guardianClients) c.end();
    return send(res, 200, { ok: true, gatewayDown: state.gatewayDown, guardianDown: state.guardianDown });
  }
  if (path === '/control/up' && req.method === 'POST') {
    state.gatewayDown = false;
    state.guardianDown = false;
    return send(res, 200, { ok: true });
  }
  if (path === '/control/state') return send(res, 200, state);
  // Task 016 protect vertical: register the in-browser-derived Protected
  // outpoint (script + amount) so the faucet/outpoint probe can fund it;
  // register/override a vault's guardian status; clear both registries.
  if (path === '/control/register-outpoint' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    if (!body.txid || !body.scriptPubKeyHex) return send(res, 400, { ok: false });
    registerProtectedOutpoint(body);
    return send(res, 200, { ok: true });
  }
  if (path === '/control/register-vault-status' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    if (!body.vaultId || !body.status) return send(res, 400, { ok: false });
    state.guardianVaults.set(body.vaultId, body.status);
    return send(res, 200, { ok: true });
  }
  if (path === '/control/clear-protect' && req.method === 'POST') {
    state.protectedOutpoints.clear();
    state.guardianVaults.clear();
    state.outpointRequests = 0;
    // The mock's mutable chain state is shared across every spec in a run;
    // reset it so a draft's birthdayHeight and a mine's startHeight are
    // deterministic (101) for every test.
    state.tipHeight = 101;
    state.blockCount = 0;
    return send(res, 200, { ok: true });
  }
  // Emit a consecutive transaction_confirmed envelope through the real SSE
  // stream (external-funding test 30: the app must promote with no reload).
  if (path === '/control/emit-confirmed' && req.method === 'POST') {
    const body = await readJson(req).catch(() => ({}));
    if (!body.txid) return send(res, 400, { ok: false });
    const frame = envelope({
      type: 'transaction_confirmed',
      height: state.tipHeight,
      txid: body.txid,
      blockHash: '22'.repeat(32),
    });
    for (const c of state.gatewayClients) c.write(frame);
    return send(res, 200, { ok: true, id: state.gatewayEventId });
  }
  return send(res, 404, { ok: false });
});

gateway.listen(GATEWAY_PORT, '127.0.0.1', () => console.log(`[mock-gateway] :${GATEWAY_PORT}`));
guardian.listen(GUARDIAN_PORT, '127.0.0.1', () => console.log(`[mock-guardian] :${GUARDIAN_PORT}`));
control.listen(CONTROL_PORT, '127.0.0.1', () => console.log(`[mock-control] :${CONTROL_PORT}`));
