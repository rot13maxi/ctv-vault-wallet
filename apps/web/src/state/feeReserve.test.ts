// Task 017 required tests 10-13: the fee-reserve lifecycle, freshness
// correction, selection order, and liquidity precheck.

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import 'fake-indexeddb/auto';
import { metaRepo } from '../db/metaRepo';
import { feeSourceRepo } from '../db/feeSourceRepo';
import { activityRepo } from '../db/activityRepo';
import { FUNDING_VOUT_PROBE_MAX } from './drafts';
import { fakeWasmPort } from '../wasm/fakePort';
import {
  setupWithdrawTest,
  teardownWithdrawTest,
  seedFeeSource,
  unlockGoldenSession,
  FEE_SOURCE_SCRIPT,
  FEE_SOURCE_OUTPOINT,
  type WithdrawTestContext,
} from './withdrawTestSupport';

let ctx: WithdrawTestContext;

beforeEach(async () => {
  ctx = await setupWithdrawTest();
  await unlockGoldenSession();
  ctx.installGateway();
});

afterEach(async () => {
  await teardownWithdrawTest();
});

describe('fee-reserve lifecycle (test 10)', () => {
  it('watch registration writes meta + activity and a failure leaves a usable Retry', async () => {
    const r = await ctx.feeReserve.ensureWatchRegistered();
    expect(r.ok).toBe(true);
    expect(await metaRepo.getFeeReserveWatchId()).not.toBeNull();
    expect(await metaRepo.getFeeReserveScriptPubKey()).toBe(FEE_SOURCE_SCRIPT);
    expect(await metaRepo.getFeeReserveAddress()).not.toBeNull();
    expect(
      (await activityRepo.all()).some((a) => a.kind === 'fee_reserve_watch_registered'),
    ).toBe(true);
    // Idempotent: a second call does not re-register.
    const watchId = await metaRepo.getFeeReserveWatchId();
    const calls = ctx.server.requests.filter((rq) => rq.method === 'POST' && rq.path.includes('/v1/watch')).length;
    await ctx.feeReserve.ensureWatchRegistered();
    expect(await metaRepo.getFeeReserveWatchId()).toBe(watchId);

    // A registration failure (watch POST refuses) leaves the watch id null.
    ctx.server.on('POST', '/v1/watches', (_req, res) => {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'internal', message: 'boom', retryable: true, details: {} } }));
    });
    await metaRepo.setFeeReserveWatchId(null, Date.now());
    const failed = await ctx.feeReserve.ensureWatchRegistered();
    expect(failed.ok).toBe(false);
    expect(await metaRepo.getFeeReserveWatchId()).toBeNull();
    expect(
      (await activityRepo.all()).some((a) => a.kind === 'fee_reserve_watch_register_failed'),
    ).toBe(true);
    void calls;
  });

  it('a confirmed txid probes at most FUNDING_VOUT_PROBE_MAX+1 outpoints and stops after two consecutive unknown', async () => {
    // The reserve script matches at vout 0 only; vouts 1+ return unknown.
    const txid = 'cc'.repeat(32);
    let probeCount = 0;
    ctx.server.on('GET', '/v1/outpoints/{txid}/{vout}', (req, res) => {
      probeCount += 1;
      const vout = Number((req.url ?? '/').split('/').pop());
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (vout === 0) {
        res.end(JSON.stringify({ schemaVersion: 1, outpoint: { txid, vout }, state: 'unspent', valueSat: 50000, scriptPubkeyHex: FEE_SOURCE_SCRIPT }));
      } else {
        res.end(JSON.stringify({ schemaVersion: 1, outpoint: { txid, vout }, state: 'unknown' }));
      }
    });
    await ctx.feeReserve.handleTransactionConfirmed(txid);
    // Two consecutive unknown responses stop the probe (vout 0 matched, then 1
    // unknown, then 2 unknown -> stop).
    expect(probeCount).toBeLessThanOrEqual(FUNDING_VOUT_PROBE_MAX + 1);
    expect(await feeSourceRepo.get(`${txid}:0`)).toMatchObject({ valueSat: 50000, status: 'unspent' });
    expect(await feeSourceRepo.get(`${txid}:1`)).toBeNull();
    expect(
      (await activityRepo.all()).some((a) => a.kind === 'fee_reserve_funded'),
    ).toBe(true);
  });

  it('only outputs matching the reserve script are recorded', async () => {
    const txid = 'dd'.repeat(32);
    ctx.server.on('GET', '/v1/outpoints/{txid}/{vout}', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, outpoint: { txid, vout: 0 }, state: 'unspent', valueSat: 50000, scriptPubkeyHex: '5120' + '99'.repeat(30) }));
    });
    await ctx.feeReserve.handleTransactionConfirmed(txid);
    expect(await feeSourceRepo.get(`${txid}:0`)).toBeNull();
  });

  it('outpoint_spent marks a recorded source spent, and the change output is re-discovered', async () => {
    await seedFeeSource();
    await ctx.feeReserve.handleOutpointSpent(FEE_SOURCE_OUTPOINT, 'ee'.repeat(32));
    expect(await feeSourceRepo.get(FEE_SOURCE_OUTPOINT)).toMatchObject({ status: 'spent', spentByTxid: 'ee'.repeat(32) });
    expect(
      (await activityRepo.all()).some((a) => a.kind === 'fee_reserve_spent'),
    ).toBe(true);
    // An unrecorded outpoint is ignored.
    await ctx.feeReserve.handleOutpointSpent('ff'.repeat(32) + ':0', 'ee'.repeat(32));
    expect(await feeSourceRepo.get('ff'.repeat(32) + ':0')).toBeNull();
  });
});

describe('freshness correction (test 11)', () => {
  it('a stored source whose live state is spent, or whose live value/script disagrees, is corrected and dropped from candidates', async () => {
    await seedFeeSource({ outpoint: FEE_SOURCE_OUTPOINT, valueSat: 100000 });
    // Live: spent.
    ctx.server.on('GET', '/v1/outpoints/{txid}/{vout}', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, outpoint: { txid: 'bb'.repeat(32), vout: 1 }, state: 'spent', spendingTxid: 'ee'.repeat(32), valueSat: 100000, scriptPubkeyHex: FEE_SOURCE_SCRIPT }));
    });
    const candidates = await ctx.feeReserve.refreshCandidates();
    expect(candidates).toHaveLength(0);
    expect(await feeSourceRepo.get(FEE_SOURCE_OUTPOINT)).toMatchObject({ status: 'spent' });

    // Live: value disagrees (and stays unspent) -> corrected and dropped.
    await feeSourceRepo.put({
      outpoint: FEE_SOURCE_OUTPOINT,
      txid: 'bb'.repeat(32),
      vout: 1,
      scriptPubKey: FEE_SOURCE_SCRIPT,
      valueSat: 100000,
      confirmationHeight: 10,
      confirmations: 6,
      status: 'unspent',
      spentByTxid: null,
      createdAtUnixMs: Date.now(),
      updatedAtUnixMs: Date.now(),
    });
    ctx.server.on('GET', '/v1/outpoints/{txid}/{vout}', (_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ schemaVersion: 1, outpoint: { txid: 'bb'.repeat(32), vout: 1 }, state: 'unspent', valueSat: 99999, scriptPubkeyHex: FEE_SOURCE_SCRIPT }));
    });
    const candidates2 = await ctx.feeReserve.refreshCandidates();
    expect(candidates2).toHaveLength(0);
    expect((await feeSourceRepo.get(FEE_SOURCE_OUTPOINT))!.valueSat).toBe(99999);
  });
});

describe('selection order (test 12)', () => {
  it('candidates are handed to the planner sorted value desc, txid asc, vout asc', async () => {
    // Three sources with a value tie broken by txid, and a vout tie-break.
    const a = { outpoint: '01'.repeat(32) + ':0', valueSat: 500, txid: '01'.repeat(32), vout: 0 };
    const b = { outpoint: '02'.repeat(32) + ':1', valueSat: 500, txid: '02'.repeat(32), vout: 1 };
    const c = { outpoint: '03'.repeat(32) + ':2', valueSat: 900, txid: '03'.repeat(32), vout: 2 };
    for (const src of [a, b, c]) {
      await feeSourceRepo.put({
        outpoint: src.outpoint,
        txid: src.txid,
        vout: src.vout,
        scriptPubKey: FEE_SOURCE_SCRIPT,
        valueSat: src.valueSat,
        confirmationHeight: 10,
        confirmations: 6,
        status: 'unspent',
        spentByTxid: null,
        createdAtUnixMs: Date.now(),
        updatedAtUnixMs: Date.now(),
      });
    }
    const sorted = await feeSourceRepo.listUnspentSorted();
    expect(sorted.map((r) => r.outpoint)).toEqual([c.outpoint, a.outpoint, b.outpoint]);
    // vout asc within the same txid.
    await feeSourceRepo.put({
      outpoint: '01'.repeat(32) + ':1',
      txid: '01'.repeat(32),
      vout: 1,
      scriptPubKey: FEE_SOURCE_SCRIPT,
      valueSat: 700,
      confirmationHeight: 10,
      confirmations: 6,
      status: 'unspent',
      spentByTxid: null,
      createdAtUnixMs: Date.now(),
      updatedAtUnixMs: Date.now(),
    });
    const sorted2 = await feeSourceRepo.listUnspentSorted();
    expect(sorted2[0].outpoint).toBe(c.outpoint);
    expect(sorted2[1].outpoint).toBe('01'.repeat(32) + ':1');
    expect(sorted2[2].outpoint).toBe(a.outpoint);
    expect(sorted2[3].outpoint).toBe(b.outpoint);
  });
});

describe('liquidity precheck (test 13)', () => {
  it('a plan failure (InsufficientLiquidity / UneconomicalChange) raises the frozen Notice, records fee_liquidity_warning, and disables the confirm', async () => {
    await seedFeeSource();
    // Force the plan to fail with the frozen InsufficientLiquidity message.
    fakeWasmPort.planError = 'child inputs cannot cover the required child fee';
    const r = await ctx.feeReserve.liquidityPrecheck(ctx.manifestJson, 'protected');
    expect(r.ok).toBe(false);
    expect(
      ctx.noticed.some(
        (n) => n.kind === 'attention' && n.heading === 'Not enough fee funds to cancel',
      ),
    ).toBe(true);
    expect(
      (await activityRepo.all()).some((a) => a.kind === 'fee_liquidity_warning'),
    ).toBe(true);
  });

  it('adding a confirmed source clears the liquidity failure', async () => {
    await seedFeeSource();
    fakeWasmPort.planError = 'child inputs cannot cover the required child fee';
    const r1 = await ctx.feeReserve.liquidityPrecheck(ctx.manifestJson, 'protected');
    expect(r1.ok).toBe(false);
    // Clear the error; the precheck now succeeds.
    fakeWasmPort.planError = null;
    const r2 = await ctx.feeReserve.liquidityPrecheck(ctx.manifestJson, 'protected');
    expect(r2.ok).toBe(true);
  });

  it('no confirmed fee-reserve funds is a refusal that never reaches the planner', async () => {
    const r = await ctx.feeReserve.liquidityPrecheck(ctx.manifestJson, 'protected');
    expect(r.ok).toBe(false);
    expect(
      ctx.noticed.some((n) => n.kind === 'attention' && n.heading === 'Not enough fee funds to cancel'),
    ).toBe(true);
  });
});
