// Network, health, and freshness (Task 015 frozen test 21): every health
// mapping including the `HealthResponse.service` mismatch; polling suspends
// offline and resumes online; the exact freshness predicate at each boundary
// (including the 60 s edge under fake timers); `canSign`/`canBroadcast` false
// in every disqualifying combination; identical base URLs refused in Settings
// (validation lives in state/settings.ts).

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { NetworkState, FRESHNESS_WINDOW_MS, HEALTH_POLL_MS } from './network';
import { validateSettings, defaultSettings } from './settings';

type HealthClient = { getHealth: () => Promise<unknown> };

function makeNetworkState() {
  const dangers: string[] = [];
  let gateway: HealthClient | null = null;
  let guardian: HealthClient | null = null;
  let network = 'regtest' as 'regtest' | 'signet';
  const ns = new NetworkState({
    getGatewayClient: () => (gateway as unknown as never),
    getGuardianClient: () => (guardian as unknown as never),
    getNetwork: () => network,
    onDangerNotice: (m) => dangers.push(m),
    onStateChange: () => undefined,
  });
  return {
    ns,
    dangers,
    setGateway: (f: HealthClient) => {
      gateway = f;
    },
    setGuardian: (f: HealthClient) => {
      guardian = f;
    },
    setNetwork: (n: 'regtest' | 'signet') => {
      network = n;
    },
  };
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
});

afterEach(() => {
  vi.useRealTimers();
});

async function flush(): Promise<void> {
  await vi.advanceTimersByTimeAsync(0);
}

describe('health polling', () => {
  it('maps ok -> ok, degraded -> degraded, transport failure -> unreachable', async () => {
    const s = makeNetworkState();
    let mode = 'ok';
    s.setGateway({
      getHealth: async () => {
        if (mode === 'ok') return healthResponse('node_gateway', 'ok');
        if (mode === 'degraded') return healthResponse('node_gateway', 'degraded');
        throw new Error('transport down');
      },
    });
    s.ns.startPolling();
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(s.ns.gatewayHealth).toBe('ok');
    mode = 'degraded';
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(s.ns.gatewayHealth).toBe('degraded');
    mode = 'down';
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(s.ns.gatewayHealth).toBe('unreachable');
  });

  it('HealthResponse.service mismatch is named precisely, not a generic failure', async () => {
    const s = makeNetworkState();
    s.setGateway({
      getHealth: async () => healthResponse('guardian', 'ok'),
    });
    s.ns.startPolling();
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(s.ns.gatewayHealth).toBe('misconfigured');
    expect(
      s.dangers.some((m) => m.toLowerCase().includes('this url is the guardian, not the chain service')),
    ).toBe(true);
  });

  it('a HealthResponse.network differing from the configured network -> misconfigured', async () => {
    const s = makeNetworkState();
    s.setGateway({
      getHealth: async () => healthResponse('node_gateway', 'ok', 'signet'),
    });
    s.ns.startPolling();
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(s.ns.gatewayHealth).toBe('misconfigured');
  });

  it('polling suspends while offline and resumes on online', async () => {
    const s = makeNetworkState();
    let calls = 0;
    s.setGateway({
      getHealth: async () => {
        calls += 1;
        return healthResponse('node_gateway', 'ok');
      },
    });
    s.ns.startPolling();
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS);
    await flush();
    expect(calls).toBe(1);
    s.ns.setConnectivity('offline');
    await vi.advanceTimersByTimeAsync(HEALTH_POLL_MS * 3);
    expect(calls).toBe(1); // suspended while offline
    s.ns.setConnectivity('online');
    await flush();
    expect(calls).toBeGreaterThan(1); // resumes immediately
  });
});

function healthResponse(
  service: 'node_gateway' | 'guardian',
  status: 'ok' | 'degraded',
  network: 'regtest' | 'signet' = 'regtest',
): unknown {
  return {
    schema: 'ctv-vault-health',
    version: 1,
    service,
    status,
    network,
    coreVersion: '0.1.0',
    capabilities: [],
    timeUnixMs: 1,
  };
}

describe('freshness predicate', () => {
  function freshState() {
    const s = makeNetworkState();
    s.ns.connectivity = 'online';
    s.ns.gatewayHealth = 'ok';
    s.ns.gatewaySseState = 'open';
    s.ns.recordNetworkQuery(Date.now());
    return s;
  }

  it('fresh when online + gateway ok + SSE open + network query within 60 s', () => {
    const s = freshState();
    expect(s.ns.getFreshness()).toBe('fresh');
  });

  it('unknown when no successful network query this session', () => {
    const s = makeNetworkState();
    s.ns.connectivity = 'online';
    s.ns.gatewayHealth = 'ok';
    s.ns.gatewaySseState = 'open';
    expect(s.ns.getFreshness()).toBe('unknown');
  });

  it('stale at each disqualifying boundary', () => {
    // offline
    let s = freshState();
    s.ns.setConnectivity('offline');
    expect(s.ns.getFreshness()).toBe('stale');
    // gateway not ok
    s = freshState();
    s.ns.gatewayHealth = 'degraded';
    expect(s.ns.getFreshness()).toBe('stale');
    // SSE not open
    s = freshState();
    s.ns.gatewaySseState = 'backoff';
    expect(s.ns.getFreshness()).toBe('stale');
  });

  it('the 60 s edge: fresh at 60000 ms and stale just after', () => {
    const s = freshState();
    expect(s.ns.getFreshness()).toBe('fresh');
    // Advance 60_000 ms exactly: still fresh.
    s.ns.recordNetworkQuery(Date.now() - FRESHNESS_WINDOW_MS);
    expect(s.ns.getFreshness()).toBe('fresh');
    // One ms past the window: stale.
    s.ns.recordNetworkQuery(Date.now() - FRESHNESS_WINDOW_MS - 1);
    expect(s.ns.getFreshness()).toBe('stale');
  });
});

describe('capability booleans', () => {
  function freshState() {
    const s = makeNetworkState();
    s.ns.connectivity = 'online';
    s.ns.gatewayHealth = 'ok';
    s.ns.gatewaySseState = 'open';
    s.ns.recordNetworkQuery(Date.now());
    return s;
  }

  it('canSign/canBroadcast are false in every disqualifying combination', () => {
    // locked
    let s = freshState();
    expect(s.ns.canSign(false)).toBe(false);
    expect(s.ns.canBroadcast(false)).toBe(false);
    // unlocked + fresh + ok
    expect(s.ns.canSign(true)).toBe(true);
    expect(s.ns.canBroadcast(true)).toBe(true);
    // stale
    s = freshState();
    s.ns.gatewayHealth = 'degraded';
    expect(s.ns.canSign(true)).toBe(false);
    // reorging
    s = freshState();
    s.ns.setAnyVaultReorging(true);
    expect(s.ns.canSign(true)).toBe(false);
    // offline (canSign false, canBroadcast false)
    s = freshState();
    s.ns.setConnectivity('offline');
    expect(s.ns.canSign(true)).toBe(false);
    expect(s.ns.canBroadcast(true)).toBe(false);
    // online + fresh + ok -> canBroadcast true
    s = freshState();
    expect(s.ns.canBroadcast(true)).toBe(true);
  });
});

describe('identical base URLs refused', () => {
  it('validateSettings refuses identical base URLs before any request', () => {
    const s = defaultSettings();
    s.guardianBaseUrl = s.gatewayBaseUrl;
    const v = validateSettings(s);
    expect(v.ok).toBe(false);
    expect(v.errors.guardianBaseUrl).toContain('must differ');
  });

  it('validateSettings rejects out-of-range protectionDepth and autoLockMs', () => {
    const s = defaultSettings();
    s.protectionDepth = 0;
    expect(validateSettings(s).ok).toBe(false);
    s.protectionDepth = 101;
    expect(validateSettings(s).ok).toBe(false);
    s.protectionDepth = 1;
    s.autoLockMs = 10_000;
    expect(validateSettings(s).ok).toBe(false);
  });
});

