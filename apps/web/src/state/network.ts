// Network, health, and freshness state (Task 015 frozen contract). Three
// orthogonal facts are owned separately — conflating them is the most common
// way this screen goes wrong:
//
// | Fact | Values | Source |
// | Connectivity | online | offline | navigator.onLine + events |
// | Service health (per service) | ok | degraded | unreachable | misconfigured | GET /healthz polling + the error table |
// | Chain freshness | fresh | stale | unknown | derived, below |
//
// Health polling: GET /healthz on each service every 15000 ms, independently.
// Polling is suspended while offline and resumes immediately on `online`.
//
// Chain freshness is derived, never stored: `fresh` iff connectivity is
// `online` AND gateway health is `ok` AND the gateway SSE client is in state
// `open` AND the last successful GET /v1/network completed within 60000 ms;
// `unknown` if no successful GET /v1/network has ever completed this session;
// `stale` otherwise.

import type { GatewayClient } from '../api/gateway';
import type { GuardianClient } from '../api/guardian';
import type { SseState } from '../api/sse';
import { classifyError, type ClassifiedError } from '../api/errors';
import type { TestNetwork } from '../network';

export const HEALTH_POLL_MS = 15_000;
export const FRESHNESS_WINDOW_MS = 60_000;

export type Connectivity = 'online' | 'offline';
export type ServiceHealth = 'ok' | 'degraded' | 'unreachable' | 'misconfigured';
export type Freshness = 'fresh' | 'stale' | 'unknown';

export interface NetworkStateDeps {
  getGatewayClient: () => GatewayClient | null;
  getGuardianClient: () => GuardianClient | null;
  getNetwork: () => TestNetwork;
  onDangerNotice: (message: string) => void;
  onStateChange: () => void;
}

export class NetworkState {
  connectivity: Connectivity = typeof navigator !== 'undefined' && navigator.onLine ? 'online' : 'offline';
  gatewayHealth: ServiceHealth = 'unreachable';
  guardianHealth: ServiceHealth = 'unreachable';
  gatewaySseState: SseState = 'idle';
  guardianSseState: SseState = 'idle';
  /** Last successful GET /v1/network timestamp (this session). */
  lastNetworkQueryAtMs: number | null = null;

  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private readonly deps: NetworkStateDeps;

  constructor(deps: NetworkStateDeps) {
    this.deps = deps;
  }

  /** Report connectivity from navigator.onLine / the online & offline events. */
  setConnectivity(c: Connectivity): void {
    if (this.connectivity === c) return;
    this.connectivity = c;
    if (c === 'online') {
      this.startPolling();
      // resume immediately: poll now, and (the store) reconnects streams and
      // runs both reconciliations.
      void this.pollAll();
    } else {
      this.suspendPolling();
    }
    this.deps.onStateChange();
  }

  /** The SSE client reports its own state (drives freshness). */
  setGatewaySseState(s: SseState): void {
    this.gatewaySseState = s;
    this.deps.onStateChange();
  }
  setGuardianSseState(s: SseState): void {
    this.guardianSseState = s;
    this.deps.onStateChange();
  }

  /** Record a successful GET /v1/network (this session). */
  recordNetworkQuery(nowUnixMs: number): void {
    this.lastNetworkQueryAtMs = nowUnixMs;
    this.deps.onStateChange();
  }

  startPolling(): void {
    if (this.pollTimer !== null) return;
    this.pollTimer = setInterval(() => {
      void this.pollAll();
    }, HEALTH_POLL_MS);
  }

  suspendPolling(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  async pollAll(): Promise<void> {
    if (this.connectivity === 'offline') return;
    await Promise.all([this.pollHealth('gateway'), this.pollHealth('guardian')]);
  }

  private async pollHealth(kind: 'gateway' | 'guardian'): Promise<void> {
    const client = kind === 'gateway' ? this.deps.getGatewayClient() : this.deps.getGuardianClient();
    if (!client) return;
    const expectedService = kind === 'gateway' ? 'node_gateway' : 'guardian';
    try {
      const h = await client.getHealth();
      if (h.service !== expectedService) {
        // The precise misconfiguration: a user pointed one base URL at the
        // other origin. Must be named exactly, not reported as a generic
        // failure.
        const wrong = h.service === 'guardian' ? 'guardian' : 'chain service';
        const right = kind === 'gateway' ? 'chain service' : 'guardian';
        this.setHealth(kind, 'misconfigured');
        this.deps.onDangerNotice(
          `This URL is the ${wrong}, not the ${right}. Open Settings → Services and check the endpoints.`,
        );
        return;
      }
      if (h.network !== this.deps.getNetwork()) {
        this.setHealth(kind, 'misconfigured');
        this.deps.onDangerNotice(
          `This service is on ${h.network} but the wallet is on ${this.deps.getNetwork()}. Open Settings and switch, or restart the service.`,
        );
        return;
      }
      if (h.status === 'ok') {
        this.setHealth(kind, 'ok');
      } else {
        this.setHealth(kind, 'degraded');
      }
    } catch (err) {
      const baseUrl = kind === 'gateway' ? client.baseUrl : client.baseUrl;
      const cls = classifyError(err, baseUrl);
      if (cls.kind === 'unsupported_network') {
        this.setHealth(kind, 'misconfigured');
        this.deps.onDangerNotice(
          'This service is connected to a different network. Open Settings and check the service endpoints.',
        );
      } else if (cls.kind === 'unauthorized') {
        this.setHealth(kind, 'misconfigured');
        this.deps.onDangerNotice(
          'This service rejected the bearer token. Open Settings → Services and check it.',
        );
      } else {
        this.setHealth(kind, 'unreachable');
      }
    }
  }

  private setHealth(kind: 'gateway' | 'guardian', value: ServiceHealth): void {
    if (kind === 'gateway') this.gatewayHealth = value;
    else this.guardianHealth = value;
    this.deps.onStateChange();
  }

  /** The frozen derived freshness predicate. */
  computeFreshness(): Freshness {
    if (this.lastNetworkQueryAtMs === null) return 'unknown';
    const now = Date.now();
    if (
      this.connectivity === 'online' &&
      this.gatewayHealth === 'ok' &&
      this.gatewaySseState === 'open' &&
      now - this.lastNetworkQueryAtMs <= FRESHNESS_WINDOW_MS
    ) {
      return 'fresh';
    }
    return 'stale';
  }

  getFreshness(): Freshness {
    return this.computeFreshness();
  }

  /** Whether any vault is reorging (fed by the store). */
  anyVaultReorging = false;

  setAnyVaultReorging(v: boolean): void {
    if (this.anyVaultReorging !== v) {
      this.anyVaultReorging = v;
      this.deps.onStateChange();
    }
  }

  /** Frozen capability booleans, consumed by later feature tasks. */
  canSign(unlocked: boolean): boolean {
    return (
      unlocked &&
      this.computeFreshness() === 'fresh' &&
      this.gatewayHealth === 'ok' &&
      !this.anyVaultReorging
    );
  }

  canBroadcast(unlocked: boolean): boolean {
    return this.canSign(unlocked) && this.connectivity === 'online';
  }

  /** A transport-only status for the network badge. */
  offline(): boolean {
    return this.connectivity === 'offline';
  }
}

export type { ClassifiedError };
