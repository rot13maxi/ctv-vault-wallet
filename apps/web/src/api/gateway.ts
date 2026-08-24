// The gateway typed API client (Task 015 frozen two-client contract).
//
// Wraps its own private `ApiClient` instance constructed with the sentinel
// base and the rewritten fetcher. Exposes exactly the fourteen frozen gateway
// operations and nothing else. No module outside this file may import
// `ApiClient` (source-level gate).

import { ApiClient } from './generated/client';
import type { ApiClientError } from './generated/client';
import { SENTINEL_BASE, makeFetcher, type ClientMisconfigured } from './fetcher';

/** The fourteen frozen gateway operations. */
export const GATEWAY_OPERATIONS = [
  'getHealth',
  'getNetwork',
  'getFees',
  'broadcastTransaction',
  'testTransaction',
  'getTransaction',
  'getOutpoint',
  'testPackage',
  'submitPackage',
  'createWatch',
  'deleteWatch',
  'getEvents',
  'regtestFaucet',
  'regtestMine',
] as const;

export type GatewayOperation = (typeof GATEWAY_OPERATIONS)[number];

export interface GatewayClientOptions {
  /** Base URL, normalized to end in one `/` (proxy prefix or absolute URL). */
  baseUrl: string;
  /** This client's own bearer token (empty string = none). */
  token: string;
}

/**
 * Construct a fresh `GatewayClient` over a private `ApiClient`. Reconstruct it
 * whenever settings change — clients carry their own base URL, token, and
 * health; there is no shared "backend" object.
 */
export function createGatewayClient(opts: GatewayClientOptions): GatewayClient {
  const api = new ApiClient(
    SENTINEL_BASE,
    makeFetcher(opts.baseUrl, opts.token),
  );
  return new GatewayClient(opts.baseUrl, opts.token, api);
}

export class GatewayClient {
  private readonly api: ApiClient;
  constructor(
    readonly baseUrl: string,
    readonly token: string,
    api: ApiClient,
  ) {
    this.api = api;
  }

  getHealth = () => this.api.getHealth();
  getNetwork = () => this.api.getNetwork();
  getFees = () => this.api.getFees();
  broadcastTransaction = (body: Parameters<ApiClient['broadcastTransaction']>[0]) =>
    this.api.broadcastTransaction(body);
  testTransaction = (body: Parameters<ApiClient['testTransaction']>[0]) =>
    this.api.testTransaction(body);
  getTransaction = (args: Parameters<ApiClient['getTransaction']>[0]) =>
    this.api.getTransaction(args);
  getOutpoint = (args: Parameters<ApiClient['getOutpoint']>[0]) =>
    this.api.getOutpoint(args);
  testPackage = (body: Parameters<ApiClient['testPackage']>[0]) =>
    this.api.testPackage(body);
  submitPackage = (body: Parameters<ApiClient['submitPackage']>[0]) =>
    this.api.submitPackage(body);
  createWatch = (body: Parameters<ApiClient['createWatch']>[0]) =>
    this.api.createWatch(body);
  deleteWatch = (args: Parameters<ApiClient['deleteWatch']>[0]) =>
    this.api.deleteWatch(args);
  getEvents = (opts?: Parameters<ApiClient['getEvents']>[0]) =>
    this.api.getEvents(opts);
  regtestFaucet = (body: Parameters<ApiClient['regtestFaucet']>[0]) =>
    this.api.regtestFaucet(body);
  regtestMine = (body: Parameters<ApiClient['regtestMine']>[0]) =>
    this.api.regtestMine(body);
}

export type { ApiClientError, ClientMisconfigured };
