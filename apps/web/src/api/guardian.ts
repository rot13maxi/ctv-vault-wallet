// The guardian typed API client (Task 015 frozen two-client contract).
//
// Wraps its own private `ApiClient` instance constructed with the sentinel
// base and the rewritten fetcher. Exposes exactly the eight frozen guardian
// operations and nothing else. No module outside this file may import
// `ApiClient` (source-level gate).
//
// `cancelVault` exists on this surface and is invoked by NOTHING in the app:
// cancellation is a Task 016+ feature vertical. The method exists so the
// surface is complete, not so the UI can fire it (source-level gate).

import { ApiClient } from './generated/client';
import type { ApiClientError } from './generated/client';
import { SENTINEL_BASE, makeFetcher, type ClientMisconfigured } from './fetcher';

/** The eight frozen guardian operations. */
export const GUARDIAN_OPERATIONS = [
  'getHealth',
  'getProvider',
  'allocateRecovery',
  'registerVault',
  'listVaults',
  'getVault',
  'cancelVault',
  'getEvents',
] as const;

export type GuardianOperation = (typeof GUARDIAN_OPERATIONS)[number];

export interface GuardianClientOptions {
  /** Base URL, normalized to end in one `/` (proxy prefix or absolute URL). */
  baseUrl: string;
  /** This client's own bearer token (empty string = none). */
  token: string;
}

export function createGuardianClient(opts: GuardianClientOptions): GuardianClient {
  const api = new ApiClient(
    SENTINEL_BASE,
    makeFetcher(opts.baseUrl, opts.token),
  );
  return new GuardianClient(opts.baseUrl, opts.token, api);
}

export class GuardianClient {
  private readonly api: ApiClient;
  constructor(
    readonly baseUrl: string,
    readonly token: string,
    api: ApiClient,
  ) {
    this.api = api;
  }

  getHealth = () => this.api.getHealth();
  getProvider = () => this.api.getProvider();
  allocateRecovery = (body: Parameters<ApiClient['allocateRecovery']>[0]) =>
    this.api.allocateRecovery(body);
  registerVault = (body: Parameters<ApiClient['registerVault']>[0]) =>
    this.api.registerVault(body);
  listVaults = () => this.api.listVaults();
  getVault = (args: Parameters<ApiClient['getVault']>[0]) =>
    this.api.getVault(args);
  cancelVault = (args: Parameters<ApiClient['cancelVault']>[0], body: Parameters<ApiClient['cancelVault']>[1]) =>
    this.api.cancelVault(args, body);
  getEvents = (opts?: Parameters<ApiClient['getEvents']>[0]) =>
    this.api.getEvents(opts);
}

export type { ApiClientError, ClientMisconfigured };
