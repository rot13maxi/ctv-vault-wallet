// Client split and URL-rewrite / auth-isolation tests (Task 015 frozen tests
// 1 and 2).

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createGatewayClient, GATEWAY_OPERATIONS } from './gateway';
import { createGuardianClient, GUARDIAN_OPERATIONS } from './guardian';
import { ApiClient } from './generated/client';
import { SENTINEL_BASE, makeFetcher, ClientMisconfigured, normalizeBaseUrl } from './fetcher';
import { FixtureServer } from '../test/fixtureServer';

describe('client split (test 1)', () => {
  it('each client method set equals its frozen constant; intersection is exactly {getHealth, getEvents}', () => {
    const gateway = createGatewayClient({ baseUrl: 'http://x/', token: '' });
    const guardian = createGuardianClient({ baseUrl: 'http://y/', token: '' });

    const gatewayMethods = Object.keys(gateway).filter((k) => typeof (gateway as never)[k] === 'function');
    const guardianMethods = Object.keys(guardian).filter((k) => typeof (guardian as never)[k] === 'function');

    expect(new Set(gatewayMethods)).toEqual(new Set(GATEWAY_OPERATIONS));
    expect(new Set(guardianMethods)).toEqual(new Set(GUARDIAN_OPERATIONS));

    const gw = new Set<string>(GATEWAY_OPERATIONS);
    const gu = new Set<string>(GUARDIAN_OPERATIONS);
    const intersection = new Set([...gw].filter((x) => gu.has(x)));
    expect([...intersection].sort()).toEqual(['getEvents', 'getHealth']);

    // Union covers all twenty generated operations.
    const union = new Set([...gw, ...gu]);
    expect(union.size).toBe(20);
    const generatedOps = new Set([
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
      'getProvider',
      'allocateRecovery',
      'registerVault',
      'listVaults',
      'getVault',
      'cancelVault',
    ]);
    expect(union).toEqual(generatedOps);
  });

  it('// @ts-expect-error proves the wrong-client operations do not typecheck', () => {
    const gateway = createGatewayClient({ baseUrl: 'http://x/', token: '' });
    const guardian = createGuardianClient({ baseUrl: 'http://y/', token: '' });
    // @ts-expect-error gateway does not expose registerVault
    const _g: unknown = gateway.registerVault;
    // @ts-expect-error guardian does not expose getNetwork
    const _n: unknown = guardian.getNetwork;
    void _g;
    void _n;
  });

  it('the two clients share no ApiClient and no token', () => {
    const gateway = createGatewayClient({ baseUrl: 'http://x/', token: 'gw-token' });
    const guardian = createGuardianClient({ baseUrl: 'http://y/', token: 'gu-token' });
    expect(gateway.token).toBe('gw-token');
    expect(guardian.token).toBe('gu-token');
    // The private ApiClient instances are distinct objects.
    const gApi = (gateway as unknown as { api: ApiClient }).api;
    const uApi = (guardian as unknown as { api: ApiClient }).api;
    expect(gApi).not.toBe(uApi);
  });
});

describe('URL rewrite and auth isolation (test 2)', () => {
  let server: FixtureServer;
  let base: string;

  beforeAll(async () => {
    server = new FixtureServer();
    base = await server.listen();
  });
  afterAll(async () => {
    await server.close();
  });

  it('a request reaching the fetcher with an origin other than the sentinel throws ClientMisconfigured', async () => {
    const fetcher = makeFetcher('http://real.example/', '');
    await expect(
      fetcher('http://other.example/v1/network', { method: 'GET' }),
    ).rejects.toBeInstanceOf(ClientMisconfigured);
    await expect(
      fetcher('http://real.example/v1/network', { method: 'GET' }),
    ).rejects.toBeInstanceOf(ClientMisconfigured);
  });

  it('prefix-mode and absolute-URL-mode base URLs resolve correctly', () => {
    expect(normalizeBaseUrl('http://host/__gateway')).toBe('http://host/__gateway/');
    expect(normalizeBaseUrl('http://host/__gateway/')).toBe('http://host/__gateway/');
    expect(normalizeBaseUrl('http://host')).toBe('http://host/');
  });

  it('every gateway request lands under the gateway base path with the gateway token and never the guardian token, and vice versa; healthz carries no token', async () => {
    const gwBase = `${base}__gateway/`;
    const guBase = `${base}__guardian/`;
    const gateway = createGatewayClient({ baseUrl: gwBase, token: 'gw-token' });
    const guardian = createGuardianClient({ baseUrl: guBase, token: 'gu-token' });

    await gateway.getNetwork();
    await guardian.getProvider();
    await gateway.getHealth();
    await guardian.getHealth();

    const gwRequests = server.requests.filter((r) => r.path.startsWith('/__gateway/'));
    const guRequests = server.requests.filter((r) => r.path.startsWith('/__guardian/'));
    expect(gwRequests.length).toBe(2);
    expect(guRequests.length).toBe(2);

    // Gateway requests carry only the gateway token.
    const gwAuths = gwRequests.map((r) => r.headers.authorization);
    expect(gwAuths[0]).toBe('Bearer gw-token');
    // Healthz never carries a token from either.
    const gwHealth = gwRequests.find((r) => r.path === '/__gateway/healthz');
    expect(gwHealth?.headers.authorization).toBeUndefined();
    const guHealth = guRequests.find((r) => r.path === '/__guardian/healthz');
    expect(guHealth?.headers.authorization).toBeUndefined();
    // Guardian requests carry only the guardian token.
    const guAuths = guRequests.filter((r) => r.path !== '/__guardian/healthz').map((r) => r.headers.authorization);
    for (const a of guAuths) expect(a).toBe('Bearer gu-token');
    // No request carries the other's token.
    for (const r of gwRequests) expect(r.headers.authorization).not.toBe('Bearer gu-token');
    for (const r of guRequests) expect(r.headers.authorization).not.toBe('Bearer gw-token');

    // The rewritten paths land under the correct prefixes.
    expect(gwRequests.some((r) => r.path === '/__gateway/v1/network')).toBe(true);
    expect(guRequests.some((r) => r.path === '/__guardian/v1/provider')).toBe(true);
  });

  it('absolute-URL mode resolves to the absolute origin', async () => {
    const gateway = createGatewayClient({ baseUrl: base, token: '' });
    await gateway.getNetwork();
    const last = server.requests[server.requests.length - 1];
    expect(last.path).toBe('/v1/network');
    expect(last.headers.authorization).toBeUndefined();
  });

  it('the sentinel base is exactly http://latch.invalid/', () => {
    expect(SENTINEL_BASE).toBe('http://latch.invalid/');
    // .invalid is reserved by RFC 6761 and cannot resolve.
    expect(() => new URL('http://latch.invalid/')).not.toThrow();
  });
});
