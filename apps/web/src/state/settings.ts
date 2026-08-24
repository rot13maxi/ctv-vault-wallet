// Settings resolution and validation (Task 015 frozen configuration surface).
//
// Runtime settings live in the `settings` store, editable in Settings →
// Services. Defaults are applied at the state boundary where `location.origin`
// is known (reads never invent defaults inside the repository):
//   gatewayBaseUrl = `${location.origin}/__gateway/`
//   guardianBaseUrl = `${location.origin}/__guardian/`
//   gatewayToken = '' / guardianToken = ''
//   protectionDepth = 1 (integer 1..=100; 0 is rejected by vault-core and must
//     be rejected earlier, at this boundary)
//   autoLockMs = 300000 (integer 60000..=3600000)
//
// Both base URLs identical is a configuration error surfaced in Settings →
// Services before any request is issued.

import { settingsRepo, type SettingKey } from '../db/settingsRepo';
import type { AppSettings } from '../db/types';
import { validateBaseUrl } from '../api/urls';
import { normalizeBaseUrl } from '../api/fetcher';
import type { TestNetwork } from '../network';

export const PROTECTION_DEPTH_MIN = 1;
export const PROTECTION_DEPTH_MAX = 100;
export const AUTOLOCK_MS_MIN = 60_000;
export const AUTOLOCK_MS_MAX = 3_600_000;
/** Task 016 "Defaults for new savings" bounds. */
export const DEFAULT_AMOUNT_MIN = 1;
export const DEFAULT_DELAY_MIN = 1;
export const DEFAULT_DELAY_MAX = 65_535;
export const DEFAULT_PROTECTED_AMOUNT_SAT = 250_000;

export function defaultBaseUrl(kind: 'gateway' | 'guardian'): string {
  return `${window.location.origin}/${kind === 'gateway' ? '__gateway' : '__guardian'}/`;
}

/** The demonstration delay default: 3 blocks per stage on Regtest, 6 on
 * Signet (DESIGN.md §9; the frozen defaults table). */
export function defaultDelayBlocks(network: TestNetwork | undefined): number {
  return network === 'signet' ? 6 : 3;
}

export function defaultSettings(network?: TestNetwork): AppSettings {
  return {
    gatewayBaseUrl: defaultBaseUrl('gateway'),
    gatewayToken: '',
    guardianBaseUrl: defaultBaseUrl('guardian'),
    guardianToken: '',
    protectionDepth: 1,
    autoLockMs: 300_000,
    defaultProtectedAmountSat: DEFAULT_PROTECTED_AMOUNT_SAT,
    defaultCooling1DelayBlocks: defaultDelayBlocks(network),
    defaultCooling2DelayBlocks: defaultDelayBlocks(network),
    defaultSafetySource: 'guardian_allocation',
    defaultSafetyExternalAddress: null,
  };
}

function parseProtected(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  return Number.isInteger(n) && n >= PROTECTION_DEPTH_MIN && n <= PROTECTION_DEPTH_MAX
    ? n
    : 1;
}

function parseAutoLock(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  return Number.isInteger(n) && n >= AUTOLOCK_MS_MIN && n <= AUTOLOCK_MS_MAX ? n : 300_000;
}

function parseDefaultAmount(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  return Number.isSafeInteger(n) && n >= DEFAULT_AMOUNT_MIN ? n : DEFAULT_PROTECTED_AMOUNT_SAT;
}

function parseDefaultDelay(raw: unknown, network: TestNetwork | undefined): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  return Number.isInteger(n) && n >= DEFAULT_DELAY_MIN && n <= DEFAULT_DELAY_MAX
    ? n
    : defaultDelayBlocks(network);
}

function parseSafetySource(raw: unknown): 'guardian_allocation' | 'wallet_derived' | 'external' {
  if (raw === 'wallet_derived') return 'wallet_derived';
  if (raw === 'external') return 'external';
  return 'guardian_allocation';
}

/** Task 023: the stored external address string, or null when absent/empty.
 * The string is the only thing that can be preserved for display (an
 * external destination is not recomputable from a local key); its script is
 * re-resolved and re-validated at vault-creation time, never here. */
function parseSafetyExternalAddress(raw: unknown): string | null {
  return typeof raw === 'string' && raw.trim().length > 0 ? raw : null;
}

function parseBaseUrl(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string' || raw.length === 0) return fallback;
  try {
    return normalizeBaseUrl(raw);
  } catch {
    return fallback;
  }
}

/** Load settings from the store, applying the frozen defaults (the delay
 * defaults depend on the active network). */
export async function loadSettings(network?: TestNetwork): Promise<AppSettings> {
  const stored = await settingsRepo.getAll();
  return {
    gatewayBaseUrl: parseBaseUrl(stored.gatewayBaseUrl, defaultBaseUrl('gateway')),
    gatewayToken: typeof stored.gatewayToken === 'string' ? stored.gatewayToken : '',
    guardianBaseUrl: parseBaseUrl(stored.guardianBaseUrl, defaultBaseUrl('guardian')),
    guardianToken: typeof stored.guardianToken === 'string' ? stored.guardianToken : '',
    protectionDepth: parseProtected(stored.protectionDepth),
    autoLockMs: parseAutoLock(stored.autoLockMs),
    defaultProtectedAmountSat: parseDefaultAmount(stored.defaultProtectedAmountSat),
    defaultCooling1DelayBlocks: parseDefaultDelay(stored.defaultCooling1DelayBlocks, network),
    defaultCooling2DelayBlocks: parseDefaultDelay(stored.defaultCooling2DelayBlocks, network),
    defaultSafetySource: parseSafetySource(stored.defaultSafetySource),
    defaultSafetyExternalAddress: parseSafetyExternalAddress(stored.defaultSafetyExternalAddress),
  };
}

export interface SettingsValidation {
  ok: boolean;
  errors: Record<string, string>;
}

/**
 * Validate proposed settings. Returns per-key errors; the caller refuses to
 * save when `ok` is false. Both base URLs identical is refused BEFORE any
 * request is issued.
 */
export function validateSettings(s: AppSettings): SettingsValidation {
  const errors: Record<string, string> = {};
  const gw = validateBaseUrl(s.gatewayBaseUrl);
  if (gw) errors.gatewayBaseUrl = gw;
  const gu = validateBaseUrl(s.guardianBaseUrl);
  if (gu) errors.guardianBaseUrl = gu;
  if (!gw && !gu && normalizeBaseUrl(s.gatewayBaseUrl) === normalizeBaseUrl(s.guardianBaseUrl)) {
    errors.guardianBaseUrl = 'must differ from the chain service URL';
  }
  if (
    !Number.isInteger(s.protectionDepth) ||
    s.protectionDepth < PROTECTION_DEPTH_MIN ||
    s.protectionDepth > PROTECTION_DEPTH_MAX
  ) {
    errors.protectionDepth = `must be an integer in ${PROTECTION_DEPTH_MIN}..=${PROTECTION_DEPTH_MAX}`;
  }
  if (
    !Number.isInteger(s.autoLockMs) ||
    s.autoLockMs < AUTOLOCK_MS_MIN ||
    s.autoLockMs > AUTOLOCK_MS_MAX
  ) {
    errors.autoLockMs = `must be an integer in ${AUTOLOCK_MS_MIN}..=${AUTOLOCK_MS_MAX}`;
  }
  // Task 016 "Defaults for new savings" group. Viability is the compiler's
  // answer, never computed here — the amount is only bounded as a safe
  // integer >= 1.
  if (!Number.isSafeInteger(s.defaultProtectedAmountSat) || s.defaultProtectedAmountSat < DEFAULT_AMOUNT_MIN) {
    errors.defaultProtectedAmountSat = `must be a safe integer >= ${DEFAULT_AMOUNT_MIN}`;
  }
  if (
    !Number.isInteger(s.defaultCooling1DelayBlocks) ||
    s.defaultCooling1DelayBlocks < DEFAULT_DELAY_MIN ||
    s.defaultCooling1DelayBlocks > DEFAULT_DELAY_MAX
  ) {
    errors.defaultCooling1DelayBlocks = `must be an integer in ${DEFAULT_DELAY_MIN}..=${DEFAULT_DELAY_MAX}`;
  }
  if (
    !Number.isInteger(s.defaultCooling2DelayBlocks) ||
    s.defaultCooling2DelayBlocks < DEFAULT_DELAY_MIN ||
    s.defaultCooling2DelayBlocks > DEFAULT_DELAY_MAX
  ) {
    errors.defaultCooling2DelayBlocks = `must be an integer in ${DEFAULT_DELAY_MIN}..=${DEFAULT_DELAY_MAX}`;
  }
  if (
    s.defaultSafetySource !== 'guardian_allocation' &&
    s.defaultSafetySource !== 'wallet_derived' &&
    s.defaultSafetySource !== 'external'
  ) {
    errors.defaultSafetySource = 'must be one of guardian_allocation, wallet_derived, external';
  }
  // Task 023: an external default must carry a non-empty address string at
  // this boundary (deep address validity/network-consistency is enforced LIVE
  // in Settings via the `address_to_script_pubkey` WASM binding before save,
  // and re-validated against the current active network at vault-creation
  // time), so an unresolvable external destination is never silently
  // persisted as a default.
  if (
    s.defaultSafetySource === 'external' &&
    (typeof s.defaultSafetyExternalAddress !== 'string' || s.defaultSafetyExternalAddress.trim().length === 0)
  ) {
    errors.defaultSafetyExternalAddress = 'an external safety destination address is required';
  }
  return { ok: Object.keys(errors).length === 0, errors };
}

/** Persist settings (assumes the caller validated). */
export async function saveSettings(s: AppSettings): Promise<void> {
  const entries: Array<{ key: SettingKey; value: unknown }> = [
    { key: 'gatewayBaseUrl', value: normalizeBaseUrl(s.gatewayBaseUrl) },
    { key: 'gatewayToken', value: s.gatewayToken },
    { key: 'guardianBaseUrl', value: normalizeBaseUrl(s.guardianBaseUrl) },
    { key: 'guardianToken', value: s.guardianToken },
    { key: 'protectionDepth', value: s.protectionDepth },
    { key: 'autoLockMs', value: s.autoLockMs },
    { key: 'defaultProtectedAmountSat', value: s.defaultProtectedAmountSat },
    { key: 'defaultCooling1DelayBlocks', value: s.defaultCooling1DelayBlocks },
    { key: 'defaultCooling2DelayBlocks', value: s.defaultCooling2DelayBlocks },
    { key: 'defaultSafetySource', value: s.defaultSafetySource },
    { key: 'defaultSafetyExternalAddress', value: s.defaultSafetyExternalAddress },
  ];
  await settingsRepo.setMany(entries);
}
