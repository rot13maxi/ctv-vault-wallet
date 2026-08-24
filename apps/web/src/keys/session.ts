// The key session — the single chokepoint for decrypted secret material
// (Task 015 frozen key-session and secret-hygiene contract).
//
// `apps/web/src/keys/session.ts` is the ONLY file in `apps/web/src` that may
// hold decrypted secret material. The plaintext is held as a `Uint8Array`,
// never as a string; the mnemonic string is materialized ONLY inside
// `withUnlockedMnemonic`. No other function returns, exposes, logs, or stores
// the mnemonic, and the only permitted callback bodies are
// `wasmPort.deriveKeys` and `wasmPort.seedMatch` calls (enforced by a
// source-level gate).
//
// Honest limitation (required in the report and here): JavaScript strings are
// immutable and garbage-collected — the mnemonic string created inside
// `withUnlockedMnemonic` cannot be zeroed, may be copied by the engine, and
// may survive in the heap arbitrarily long. `wasm-bindgen` copies it into WASM
// linear memory, which `vault-wasm` does not scrub. The derived `CryptoKey` is
// non-extractable, which is a genuine improvement over holding raw key bytes,
// but the plaintext path is WEAKER than Task 011's native best-effort
// `write_volatile` + `compiler_fence` discipline. This is not a security
// guarantee and must not be described as one.
//
// Module hygiene: no networking import, no repository other than
// `envelopeRepo`, no React import, no console logging.

import { envelopeRepo } from '../db/envelopeRepo';
import { decryptEnvelope, decodePlaintext, encryptEnvelope, BadPassword, EnvelopeCorrupt } from './envelope';
import type { SeedEnvelopeRow } from '../db/types';
import type { TestNetwork } from '../network';
import { wasmPort, type WasmPort } from '../wasm/port';
import type { DeriveKeysAtResult, SeedMatchResult } from '../wasm/types';

export class WalletLocked extends Error {
  constructor() {
    super('The wallet is locked');
    this.name = 'WalletLocked';
  }
}
export class FingerprintMismatch extends Error {
  constructor() {
    super('The envelope does not belong to this wallet fingerprint');
    this.name = 'FingerprintMismatch';
  }
}

interface SessionState {
  /** The decrypted 512-byte plaintext buffer. Zero-filled on lock. */
  plaintext: Uint8Array;
  masterFingerprint: string;
  envelope: SeedEnvelopeRow;
  unlockedAtUnixMs: number;
}

let session: SessionState | null = null;
let autoLockTimer: ReturnType<typeof setTimeout> | null = null;
let lockHandler: (() => void) | null = null;
let autoLockMs = 300_000;

/** Register a callback fired on auto-lock (the router redirects to /unlock). */
export function onLock(cb: () => void): void {
  lockHandler = cb;
}

export function isUnlocked(): boolean {
  return session !== null;
}

export function getMasterFingerprint(): string | null {
  return session?.masterFingerprint ?? null;
}

export function getUnlockedAtUnixMs(): number | null {
  return session?.unlockedAtUnixMs ?? null;
}

function clearTimer(): void {
  if (autoLockTimer !== null) {
    clearTimeout(autoLockTimer);
    autoLockTimer = null;
  }
}

function scheduleAutoLock(): void {
  clearTimer();
  autoLockTimer = setTimeout(() => {
    autoLockTimer = null;
    lock();
  }, autoLockMs);
}

/** Set/update the auto-lock window and re-arm it. */
export function setAutoLockMs(ms: number): void {
  autoLockMs = ms;
  if (session) scheduleAutoLock();
}

/**
 * Reset the inactivity timer. Called on `pointerdown`, `keydown`, and in-app
 * navigation (the state layer wires the events).
 */
export function resetActivity(): void {
  if (session) scheduleAutoLock();
}

/**
 * Unlock with the envelope password. Reads the stored envelope, decrypts it
 * (GCM + decode rules 1-5), re-derives the master fingerprint through
 * `wasmPort.deriveKeys` and compares it to the stored fingerprint (decode rule
 * 6), then establishes the session.
 *
 * On success: `failedUnlockAttempts` resets to 0. On failure:
 * `failedUnlockAttempts` increments and `lastFailedUnlockAtUnixMs` is set;
 * the error is rethrown for the caller to surface.
 */
export async function unlock(
  password: string,
  port: WasmPort = wasmPort,
): Promise<{ masterFingerprint: string; unlockedAtUnixMs: number }> {
  const row = await envelopeRepo.get();
  if (!row) throw new EnvelopeCorrupt('no envelope');
  const { mnemonic, passphrase, plaintext } = await decryptEnvelope(row, password);

  // Decode rule 6: the mnemonic must re-derive the stored fingerprint.
  const derived = await port.deriveKeys(mnemonic, passphrase);
  if (derived.ok !== true || derived.masterFingerprint !== row.masterFingerprint) {
    throw new FingerprintMismatch();
  }

  // Reset the failure counter on success (single transaction).
  if (row.failedUnlockAttempts !== 0 || row.lastFailedUnlockAtUnixMs !== null) {
    const updated: SeedEnvelopeRow = {
      ...row,
      failedUnlockAttempts: 0,
      lastFailedUnlockAtUnixMs: null,
      updatedAtUnixMs: Date.now(),
    };
    await envelopeRepo.replace(updated);
  }

  session = {
    plaintext,
    masterFingerprint: row.masterFingerprint,
    envelope: row,
    unlockedAtUnixMs: Date.now(),
  };
  scheduleAutoLock();
  return { masterFingerprint: row.masterFingerprint, unlockedAtUnixMs: session.unlockedAtUnixMs };
}

/**
 * Import a wallet: validate the mnemonic through `wasmPort.deriveKeys` (the
 * ONLY permitted caller of the secret-consuming bindings), encrypt and store
 * the envelope, and establish the session immediately (import unlocks).
 */
export async function importWallet(input: {
  mnemonic: string;
  passphrase?: string;
  password: string;
  network: TestNetwork;
  port?: WasmPort;
}): Promise<{ masterFingerprint: string }> {
  const port = input.port ?? wasmPort;
  const passphrase = input.passphrase ?? '';
  const derived = await port.deriveKeys(input.mnemonic, passphrase);
  if (derived.ok !== true) {
    throw new Error('invalid mnemonic');
  }
  const row = await encryptEnvelope({
    mnemonic: input.mnemonic,
    passphrase,
    password: input.password,
    network: input.network,
    masterFingerprint: derived.masterFingerprint,
    nowUnixMs: Date.now(),
  });
  await envelopeRepo.replace(row);
  const { plaintext } = await decryptEnvelope(row, input.password);
  session = {
    plaintext,
    masterFingerprint: derived.masterFingerprint,
    envelope: row,
    unlockedAtUnixMs: Date.now(),
  };
  scheduleAutoLock();
  return { masterFingerprint: derived.masterFingerprint };
}

/** A failed unlock attempt: increments the counter (the caller rethrows). */
export async function recordFailedUnlock(): Promise<number> {
  const row = await envelopeRepo.get();
  if (!row) return 0;
  const now = Date.now();
  const updated: SeedEnvelopeRow = {
    ...row,
    failedUnlockAttempts: row.failedUnlockAttempts + 1,
    lastFailedUnlockAtUnixMs: now,
    updatedAtUnixMs: now,
  };
  await envelopeRepo.replace(updated);
  return updated.failedUnlockAttempts;
}

export async function getFailedUnlockAttempts(): Promise<number> {
  const row = await envelopeRepo.get();
  return row?.failedUnlockAttempts ?? 0;
}

/**
 * The single chokepoint: the ONLY way to obtain the mnemonic. The callback's
 * return type cannot be `string` (the type-level constraint below makes a
 * `string`-returning callback assign `never`). `T` must be a structured,
 * non-secret result.
 */
export async function withUnlockedMnemonic<T>(
  fn: (mnemonic: string, passphrase: string) => Promise<T>,
): Promise<T extends string ? never : T> {
  if (!session) throw new WalletLocked();
  const { mnemonic, passphrase } = decodePlaintext(session.plaintext);
  return (await fn(mnemonic, passphrase)) as T extends string ? never : T;
}

/**
 * Derive public keys at caller-chosen `(account, role, index)` triples for
 * vault creation (Task 016). This is the ONLY caller of `wasmPort.deriveKeysAt`
 * in the app (source-level gate), and the ONLY place the derivation may run is
 * inside `withUnlockedMnemonic`, so the mnemonic/passphrase cross inward only
 * and the request's secret direction rule is unchanged. A locked session
 * throws `WalletLocked` before any derivation. Named so that no module outside
 * `src/keys/` needs to reference the `deriveKeysAt` token at all.
 */
export async function deriveWalletKeys(requestJson: string): Promise<DeriveKeysAtResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.deriveKeysAt(mnemonic, passphrase, requestJson),
  );
}

/**
 * Seed-match a manifest document against the unlocked session (Task 016
 * promotion step 6). Like `deriveKeysAt`, the secret-consuming
 * `wasmPort.seedMatch` is callable ONLY from `src/keys/session.ts` and only
 * inside `withUnlockedMnemonic`; this is the promotion path's single accessor.
 */
export async function seedMatchManifest(manifestJson: string): Promise<SeedMatchResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.seedMatch(manifestJson, mnemonic, passphrase),
  );
}

/**
 * Sign one of the six phone-owned transitions at caller-chosen coordinates
 * (Task 017). The secret-consuming `wasmPort.signTransitionAt` is callable
 * ONLY from `src/keys/session.ts` and only inside `withUnlockedMnemonic`;
 * this is the withdraw/advance/cancel path's single accessor.
 */
export async function signTransition(
  manifestJson: string,
  requestJson: string,
): Promise<import('../wasm/types').SignTransitionResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.signTransitionAt(manifestJson, mnemonic, passphrase, requestJson),
  );
}

/**
 * Plan (and optionally sign) the P2A CPFP child (Task 017). The
 * secret-consuming `wasmPort.planAndSignP2aChildAt` is callable ONLY from
 * `src/keys/session.ts` and only inside `withUnlockedMnemonic`; this is the
 * fee-reserve precheck and the broadcast path's single accessor.
 */
export async function planAndSignP2aChild(
  manifestJson: string,
  requestJson: string,
): Promise<import('../wasm/types').P2aChildResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.planAndSignP2aChildAt(manifestJson, mnemonic, passphrase, requestJson),
  );
}

/**
 * Sign the ingress deposit sweep (Task 020). The secret-consuming
 * `wasmPort.signDepositSweep` is callable ONLY from `src/keys/session.ts` and
 * only inside `withUnlockedMnemonic`; this is the deposit-sweep path's single
 * accessor.
 */
export async function signDepositSweep(
  requestJson: string,
): Promise<import('../wasm/types').SignDepositSweepResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.signDepositSweep(mnemonic, passphrase, requestJson),
  );
}

/**
 * Plan (and optionally sign) the ordinary send (Task 025). The
 * secret-consuming `wasmPort.planAndSignSpend` is callable ONLY from
 * `src/keys/session.ts` and only inside `withUnlockedMnemonic`; this is the
 * Send flow's single accessor (fee previews use `planOnly: true`; the
 * broadcast path signs).
 */
export async function planAndSignSpend(
  requestJson: string,
): Promise<import('../wasm/types').PlanAndSignSpendResult> {
  return withUnlockedMnemonic((mnemonic, passphrase) =>
    wasmPort.planAndSignSpend(mnemonic, passphrase, requestJson),
  );
}

/**
 * Lock: zero-fills the retained `Uint8Array` with a loop, drops the
 * reference, and clears derived state. Fires the lock handler (the router
 * clears the route and redirects to /unlock).
 */
export function lock(): void {
  clearTimer();
  if (session) {
    const buf = session.plaintext;
    for (let i = 0; i < buf.length; i++) buf[i] = 0;
    session = null;
  }
  if (lockHandler) lockHandler();
}

export { BadPassword };
