// Pure helpers for the create-new-wallet confirm step (Task 024).
//
// This is the ONLY logic extracted out of `Unlock.tsx` for the new flow, and
// only so it can be unit-tested deterministically. It is deliberately NOT a
// cryptographic operation: the write-it-down proof compares user-retyped
// words against the already-generated, already-checksummed 24-word mnemonic
// string held in memory — plain string comparison, no binding of its own
// (frozen: the mnemonic and its checksum are produced ONLY inside the one new
// Rust binding).
//
// The 3 quizzed positions are drawn uniformly WITHOUT replacement from the
// full 24-word range. The randomness used here is the platform CSPRNG
// (`crypto.getRandomValues`) — never `Math.random()` — matching the project's
// rule that the new code has no non-cryptographic randomness source. (These
// positions are not secret material; they are quiz slots. Using the CSPRNG
// keeps the "no Math.random anywhere in the new code" invariant literally
// true while remaining testable via an injected source.)

/** Draw `count` distinct positions from `[0, wordCount)` uniformly without
 * replacement (a partial Fisher–Yates shuffle — provably a uniform draw).
 * `randomInt` is injectable for deterministic tests and defaults to a
 * CSPRNG-backed uniform integer source (never `Math.random()`, and no
 * floating-point arithmetic anywhere — the project's frozen no-floating-point
 * rule). */
export function pickConfirmPositions(
  wordCount: number,
  count: number,
  randomInt: (n: number) => number = csprngIntBelow,
): number[] {
  if (!Number.isInteger(wordCount) || wordCount <= 0) {
    throw new Error(`wordCount must be a positive integer (got ${wordCount})`);
  }
  if (!Number.isInteger(count) || count < 0) {
    throw new Error(`count must be a non-negative integer (got ${count})`);
  }
  if (count > wordCount) {
    throw new Error(`cannot draw ${count} distinct positions from ${wordCount} words`);
  }
  const pool = Array.from({ length: wordCount }, (_, i) => i);
  const out: number[] = [];
  for (let i = 0; i < count; i++) {
    const j = i + randomInt(wordCount - i);
    [pool[i], pool[j]] = [pool[j], pool[i]];
    out.push(pool[i]);
  }
  return out;
}

/** A uniform integer in `[0, n)` from the platform CSPRNG via rejection
 * sampling over a single `Uint32` — no floating point, no modulo bias. */
function csprngIntBelow(n: number): number {
  const max = 0x1_0000_0000;
  const limit = max - (max % n);
  const buf = new Uint32Array(1);
  let v: number;
  do {
    crypto.getRandomValues(buf);
    v = buf[0];
  } while (v >= limit);
  return v % n;
}

/** Normalize a single user-typed word for the confirm comparison:
 * whitespace-trimmed and case-folded (the frozen comparison rule). */
export function normalizeWord(word: string): string {
  return word.trim().toLowerCase();
}

/** The frozen generic rejection for the confirm step. Deliberately carries NO
 * per-position detail — it must not hint which of the 3 positions was wrong
 * (process-of-elimination protection). */
export const CONFIRM_MISMATCH_MESSAGE =
  'One or more words don\u2019t match. Try again.';

/** Validate the user's 3 confirm answers against the generated mnemonic and
 * the quizzed positions. Returns the frozen generic message when any answer
 * differs (case-insensitive, trimmed) from the mnemonic word at that
 * position, or `null` when all three match. */
export function confirmMismatch(
  mnemonic: string,
  positions: number[],
  answers: string[],
): string | null {
  const words = mnemonic.trim().split(/\s+/);
  for (let i = 0; i < positions.length; i++) {
    if (normalizeWord(answers[i] ?? '') !== normalizeWord(words[positions[i]] ?? '')) {
      return CONFIRM_MISMATCH_MESSAGE;
    }
  }
  return null;
}

/** Normalize the generated mnemonic for display as a numbered list. The words
 * are already lowercase single-space separated by the binding; this only
 * trims surrounding whitespace so what the user writes down is byte-identical
 * to what step 4 later passes to `store.createWallet`. */
export function displayWords(mnemonic: string): string[] {
  return mnemonic.trim().split(/\s+/).filter(Boolean);
}
