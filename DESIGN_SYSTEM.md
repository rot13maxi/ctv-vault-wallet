# Latch design system

**Status:** locked for the prototype  
**Direction:** Field Notes  
**Applies to:** wallet PWA, guardian console, product illustrations, and demo materials

This document is the visual and interaction contract for Latch. Implementation may adapt layout to available space, but it must not invent new colors, component meanings, state language, or navigation patterns. The canonical rendered reference is `ui-design-system.html`; the broader flow reference is `ui-mocks.html`.

## 1. Design thesis

Latch is a field guide for money in motion. It should feel calm, legible, and physically grounded: paper-like surfaces, clipped tabs, fine rules, and cards with a small amount of depth. The interface explains a novel security model without looking like a developer console or pretending the prototype is a finished bank product.

Three principles govern every screen:

1. **Show the safety model, not the machinery.** Say what can happen, when, who can act, and where the money goes. Introduce CTV, CSV, P2A, scripts, and transaction identifiers only in the educational layer.
2. **Make time and authority visible.** A withdrawal always shows its current stage, blocks remaining, available cancellation authorities, and—on Signet only—an explicitly secondary estimated duration. A safety destination is always described as fixed for the bucket.
3. **Use calm evidence.** Confirmation, stale data, network, and prototype status are explicit. Friendly visuals must never soften a warning or imply guarantees the system does not provide.

## 2. Product language

### 2.1 Canonical labels

| Use | Meaning | Do not substitute |
| --- | --- | --- |
| **Spending** | Funds controlled by the phone and available now | Hot wallet, checking |
| **Protected savings** | Confirmed CTV vault buckets that have not begun withdrawal | Vault balance, cold storage |
| **Protecting** | A received payment is being swept and confirmed into protection | Securing, pending deposit |
| **Withdrawing** | Funds are moving through cooling stages | Unvaulting, withdrawal queue |
| **Cooling stage** | A delayed state between Protected savings and Spending | Timelock leg |
| **Cancel withdrawal** | An authorized move to the fixed safety destination | Panic in consumer UI, reverse |
| **Safety destination** | The fixed script receiving a cancellation | Guardian address, recovery key |
| **Guardian** | An optional independent monitor and cancel authority | Custodian, co-signer |
| **Fee boost** | CPFP using a P2A output | Anchor spend in primary UI |

“Savings” may be used in short navigation labels; account headings use “Protected savings.” “Protected” means time to react, not immunity from theft. Never say “guaranteed,” “unhackable,” “insured,” or “as secure as multisig.”

### 2.2 Numbers and time

- Display sats as grouped whole numbers: `1,250,000 sats`.
- Do not imply fiat value in this test-network prototype.
- A Signet delay may read `3 blocks remaining · about 30 min (estimate)`. Regtest reads `3 blocks remaining · use Demo controls to mine`. Blocks are always primary.
- If chain state is stale, hide or qualify every balance and deadline with “Last known.” Disable signing and broadcast until reconciliation finishes.
- Distinguish `Broadcast`, `In mempool`, `1 confirmation`, and `Protected`; none are interchangeable.

## 3. Foundations

### 3.1 Color tokens

All components consume semantic tokens. Raw values appear only in the token file.

```css
:root {
  --color-backdrop: #d9dfd1;
  --color-canvas: #f7f4e9;
  --color-paper: #f7f4e9;
  --color-surface: #fffdf6;
  --color-surface-muted: #eef0e7;
  --color-ink: #29322b;
  --color-ink-muted: #5f685f;
  --color-rule: #707a71;
  --color-rule-soft: #cbd0c7;

  --color-protected: #426b53;
  --color-protected-strong: #345541;
  --color-protected-soft: #dce8d6;
  --color-protected-ink: #294936;

  --color-waiting: #8a5a20;
  --color-waiting-soft: #efdcae;
  --color-waiting-ink: #6f4c14;
  --color-danger: #a64a3e;
  --color-danger-strong: #84362e;
  --color-danger-soft: #f7e1dd;
  --color-info: #315d78;
  --color-info-soft: #dfebf0;
  --color-info-ink: #274d63;
  --color-offline: #414841;

  --color-focus: #1d63d5;
  --color-on-strong: #fffdf6;
  --color-prototype: #f8ecad;
  --color-prototype-ink: #665719;
  --color-frame: #202620;
  --color-guardian: #132a36;
  --color-guardian-canvas: #f7fbfe;
  --color-guardian-muted: #c9dae3;
  --color-shadow-control: #b9c0b8;
  --color-shadow-card: #c4c9c1;
}
```

Semantic use is fixed:

- green: protected, complete, connected, or the primary constructive action;
- ochre: cooling, attention, confirmation pending, or an estimated deadline;
- red: suspicious activity, destructive cancellation confirmation, or failure;
- blue: neutral information and Signet identity;
- charcoal: offline or stale chain truth.

Never communicate status through color alone. Pair it with a label and, where space permits, an icon.

### 3.2 Typography

No remote fonts are required.

```css
--font-editorial: Georgia, "Times New Roman", serif;
--font-interface: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
--font-technical: ui-monospace, "SFMono-Regular", Consolas, monospace;
```

- Editorial: screen titles, balances, account amounts, and short teaching statements.
- Interface: controls, labels, status, body copy, forms, and timelines.
- Technical: addresses, txids, hashes, block heights, and copied diagnostics only.

| Token | Size / line height | Use |
| --- | --- | --- |
| `display` | 40 / 44 px | total balance or one decisive countdown |
| `title-1` | 30 / 34 px | screen title |
| `title-2` | 22 / 28 px | account amount or section statement |
| `body` | 16 / 24 px | primary reading text |
| `body-small` | 14 / 20 px | supporting text |
| `label` | 14 / 20 px, 750 | controls and row labels |
| `eyebrow` | 12 / 16 px, 800, 0.1em | short uppercase categories |
| `technical` | 12 / 18 px | exact identifiers |

Body copy never drops below 14 px and metadata never below 12 px in the implemented app. The smaller sizes in the exploration gallery are presentation scaling, not production sizes. Amounts and block heights use tabular numerals.

### 3.3 Space, shape, and depth

```css
--space-1: 4px;   --space-2: 8px;   --space-3: 12px;
--space-4: 16px;  --space-5: 20px;  --space-6: 24px;
--space-8: 32px;  --space-10: 40px; --space-12: 48px;

--radius-small: 7px;
--radius-control: 10px;
--radius-card: 13px;
--radius-sheet: 20px;
--radius-pill: 999px;

--shadow-control: 0 3px 0 var(--color-shadow-control);
--shadow-card: 0 3px 0 var(--color-shadow-card);
--shadow-sheet: 0 -10px 30px color-mix(in srgb, var(--color-ink) 14%, transparent);
--shadow-device: 0 28px 55px color-mix(in srgb, var(--color-ink) 18%, transparent);
```

Use one-pixel rules and short, opaque shadows to suggest stacked paper. `--color-rule-soft` and shadows may group passive surfaces, but interactive controls require a filled background or the stronger `--color-rule` boundary. Do not use glassmorphism, diffuse neon glows, decorative gradients, or deep luxury shadows. The asymmetric hero radius (`7px 20px 7px 7px`) is a signature motif and should not spread to ordinary cards.

## 4. Layout and navigation

- Design at a 390 px reference viewport and support 320–430 px without horizontal scrolling.
- Page gutters are 20 px; dense lists may use 16 px internally.
- Respect device safe areas. The bottom bar is never covered by a browser or system gesture area.
- Primary navigation is fixed: **Home · Savings · Activity · Learn**. “Vaults” is implementation language, not the user's mental model.
- Settings is a labeled top-bar action. **Learn** contains “How it works,” which is also deep-linked from Protected savings, vault detail, and onboarding.
- Regtest mining and attack simulation are demo controls, visually separated from wallet actions and absent on Signet.
- The guardian console has its own service identity and navigation. It must not resemble another phone-key screen.

Home presents one total, four primary actions, account cards for Spending and Protected savings, then any Protecting/Withdrawing state. Technical bucket counts are secondary.

## 5. Components

### 5.1 App chrome

**App bar.** Latch mark or back button, one editorial title, and the network badge. The persistent `PROTOTYPE` tab is visible on every wallet route. Regtest and Signet are named; mainnet is never offered.

**Network badge.** Includes a dot, network name, and health. Examples: `● REGTEST · 218`, `● SIGNET · synced`, `○ Offline`. A block height is never shown as current when stale.

**Bottom navigation.** Four equally sized 48 px minimum targets with icon and text: Home, Savings, Activity, Learn. The active item uses ink plus a protected-green marker; color is not the only cue.

### 5.2 Surfaces

**Balance hero.** Protected-green strong surface, white text, editorial amount, asymmetric corner. Only one per screen.

**Account card.** Label, editorial amount, short availability sentence, optional status tab, and chevron. Protected savings uses the green-soft surface and a clipped `PROTECTED` tab, but only after the required confirmation state. Spending remains neutral. “Saved” is not used as a state because it can be mistaken for a completed transfer.

**Inset panel.** Muted paper for explanatory or immutable facts. A fixed safety destination adds a lock icon and the explicit sentence “This destination was fixed when this bucket was created.”

**State card.** Waiting uses ochre, danger uses red, information uses blue, and offline uses charcoal. Each includes a plain-language heading and next action.

### 5.3 Actions and inputs

All targets are at least 44 × 44 px; primary buttons are 48 px tall.

- **Primary:** protected green; one per decision region.
- **Secondary:** paper surface, one-pixel rule, short physical shadow.
- **Danger:** red; only for the final cancellation broadcast or destructive local action. The button that opens cancellation review is secondary or attention-styled and reads “Review cancellation.”
- **Quiet:** text or icon action for low-risk navigation.
- **Action tile:** four-up Home shortcuts with icon, verb, and 60 px minimum height.

Button labels describe the result: “Start withdrawal,” “Cancel withdrawal,” “Copy address.” Avoid “Continue” when the next effect is material. A loading button retains its width and changes to a verb phrase such as “Broadcasting…”

Inputs always have visible labels. Validation appears beneath the field and is announced to assistive technology. Seed material is never placed in a normal text field after initial confirmation.

### 5.4 State and progress

**Status chip.** Icon + short label, never color alone: `✓ Protected`, `◷ 3 blocks`, `! Suspicious`, `○ Offline`.

**Cooling timeline.** A vertical timeline is canonical on detail screens; a compact horizontal version is allowed in cards. It shows Protected, every configured cooling stage, and Spending. Completed, current, and future steps have different shape treatment as well as color.

**Countdown.** `3 blocks remaining` is the heading. Signet may add `about 30 min if blocks continue at the recent pace`; Regtest instead says `use Demo controls to mine`. At maturity, the action changes only after chain reconciliation.

**Authority row.** Separately names `This phone` and `Guardian` with Available, Offline, or Not configured. Never collapse them into “2 signatures”; either authority can cancel independently in the default policy.

**Notice.** Information, attention, danger, and stale variants share one structure: icon, strong heading, concise consequence, optional action. Alerts do not disappear automatically if action is still required.

### 5.5 Overlays and feedback

Use a bottom sheet for amount selection and non-destructive confirmations. Use a full-screen decision for cancellation, seed/recovery disclosure, or switching a network/backend. Toasts confirm reversible outcomes only; broadcasts and security failures receive persistent status.

### 5.6 Canonical component inventory

Implementation uses these names and extends them through explicit variants rather than one-off markup:

| Family | Components |
| --- | --- |
| Chrome | `AppShell`, `TopBar`, `PrototypeBadge`, `NetworkBadge`, `BottomTabs`, `BackButton`, `SettingsButton` |
| Chain truth | `OfflineBanner`, `ReorgBanner`, `SyncStatus`, `ConfirmationProgress` |
| Money | `BalanceHero`, `AccountCard`, `BucketCard`, `AmountChoice`, `AddressCard`, `QrPanel` |
| Policy | `PolicySummary`, `SafetyDestinationCard`, `AuthorityCard`, `FeeReadiness`, `RecoveryKitStatus` |
| State | `StatusChip`, `Notice`, `SecurityStatusRow`, `ProtectionStamp`, `StageTimeline`, `BlockCountdown` |
| Decisions | `Button`, `ActionTile`, `Field`, `ConfirmationSheet`, `DangerConfirmation` |
| Education | `LearnLesson`, `LimitCallout`, `AttackWalkthrough` |
| Async | `EmptyState`, `LoadingState`, `ErrorState`, `StaleState`, `ReorgState` |

Functional icons use one consistent 20 or 24 px outline SVG family. Do not ship Unicode arrows, emoji, OS-dependent glyphs, or icon-only controls without accessible names. QR screens always include selectable address text plus Copy and Share alternatives.

## 6. Locked screen model

The prototype has these product screens and states:

1. Welcome and test-network disclosure.
2. Wallet creation/import and unlock.
3. Home with Spending, Protected savings, Protecting, and Withdrawing.
4. Receive chooser; Spending receive; Savings ingress receive.
5. Savings payment detection, sweep preparation, broadcast, confirmation, and protected result.
6. Vault policy setup: stages, phone cancellation, guardian, and safety destination.
7. Protected savings and bucket detail.
8. Withdrawal amount selection, review, signing, and broadcast.
9. Withdrawal timeline and advance action.
10. Phone cancellation review, immutable destination confirmation, broadcast, and result.
11. Guardian registration/status.
12. Separate guardian console with alert, validation evidence, and cancellation.
13. Attack/suspicious-withdrawal alert state.
14. Recovery-kit export, import, rescan, and watch-only result.
15. Offline/stale-chain state and backend recovery.
16. **How it works**, a consumer explainer replacing the Contract Inspector and living under Learn.

There is no Contract Inspector in the product information architecture. Exact manifests, hashes, scripts, raw transactions, and node results remain available through structured logs, copied diagnostics, test fixtures, and service APIs for developers; they do not occupy a wallet screen.

## 7. “How it works” content

The explainer uses one simple diagram and six short lessons:

1. **Receive, then protect.** A savings payment is temporarily phone-controlled. While Latch is open and synchronized—or when it reconnects—it sweeps the payment into an amount-specific vault bucket.
2. **A fixed plan.** CTV restricts each protected coin to transactions prepared when that bucket was created.
3. **Time to react.** A withdrawal passes through cooling stages measured in blocks before it reaches Spending.
4. **Either can cancel.** This phone or an optional guardian can independently cancel during the window.
5. **One safety destination.** A cancellation can only go to the destination fixed for that bucket; a cancel authority cannot redirect it.
6. **Flexible fees.** Separate confirmed fee funds and a small pay-to-anchor output let the wallet attach a fee boost without changing the protected plan.

The final callout is mandatory:

> This is not the same as multisig. A vault protects you only if the phone or guardian detects and cancels an unwanted withdrawal before its delay expires.

Technical terms are introduced after their plain-language consequence. The screen headline is **“Rules limit the path. Time gives you a chance to act.”** The screen includes “Walk through an attack demo” on Regtest and “Read BIP119” as an external educational link where appropriate.

## 8. Critical interaction rules

### Receiving to savings

- The address is explicitly a temporary ingress address.
- Say: “Payments are temporarily controlled by this phone. Latch protects them while open and synchronized, or the next time it reconnects.”
- Do not claim reliable background execution on mobile browsers.
- Always expose the current step and transaction evidence after detection.
- Do not include detected ingress in Protected savings until its vault sweep reaches the required confirmation state; use “Protecting” and “Still controlled by this phone key.”

### Withdrawing

- The amount picker snaps to available bucket combinations and explains why.
- The review separates the amount entering the pipeline, final Spending amount, and estimated fee-source cost.
- Show stage count, total minimum block delay, both cancel authorities, and safety destination before signing.
- The final hot destination was fixed at vault creation; do not imply it can be edited during withdrawal.
- Before starting, show whether both the phone and guardian have confirmed fee funds; block or strongly warn if no cancel authority can fund a fee child.

### Cancelling

- The action stays reachable throughout every cancellable state.
- Normal language is “Cancel withdrawal”; “panic transaction” is developer vocabulary only.
- Confirmation says where funds will go, whether this wallet controls that destination, and that the broadcast cannot be undone.
- A nuisance cancellation is described honestly: an authorized canceller may move funds to safety even when the withdrawal was legitimate.
- Safety destination, guardian key, delays, stage count, and phone-cancel authority are fixed per compiled bucket. Policy changes say “Default for new savings” and never imply retroactive coverage.

### Offline and conflicting observations

- Offline state adds a full-width charcoal ribbon above the app bar.
- Cached values become “Last known,” and deadlines become “Deadline unavailable.”
- Signing and broadcast are disabled until chain reconciliation.
- Conflicting or replaced transactions produce a persistent danger notice, not a toast.
- A chain reorganization produces “Chain history changed — rechecking withdrawal status,” visibly rolls back disconnected stages, and suspends advance actions until reconciliation.

## 9. Accessibility and motion

- Target WCAG 2.2 AA contrast for text and controls.
- Preserve 200% text zoom without hiding actions or causing horizontal scrolling.
- Provide visible focus rings using `--color-focus`; never remove outlines without replacement.
- Every icon-only button has an accessible name. Decorative glyphs are hidden from assistive technology.
- Use headings and landmarks in document order. Announce updated confirmations, blocks remaining, and broadcasts through polite live regions; urgent security alerts use assertive announcements.
- Respect `prefers-reduced-motion`. Motion may clarify a state change but never carries unique information.
- Do not continuously pulse routine status or use perpetual shimmer. A suspicious-withdrawal alert may pulse once, then remain static.

## 10. Implementation contract

The web implementation should begin with:

```text
apps/web/src/design/tokens.css
apps/web/src/design/global.css
apps/web/src/components/ui/
apps/web/src/components/wallet/
```

Token names and component states above are stable API. Components must be exercised in a dedicated Storybook-like route or specimen page at every viewport and state before use in feature screens. Feature code may compose components but may not introduce one-off colors, shadows, typefaces, or state terminology.

Visual review must cover at least 320, 390, and 430 px widths; light mode; 200% text zoom; keyboard navigation; reduced motion; offline and reorg states; suspicious withdrawal; long Signet identifiers; one, two, and three cooling stages; guardian absent/offline/available; and the largest supported sat amount. App screens scroll vertically; exploration-gallery transforms and `overflow: hidden` are never copied into production.
