# Screenshot tour

A guided walkthrough of the app (branded "Latch" in its UI), captured with
Playwright driving real Chromium at the project's mobile viewport (390×844)
against a real Inquisition Regtest node, a real `node-gateway`, and a real
`guardian` — no mocked screens, no static renders. The wallet shown here was
actually driven through onboarding, vault creation, direct funding, guardian
protection, a partial withdrawal, an ingress deposit that got bucketized, and
a recovery-kit export, all on-chain. Follow it top to bottom for a feel for
the whole product.

**Onboarding and the empty wallet**

![Import your wallet](../screenshots/01-import-wallet.png)

A fresh install has no wallet yet. You can import an existing recovery phrase,
restore from a recovery kit, or **create a brand-new wallet** (Task 024): the
app generates a fresh 24-word BIP-39 mnemonic in-app from the browser's Web
Crypto CSPRNG (the one new `vault-wasm` binding, `generate_mnemonic`), shows it
once with a write-it-down confirmation step, and flows into the same
password/envelope creation every entry path uses. The phrase is encrypted in
the browser behind the password entered here.

![Home](../screenshots/02-home.png)

Home once unlocked: one total balance, four primary actions (Receive, Send,
Savings, Learn — Send and Learn's shortcut are stubs in this build), and
account cards for Spending and Protected savings.

![Savings, empty](../screenshots/03-savings-empty.png)

The Savings tab before any vault exists — the entry point for both ways to
protect funds: creating a vault directly, or receiving to a savings address.

**Creating and funding a vault**

![Create a vault](../screenshots/04-create-vault.png)

The one-screen vault-creation form: amount, the two cooling-stage delays,
who can cancel (this phone and the guardian, shown with its live service
identity), the safety destination, and the list of everything the plan fixes
forever once confirmed.

![Vault being funded](../screenshots/05-vault-pending-unfunded.png)

A new vault waits at its Protected address. The Regtest demo controls (fund
from the faucet, mine a block) stand in for an external payment arriving.

![Vault securing](../screenshots/06-vault-securing.png)

The instant a funding payment is detected in the mempool, the draft promotes
to a real vault at `securing_mempool` — zero confirmations, not yet Protected.

![Vault protected](../screenshots/07-vault-protected.png)

One confirmation later (this wallet's `protectionDepth` default), the vault
reaches `protected`. Withdraw is now the primary action.

**Withdrawing, partway through the cooling-off ladder**

![Withdraw form](../screenshots/08-withdraw-form.png)

Starting a withdrawal: the full amount entering the pipeline, the expected
final spending amount, the fee-boost cost (paid from a separate fee reserve,
never from protected value), and the three-stage plan this vault commits to.

![Vault cooling, stage 1](../screenshots/09-vault-cooling1.png)

Withdrawal underway: the vault sits in `cooling_locked` with a live block
countdown, the real broadcast transaction recorded below (parent, child,
package fees), and both cancel authorities (phone and guardian) available.

![Review cancellation](../screenshots/10-cancel-review.png)

The dedicated cancel-review screen, reachable any time a withdrawal is
cooling. Two independent, structurally separate cancellation paths: a
phone-broadcast packaged transaction, or asking the guardian to cancel on its
own — neither is multisig, either alone is enough.

![Vault cooling, stage 2](../screenshots/11-vault-cooling2.png)

The withdrawal advanced one stage further — this is "partway through the
ladder": stage 1 matured, "Continue withdrawal" was broadcast, and the
transaction record now shows two real transitions (`begin` and
`advance-cooling1`) rather than one.

**Receiving to Savings — an ingress deposit that gets bucketized**

![Receive to Savings, start](../screenshots/12-deposit-start.png)

The alternative way to fund Savings: a standing deposit address that
auto-splits whatever arrives into protected buckets, rather than a single
fixed-amount vault.

![Deposit address, waiting](../screenshots/13-deposit-address-waiting.png)

A live deposit session: the compact status card makes the responsibility
explicit (**Your action**) and keeps the temporary ingress-address warning,
copy affordance, durability notice, and collapsed demo controls together.

![Deposit bucketized](../screenshots/14-deposit-bucketized.png)

Two payments arrived and were aggregated into one sweep. The compact card says
what is happening and whether anything is required; the full real plan,
transaction, and scripts remain available under **Technical details** rather
than lengthening the default screen.

![A bucket vault, protected](../screenshots/15-deposit-protected.png)

Once every bucket confirms, the deposit session closes — its buckets become
ordinary protected vaults ("Bucket 0" through "Bucket 3"), displayed in
Savings and indistinguishable from directly-created vaults from this point on.

![Savings, populated](../screenshots/16-savings-populated.png)

The Savings list after all of the above: the original directly-funded vault
mid-withdrawal (`cooling_locked`) alongside the four bucket vaults from the
deposit, all Protected.

**Activity, Learn, and Settings**

![Activity](../screenshots/17-activity.png)

The read-only activity log — every chain event and wallet action, each
correlatable to a service log line by its request ID.

![Learn](../screenshots/18-learn.png)

The in-app explainer for how the vault's cooling-off mechanism works.

![Settings](../screenshots/19-settings.png)

Network selection (Regtest/Signet), defaults for new vaults, the fee-reserve
summary, and links to the sub-screens below.

![Settings — service endpoints](../screenshots/20-settings-services.png)

The gateway and guardian base URLs and tokens this device talks to.

![Settings — diagnostics](../screenshots/21-settings-diagnostics.png)

Diagnostics and manifest import, for inspecting or recovering a single
vault's plan directly.

![Settings — Regtest demo controls](../screenshots/22-settings-demo.png)

A global mine/fund panel for this test network, showing a real
`generatetoaddress`-backed response after mining 6 blocks.

![Recovery kit](../screenshots/23-settings-recovery.png)

Exporting a recovery kit: what it includes (and deliberately excludes — the
seed phrase), password protection, and the destructive reset-device flow
below it.

![Recovery kit exported](../screenshots/24-settings-recovery-exported.png)

A completed, password-protected export — the file just downloaded and the
"Last exported" timestamp updated.
