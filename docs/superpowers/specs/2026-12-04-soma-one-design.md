# Soma One in Cléon: the cross-app bundle, aligned with Cléon Pro

Date: 2026-12-04. Card: OP-2. Status: written by an agent under the founder's delegation
("decide the most prudent and reversible option"); every open choice is a `Ruling:` line below.

## 0. Where this comes from

- The Soma One design was written on 2026-11-25 during the home redesign round and is committed
  in Soma_Backend: `Soma_Backend/docs/superpowers/specs/2026-11-25-soma-one-subscriptions-design.md`
  (commit 19cd654 on Soma_Backend main). The board said "spec not committed": it was committed
  there, not in this repo. Owner choices recorded in it: "Soma One + one subscription per app",
  shared through "a server + the Apple ID" (Sign in with Apple, `appAccountToken`, App Store
  Server Notifications v2, a Go service in Soma_Backend).
- Since then Cléon Pro, Famille and Business were designed and built (OP-34,
  `2026-12-03-cleon-pro-design.md`, merged into local main), and Business billing through Stripe
  was coded on `feat/cleon-business-stripe` (`2026-12-04-cleon-business-stripe-design.md`).
  The 2026-11-25 spec predates both: its OnePass product ids (`onepass.plus.*`), prices and paid
  feature list are superseded by Cléon Pro.

This document is the Cléon side of Soma One. It changes nothing Cléon Pro decided; it adds one
more source of plan, Soma One, and the server contract that source talks to.

## 1. What Soma One is, in Cléon

Soma One is one subscription that unlocks the paid tier of every Soma Labs app (Cléon, Soma
News, Soma Flight, Soma Health), bought in any of them, for one person, on every device.

In Cléon, Soma One grants the **Pro** tier. It never grants Famille or Business.

Ruling: Soma One maps to `PlanTier.pro` in Cléon - Famille unlocks six people and Business an
organisation, which a one-person bundle cannot promise - cost if wrong: one line in
`SomaOneProduct.tier` and the server's catalog, no data migration.

Everything Cléon Pro says about expiry still holds: a lapsed Soma One never locks the vault,
and the downgrade controller handles it like any Pro lapse.

## 2. Products

### In Cléon (subscription group "Cléon", same group as Pro and Famille)

| Product id | Type | Family Sharing |
|---|---|---|
| `me.somalabs.onepass.one.monthly` | auto-renewable, Soma One | off |
| `me.somalabs.onepass.one.annual` | auto-renewable, Soma One, 14-day trial | off |

Ids follow Cléon's naming (`me.somalabs.onepass` prefix, `annual` not `yearly`), not the
2026-11-25 table (`onepass.one.yearly`), which never reached App Store Connect.

Ruling: group levels, top to bottom: Famille, Soma One, Pro - Pro to Soma One is then an Apple
upgrade (immediate, prorated) as the 2026-11-25 spec wanted, and Soma One to Famille stays an
upgrade because Famille gives more inside Cléon - cost if wrong: levels can be reordered in App
Store Connect at any time.

Ruling: no lifetime Soma One - a lifetime bundle across four apps that keep growing is a debt
that cannot be undone, while adding one later is easy - cost if wrong: a later product.

Ruling: Family Sharing off for Soma One - Apple never lets Family Sharing be turned off once it
is on, and a shared transaction carries no `appAccountToken`, so the server could not tie it to
a person without more work - cost if wrong: turning it on later is one switch.

### In the other apps

Each app sells its own tier plus Soma One in its own group. Known ids today:

| App | Own tier | Soma One |
|---|---|---|
| Cléon | `me.somalabs.onepass.{pro,family}.{monthly,annual,lifetime}` | `me.somalabs.onepass.one.{monthly,annual}` |
| Soma News | `me.somalabs.news.pro.{weekly,monthly,annual,lifetime}` | `me.somalabs.news.one.{monthly,annual}` |
| Soma Flight | not built | `me.somalabs.flight.one.{monthly,annual}` |
| Soma Health | not built, bundle id to confirm | none until the bundle id is known |

Ruling: the server catalog only knows the ids above; an unknown product id is stored as an
event and grants nothing - granting on a guessed id is the one way this can give away access
for free - cost if wrong: one catalog line per app once its ids exist.

### Prices (proposal, to confirm; reference in US dollars like Cléon Pro)

| | Monthly | Annual |
|---|---|---|
| Cléon Pro (decided, OP-34) | 3.99 $ | 34.99 $ |
| Soma One | 9.99 $ | 89.99 $, 14-day trial |

Ruling: keep 9.99 $ and 89.99 $ from the 2026-11-25 proposal, moved from euros to the dollar
reference Cléon Pro uses - the founder later said 10 to 15 euros a month, which 9.99 $ meets at
today's rate - cost if wrong: a price change in App Store Connect before launch.

## 3. Architecture

```
 Cléon / News / Flight / Health                    Soma_Backend services/entitlements
 ─────────────────────────────                     ──────────────────────────────────
 Sign in with Apple ─ identity token + nonce ───▶  POST /v1/session
                    ◀── session token, app_account_token
 StoreKit purchase(appAccountToken) ─ JWS ──────▶  POST /v1/transactions
                    ◀── signed entitlements
 launch, foreground ────────────────────────────▶  GET  /v1/entitlements
                    ◀── signed entitlements (Ed25519, valid_until)
 App Store ─ Server Notifications v2 ───────────▶  POST /v1/appstore/notifications/{app}
 Settings, delete ──────────────────────────────▶  DELETE /v1/account
```

### Server (Soma_Backend, new service `entitlements`)

As in the 2026-11-25 spec section 1, with these amendments (also written into that spec):

- Every Apple signature is verified up to Apple Root CA G3 (x5c chain, ES256, Apple's marker
  extensions on the leaf and intermediate). The root is embedded; its SHA-256 fingerprint
  `63343abf...653e9179` is pinned in a test.
- The entitlements answer is signed with an Ed25519 key (`ENTITLEMENTS_SIGNING_KEY`). Apps embed
  the public key and verify before trusting or caching. Compact form:
  `base64url(payload JSON) "." base64url(signature)`.
- Session tokens are HS256 JWTs (30 days) carrying the user id and a `session_epoch`; deleting
  the account bumps the epoch, which revokes every session at once.
- Out-of-order notifications: a subscription row only moves forward on a newer `signedDate`.
- Access: `active` until `expires_at`; `grace` until the grace period end Apple sends;
  `billing_retry`, `expired`, `revoked` grant nothing.
- Identity token audience: a list (`ENTITLEMENTS_APPLE_AUDIENCES`), one bundle id per app.

Ruling: the service lives in Soma_Backend as the 2026-11-25 spec decided, not in Cléon's
`mailbox` Supabase project next to Stripe - Soma One serves four apps and Cléon's repo is the
public home of one of them; Business billing stays in `mailbox` and is not duplicated - cost if
wrong: the handlers are plain Go behind an interface store, portable to another host.

Ruling: no public route - Soma_Backend's rules reserve a new public door to the owner; the
service runs locally and is not added to Caddy - cost if wrong: none, one Caddy line later.

### Client (this repo)

- **VaultKit, pure and tested:** `SomaOneProduct` (the two Cléon ids), `SignedEntitlements`
  (Ed25519 verification with the embedded public key, expiry by `valid_until`), `SomaOneCache`
  (last verified answer in the App Group, honoured until `valid_until`), `SomaOneClient`
  (session, transactions, entitlements, delete; `URLSession` behind a protocol), and one more
  source in `Entitlement.resolve(storeTier:org:somaOne:storeBuild:)`.
- **App:** `SomaOneAccount` (Sign in with Apple through AuthenticationServices, nonce, Keychain
  for the session token), `CleonStore` passes the `appAccountToken` on purchase when signed in,
  forwards a verified transaction's JWS to the server, and counts Cléon's own Soma One products
  as Pro even with no server.
- Priority stays "the highest source wins": StoreKit (Pro, Famille, Soma One bought here),
  organisation (Business), Soma One bought in another app (server, Pro).

Ruling: everything that talks to the server stays off in shipping builds until the service is
deployed (`SomaOne.serverLive = false`, the same pattern as
`OrgStanding.businessBillingExists`) - a sign-in button that leads nowhere is worse than none -
cost if wrong: flip one constant after deploy.

Ruling: the Sign in with Apple entitlement is not added to the app's entitlements files yet -
signing fails until the capability exists on the App ID, which only the owner can enable -
cost if wrong: one line per entitlements file.

Ruling: the paywall does not sell Soma One yet; Cléon's own Soma One products are recognised
if owned (restore, TestFlight) so nothing breaks once they exist - selling a bundle whose other
apps cannot honour it would be misleading - cost if wrong: one list in the paywall.

### Zero knowledge

The Apple sign-in is for billing only. It is never linked to a vault, a mailbox account or an
organisation, and no vault data is ever sent. The server stores the Apple `sub`, never an email.

Ruling: Cléon asks Sign in with Apple for no scope (no name, no email) - billing needs neither
and Cléon's promise is to know nothing - cost if wrong: one scope later, at the next sign-in.

## 4. Double billing

Apple cannot see across apps. When the server says Soma One is active from another app and the
Cléon store also owns Pro, the Réglages card says Soma One already covers Pro and links to
Apple's subscription management. No automatic refund, no automatic cancel.

## 5. Errors and edge cases

- Server unreachable: the last verified answer until its `valid_until` (7 days), then Soma One
  from other apps counts as absent; Cléon's own StoreKit always counts.
- A tampered or expired answer: ignored, logged, never cached.
- Signed out, or account deleted: Soma One from other apps stops; Cléon's own purchases stay.
- Refund or revoke of Soma One: the server marks it `revoked` at once; Cléon falls back through
  the downgrade controller, nothing deleted.

## 6. Tests

- Server (Go): chain verification against a generated test root and the real G3 fingerprint,
  forged chains (wrong root, missing marker, expired leaf, `alg` mismatch); identity token
  (issuer, audience, expiry, nonce, unknown key); notification state machine per type and
  subtype; idempotence on `notification_uuid`; out-of-order `signedDate`; every route with a fake
  store; the Postgres store behind the `integration` build tag.
- Client (Swift): `SignedEntitlements` (valid, tampered, wrong key, expired), `SomaOneCache`,
  `Entitlement.resolve` with the new source, `SomaOneProduct` in `storeTier`, `SomaOneClient`
  against a stub transport.

## 7. Owner steps (cannot be automated)

1. Decide the prices and confirm the group levels and Family Sharing off.
2. App Store Connect: create `me.somalabs.onepass.one.monthly` and `.annual` in the Cléon group,
   and the matching products in News and Flight.
3. Enable Sign in with Apple on the four App IDs and group them under one primary App ID.
4. App Store Connect: set the App Store Server Notifications v2 URL of each app
   (production and sandbox) to `https://<host>/entitlements/v1/appstore/notifications/<app>`.
5. Approve the public route `/entitlements/v1/*` in Caddy, then deploy the service.
6. Generate the Ed25519 signing key and the session secret, store them as secrets; put the
   public key in `SomaOne.publicKey`.
7. Turn `SomaOne.serverLive` on and add the Sign in with Apple entitlement in the same release.

## 8. Implementation plan

Plans are not tracked in this repo (`.gitignore`), so the plan lives here.
`feat/soma-one`, plan `docs/superpowers/plans/2026-12-04-soma-one-entitlements.md` there.

Every task is test first (VaultKit XCTest, `swift test --filter`), red then green.

### Task 1: `SomaOneProduct`
- The two Cléon ids, tier `.pro`, annual has the trial; `CleonProduct.storeTier` and
  `ownedProduct` unchanged, a new `SomaOneProduct.storeTier(owned:now:)` merged in `CleonStore`.
- Add both products to `apple/Cleon.storekit` (group "Cléon", level between Famille and Pro).

### Task 2: `SignedEntitlements`
- Parse `b64url(payload).b64url(sig)`, verify Ed25519 with a given public key (CryptoKit
  `Curve25519.Signing`), decode `{user, one, apps, valid_until}`; reject tampered, wrong key,
  past `valid_until`; `grantsSomaOne(now:)`.

### Task 3: `SomaOneCache`
- Stores the compact token in the App Group defaults; read verifies again and drops it past
  `valid_until`; `clear()` on sign out.

### Task 4: `Entitlement.resolve(storeTier:org:somaOne:storeBuild:)`
- Soma One from the server lifts the tier to at least `.pro`; never above an existing higher
  tier; the old three-argument call keeps working.

### Task 5: `SomaOneClient`
- `HTTPTransport` protocol, stub in tests. `startSession(identityToken:nonce:)`,
  `postTransaction(jws:)`, `entitlements()`, `deleteAccount()`; every answer verified with
  `SignedEntitlements` before it is returned; 401 clears the session.
- `SomaOne` constants: `serverLive = false`, base URL, public key.

### Task 6: App wiring
- `SomaOneAccount` (AuthenticationServices sign-in, nonce, Keychain session), compiled but not
  shown while `serverLive` is false.
- `CleonStore`: Soma One products loaded and counted as Pro; `appAccountToken` on purchase when
  signed in; verified transaction JWS forwarded to the server when live.
- `AppModel.entitlement` passes the Soma One source.
- Verify: VaultKit tests for the Billing suites, and an iOS simulator build of the app.
