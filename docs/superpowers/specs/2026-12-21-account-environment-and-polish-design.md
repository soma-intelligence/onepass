# Account environment, resume and polish (OP-58)

Date: 2026-12-21. Approved by the owner in chat the same day, with these choices: indigo glass icons
(direction C), a five minute grace when the Mac screen locks, and the full scope (Mac, iPhone,
extension, helper).

## 1. Goal

1. Wherever a sign-in shows on the desktop (browser, embedded browser, native app), Cléon offers the
   right account first: the personal Google account in a personal setting, the work one at work.
2. The vault stays open as long as is safe, and the person comes back to the page they left.
3. The interface follows one set of rules on every screen, with no known defect left.
4. The category and settings icons look adult and belong to one family.

Success: on a site never visited in a browser profile, the first suggestion is the account of the
vault and email domain that profile uses. On a password page that shows an address, the first
suggestion is that address. After a screen lock, the same page, filter and item come back.

## 2. Security rules (not negotiable)

- Every new signal changes the **order** of matches only. It never adds a candidate, never widens the
  origin match, and never raises the confidence that allows a fill or a submit without a click
  (`Candidate.affinity` and `confidence` keep their meaning).
- Nothing is filled without a click or a shortcut in the helper.
- An address read on a page or in a window leaves the page only as `SHA-256(salt || lowercase(trim))`
  with the session salt, as `typed_username_hash` does today. It is never logged and never stored.
- An address the page shows is the page's own claim. After a click on Cléon's button in that page it
  counts as typed (a page could always write it in its own identifier field). Without a click (the
  card that shows by itself, the popup's line, a chain that plans a page again) it goes in
  `shown_username_hash`, which only orders.
- The history stays on the device, sealed, and follows its existing switch, "clear", "forget site"
  and Travel Mode rules.
- A web address reported by an app that is not a known browser is trusted only after the person
  approved that app, pinned to its bundle id **and** signing team. An unsigned app is never approved.
- A saved web login is never offered to an app that was not approved.
- While the screen is locked, no secret is served to any client (extension, helper, CLI, MCP, SSH
  agent), even during the grace.

## 3. Choosing the account

Signals, strongest first. Constants live in `fill_plan/weights.rs`.

| Signal | Where | Weight | Effect |
|---|---|---|---|
| Address typed on the page, or shown by it at a click | `typed_username_hash` | `TYPED_USERNAME` 1000 | existing |
| Address shown by the page, no click | `shown_username_hash` | `SHOWN_USERNAME` 1000 | new, order only |
| Account picked within the hour on the site, in this profile | `JUST_PICKED` | 500 | changed, order only |
| Vault preferred for this profile (set by hand) | `client_info.preferred_vault` | `PREFERRED_VAULT` 250 | new, order only |
| Email domain announced by the page (`hd`) | `account_domain_hash` | `DOMAIN_HINT` 220 | new, order only |
| Last and frequent choices in this profile on this site | `learned::affinity` | up to 200 | existing |
| Environment of the profile | `environment` | `ENVIRONMENT_MAX` 60 | new, order only |

The usage memory of an item is shared by every profile and every device, so on its own it would let an
account picked in the personal profile lead in the work profile for an hour, over the vault set there
by hand. When the history keeps the choices of this device, it alone says what was just picked in this
profile (`score::settle_pick`); the usage memory only says that the account was used. With the history
off, the usage memory stays the only witness and the older behavior applies.

### 3.1 Environment (`fill_plan/environment.rs`)

`Environment::learn(events, client, now, traits)` reads the choices of **all** sites made in the same
browser profile. `traits(item_id)` gives `Traits { vault, account, domain }`: the vault id, the
lowercase username when it is an email address, and its domain. It returns the decayed share of each
account, domain and vault, with the same half-life and `n / (n + 1)` trust as `learned.rs`.
`Environment::bonus(&Traits)` adds up to 60: 30 for the account, 20 for the domain, 10 for the vault.
One choice is enough to lean, five are needed to get most of the weight. A client with no profile id
gets no environment. Pure and deterministic, with tests.

### 3.2 Where the order applies

`plan_fill`, `list_for_origin`, `list_for_app` and the first screen of the popup use one ranking
function, so the menu, the pill and the plan always agree on the first account.
`fill_for_app` records a choice in the history with the app's site key (`macapp://<bundle>`).

### 3.3 Protocol

- `client_info` gains `preferred_vault: Option<String>`.
- `PageContext` gains `account_domain_hash: Option<String>` and `shown_username_hash: Option<String>`.
- `BrowserKind` gains `DesktopApp` at the end (postcard order).
- `list_for_origin` and `list_for_app` gain `typed_username_hash: Option<String>`.
- The app states support with a capability in its status reply. A client sends the new fields only to
  an app that states it, because older apps refuse unknown fields.

### 3.4 Extension

`content/context.ts` finds the account shown on a password step, in this order: a typed username
field, a hidden or read-only username field, known markers (`data-email`, `data-identifier`,
`#profileIdentifier`, `#displayName`, `#identifierId`), URL parameters (`login_hint`, `Email`,
`username`, `email`), then exactly one visible email address close to the password field. Two
different addresses mean no hint. `hd` gives the domain hint. All pure functions with tests.

The popup shows the vault used first in this browser profile: "Auto" or a vault name. The choice is
kept in the profile's own `storage.local`.

### 3.5 Mac helper (OnePass Fill)

- Asks Electron and Chromium apps to expose their fields (`AXManualAccessibility`, then
  `AXEnhancedUserInterface` for Chromium only) when they come to the front.
- Offers the pill on an identifier step (email or username alone) and on a one-time code field, not
  only next to a password.
- Finds the profile of the window: Chromium window titles and profile button, Safari profile button.
  `FillKit/BrowserProfile.swift`, pure parsing with tests. The profile id sent is an opaque local hash.
  No profile found means the browser alone is the context.
- Sends `client_info` when the front context changes, and records picks.
- Reads the address shown next to the field through Accessibility and sends its hash.
- Embedded browser: when an app that is not a known browser shows a web area with an https address,
  the picker asks once: "This app shows accounts.google.com. Offer the accounts of every site it
  opens?". The answer holds for all the sites of the app, and the question says so. Yes stores bundle
  id and team id; the list can be edited in Settings. Until then the app gets its own logins only.
- A known browser counts as one when its running code is signed by its maker (team pinned in
  `FillKit/CodeSigner.swift`, `anchor apple` for Safari). An app that carries a browser's bundle id
  without that signature gets its own logins only, with no question.
- The pill shows the item icon and the predicted account. A click fills it, the chevron opens the
  picker. The picker shows icon, title, username and vault for each row.

## 4. Lock and resume

- A **system lock** (screen lock, sleep, user switch, auto-lock) keeps the place: sidebar page, filter,
  search text, item, scroll where cheap. An explicit Lock, a sign-out or an account change clears it.
  The place holds ids only and lives in memory, not on disk.
- Screen lock on the Mac: the vault closes five minutes later. Back before that, it is still open.
  The grace is a setting with "Immediately" and "5 minutes" (default).
- Sleep and user switch close it at once.
- While the screen is locked every request for a secret gets the locked answer.
- After a lock the window asks for Touch ID by itself when it comes to the front.

## 5. Interface rules

**Read [docs/design-rules.md](../../design-rules.md) in full before touching a view.** It adapts the
premium charter adopted on 2026-12-21 and replaces the shorter list that was here. The rules that
change the most in the current screens:

1. One line of text per element. No subtitle under a title, a section, a card or a setting, except the
   ten cases of the rules. Group footers go unless they state a hidden effect, a permission or a term.
   Protected texts (losing access, deletion, permission, error, price, consent, VoiceOver) stay whole.
2. A normal state is silent: no "protected" badge, no green check at rest, no "See all", no greeting.
3. One filled accent button per screen. Indigo only on what can be pressed or is selected.
4. No gradient, glow, shadow at rest, disc behind an icon, card in a card, sparkle symbol.
5. Glass on navigation and controls only. Values sit on opaque surfaces. The frosted frame is
   continuous with the sidebar, with no separator, and stays.
6. Radii from DesignKit: 28 frame and panels, 20 cards, 12 row selection, capsule for search and
   buttons. A nested shape is concentric. Spacing 4, 8, 12, 16, 20, 24, 32, 48.
7. System text styles, nothing under 11 pt or lighter than Regular, no capitals, no manual tracking.
   Monospaced design for secrets, keys, codes and commands only.
8. No entrance animation, cascade or bounce. Springs without bounce, 0.3 s, a fade with Reduce Motion.
9. Dynamic Type everywhere, nothing clipped at AX3. Contrast 4.5:1 for text, 3:1 for symbols.
10. Every control has a role, a translated label and a visible keyboard focus. Escape closes what is
    on top. Every action has a keyboard path.
11. The product name shown to people is "Cléon" everywhere (display name decided in OP-35). French
    text says "tu".

Measured with the charter's checks before the pass: 625 matches of the 29 Swift rules in `apple/`
(`build/op58/premium/swift.json`) and 214 blocking strings out of 3 339
(`build/op58/premium/textes-fr.txt`, and `textes-ext-fr.txt` plus
`ext-css.txt` for the extension). Clear the ones in the files you own, or say which exception of
the rules covers them.

Work list: the 62 findings of `build/ux-bench/2026-12-20-1` (Mac, extension) and GitHub issues #52 to
#95 (iPhone). Each is checked against the current code first, since part of them predates the redesign.

## 6. Icons

26 category and 18 settings icons, generated on Azure in one style from one reference sheet: two
glass layers, indigo and ink, near-white details, no tile. PNG with transparency, a light and a dark
variant, 384 px for categories and 256 px for settings. Checked at 24, 48 and 96 px on both themes. The SwiftUI fallback drawings
(`CategoryArtwork`) and `extension/src/ui/art.ts` use the same shapes and colors.

## 7. Tests

- Rust: unit tests for `environment` and the ranking, bridge tests for each new field, for old
  clients, and for the locked screen; the fuzz targets that read requests cover the new fields.
- Swift: FillKit tests (profile parsing, identifier step, app approval), VaultKit and app tests for
  the place kept after each kind of lock.
- Extension: unit tests for the shown account, e2e for a Google-like password step and the vault
  chosen per profile.
- Captures in light and dark, 920 and 1280 points on the Mac, iPhone default and AX3.

## 8. Out of scope

Silent fill on page load, reading the screen as an image, syncing the history between devices.
