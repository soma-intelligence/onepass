# Cléon: trademark and domain check (OP-7, 2026-12-04)

Desk research from public sources only. This is not a legal clearance opinion: nothing was
filed, nothing was bought, App Store Connect and the GitHub repository keep their names.

## Ruling

Ruling: keep Cléon as the display name only (as shipped by OP-20) and do not rename App Store
Connect, the /onepass page or the GitHub repository until a professional clearance search in
classes 9, 42 and 45 for France, the EU and the US comes back clean - the display name changes
back in one build, a store or repository rename is public and sticky (old links, reviews,
search ranking) - cost if wrong: a few weeks more under the OnePass store and repository names.

## Trademarks

### United States (USPTO trademark search, queried 2026-12-04)

| Mark | Serial | Status | Classes | Owner |
| --- | --- | --- | --- | --- |
| CLEON | 99008577 | live | 28 (toys, games) | Wuhan Bidsprime info tech Co., Ltd |
| CLEON | 90779054 | live | 28 | Wuhan Bidsprime info tech Co., Ltd |
| KLEMAN CLÉON MANUFACTURE | 97975969, 97095033 | live | 25 (shoes) | Etablissements Cleon (France) |
| CLEON | 73108737 | dead | 10 | Union Carbide Imaging Systems |

No live CLEON, KLEON, CLEONE or CLEONPASS mark in class 9, 42 or 45. Identical word, unrelated
goods: low direct risk.

Close marks to watch (one letter apart, live, software classes):

- CLEO, Cleo Communications (86612193, 86595855; classes 9 and 42; B2B integration software).
- CLEO, Cleo Labs (87942062, 87983654; classes 9, 35, 36, 42, 45; consumer finance app).
- CLEO, Digilock Asia (97554055; class 9; electronic locks): the nearest field to a password
  manager, the first one a clearance lawyer should look at.
- CLÉO, Cléo Innovations (97029168; classes 9, 37, 41, 42).

### France and the EU (INPI, EUIPO)

Not queried automatically: TMview refused the automated request and data.inpi.fr needs an
interactive search. A web search found no CLEON mark at INPI or EUIPO in class 9, which proves
nothing. Known in France: Cléon is a commune of Seine-Maritime (Renault plant), and
"Etablissements Cleon" (shoes, owner of cleon.com) holds CLÉON marks in class 25. A place name
is weak as a trademark for goods tied to a place, not a bar for software, but it makes the word
harder to own and to rank in search.

To do by hand (Quentin or counsel): data.inpi.fr (marques, "CLEON" and "CLÉON", classes 9, 42,
45), EUIPO eSearch plus, WIPO Global Brand Database, with phonetic variants (KLEON, CLÉON, CLEO).

## Domains (whois and dig, 2026-12-04)

| Domain | State |
| --- | --- |
| cleon.com | taken (1998, Gandi; Cléon shoe maker) |
| cleon.app | taken (Cloudflare, live site) |
| cleon.io | taken (2017, Gandi) |
| cleon.fr | taken (2015, Gandi) |
| cleon.me | taken (2022, a portfolio) |
| cleon.dev | taken (Google Cloud DNS) |
| cleon.co | taken (2026, parked for sale at Afternic) |
| cleon.ai | taken (2025, for sale at Spaceship) |
| getcleon.com, usecleon.com, cleonapp.com | taken (2026; usecleon.com is "CleonAI", a call centre product) |
| cleonpass.com, cleonvault.com | not registered |
| cleon.security | not registered |

Nothing was bought (no spending). The cheapest prudent path: the product lives at
somalabs.me/cleon (or keeps /onepass with a redirect later), and one of cleonpass.com or
cleonvault.com is registered only after the trademark check.

## Other collisions

- App Store: "Cleon: Fall Down & Smash" (Gismart, a game). No password manager named Cleon in
  the US or French store search.
- GitHub: about 450 repositories with "cleon" in the name, none a password manager.

## Rename checklist (display strings only)

Already done by OP-20 (7ce3f12e1): CFBundleDisplayName of every target, desktop productName and
window title, Android app_name, README title. Fixed here: two README anchors still pointing at
the interim name.

Left for when the name is cleared, in this order:

1. App Store Connect: app name and subtitle per locale (iOS and Mac), keywords, screenshots
   with the old name. The bundle ID and SKU never change.
2. Extension store listings (Chrome Web Store, Firefox AMO, Safari) and the extension display
   name; the extension ID never changes.
3. somalabs.me: /onepass page copy, then a new /cleon route with a redirect from /onepass.
4. GitHub: repository rename to soma-intelligence/cleon (GitHub redirects the old URL), then
   the URLs in docs, the site pack and icon pack download URLs compiled into the app
   (`SitePackStore.defaultBaseURL` and the icon pack's), the appcast URL, and the release
   workflow. The app must ship with the new URLs before the old ones could ever stop
   redirecting.
5. Remaining "OnePass" in docs and user-facing strings of xcstrings, extension `_locales` and
   Android strings.

Never renamed (persisted identifiers): bundle IDs, keychain group, App Group, CloudKit zones
`OnePass` and `OnePass.<id>`, shared and Watch storage folders named OnePass, PRODUCT_NAME and
module names, scripts, `core/` crate names, the `onepass://` URL scheme, release asset names
(`onepass-sites-*.json`, `onepass-icons-*.bin`).

## Sources

- USPTO trademark search, https://tmsearch.uspto.gov (API queries, 2026-12-04)
- whois and dig from this machine, 2026-12-04
- iTunes Search API, https://itunes.apple.com/search
- GitHub repository search
