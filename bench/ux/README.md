# Cleon UX bench

Persona agents test the Cleon (OnePass) apps like users do: iPhone simulator `Cleon`, the Mac app and the browser extension. A design review scores captures against `grid.md`. Findings become GitHub issues on the public repo. Design: `docs/superpowers/specs/2026-12-19-cleon-ux-bench-design.md`.

Contents: `personas/P1.md` to `P6.md` (who tests), `grid.md` (how captures are scored), `schema/finding.schema.json` (finding format), `drivers/` (Mac driver), this file (rules, layout, drivers, screen names).

## Running it

```text
/ux-bench                                  all platforms, all personas, publish
/ux-bench --platforms ios --personas P1,P5 a subset
/ux-bench --design-only                    design review only
/ux-bench --explore-only                   persona sessions only
/ux-bench --dry-run                        everything, drafts only, nothing published
```

Order: `scripts/ux-bench/setup.sh`, then the design pass and the persona agents in parallel, then triage, `scripts/ux-bench/publish.mjs`, `scripts/ux-bench/teardown.sh` (always, from a trap). The skill ends with a short summary: issues created and commented, findings dropped, security findings held back.

## Rules of a pass

- iOS: `Cleon` only. The app is uninstalled at the start of a pass, then installed fresh and launched with `-OnePassDemoData YES -OnePassRX YES`. No other launch argument is allowed, except `-OnePassDemoOnboarding YES` for onboarding sessions only (P1, P2): it runs the onboarding on the empty demo store, with the same isolation, and its import step offers a fictional export. `Cleon` is shut down at the end.
- Mac: Debug build launched with the same arguments (and the same single exception) from `build/ux-bench/<run>/mac/`. The real vault and `/Applications` are never touched.
- Extension: the dev native host with the fictional fixture vault (`extension/e2e/host.ts`), a fresh Chromium profile per pass. Never the real browser profile or a real vault.
- One pass at a time: lock directory `build/ux-bench/.lock`, created atomically. A second pass refuses to start and names the holder. A lock older than 6 hours is stale.
- Teardown always runs: `Cleon` shut down, Mac app quit, Chromium and host stopped, lock removed.
- No git worktree.
- Persona agents see only the UI: accessibility tree, captures and their driver. No source code, no API. They behave like a user, not like a developer.
- Budget per persona session: 60 actions or 20 minutes, whichever comes first.
- Public repo: issues are in English and contain demo data only. Findings of category `security` are never published; they go to `security.md` and follow `SECURITY.md`.
- Demo account: three vaults (Personnel, Projet Atlas, Famille), fictional items of 26 types, master password `demo-onepass-2026`.

### Mac isolation (status)

Verified by code reading only, not yet by a live check. Demo mode keeps the vault in a fresh temporary folder, the settings in the `me.somalabs.onepass.demo` defaults suite, and the Secret Key in an in-memory keychain (`apple/App/Root/DemoData.swift`). The live check (compare mtimes of the real store and settings before and after a demo run) is still to do.

## Run folder

`build/ux-bench/<date>-<n>/` (not versioned):

| Path | Content |
|---|---|
| `run.json` | Run id, sha, platforms, start time. |
| `report.md` | Pass summary: counts by source, platform and category, issue links, security count, grid scores, the P5 seed. |
| `explore-<persona>-<platform>.jsonl` | Think-aloud log of one session, one JSON line per step. |
| `findings-<persona>-<platform>.jsonl` | Findings written by that session. |
| `findings.jsonl` | All findings of the pass, one schema. |
| `grid.json` | Grid scores per screen (see `grid.md`). |
| `triage.md` | Merges, fingerprints, dedupe decisions, dropped findings with reasons. |
| `to-publish.json` | Triage output given to `publish.mjs`. |
| `drafts/` | Issue bodies (always written, the only output of `--dry-run`). |
| `security.md` | Findings held back from publication. |
| `published.json` | Fingerprint, issue number, URL, created or commented. |
| `shots/` | PNG captures (`shots/design/<theme>-<size>-<locale>/` for the design pass). |
| `video/` | Local videos (never published). |
| `xcresult/` | Result bundles of the design pass. |
| `mac/OnePass.app` | The Mac Debug build. |

Think-aloud line (one per step; `intent` written before the action, `observed` after):

```json
{"t":12.4,"intent":"I want to copy my bank password","action":"tap list.copy.password","observed":"No toast; I do not know if it worked","feeling":"doubt","severity":"minor"}
```

Findings follow `schema/finding.schema.json`. `screen` is a name from the vocabulary below; `element` is the accessibility identifier, or `-`.

## Drivers

### iOS: agent-device on `Cleon`

Load the T3 device tools, call `device_list`, then `device_open` with the `Cleon` host and device ids. It returns an `agent-device` command bound to that device. Run that command for every launch, tap, text entry, snapshot, screenshot and recording; `help <command>` lists the options. Never use `simctl` or other drivers for input. Captures go to `<runDir>/shots/ios-<persona>-<nnn>.png`.

### Mac: mac-ax

```text
build/ux-bench/bin/mac-ax --app <runDir>/mac/OnePass.app <command>
  dump                       JSON tree: role, identifier, label, value, frame, enabled
  press <identifier>         AXPress on the element
  type <identifier> <text>   focus the element, then set its value (keystrokes as fallback)
  key <combo>                cmd+f, return, escape, shift+tab ...
  wait <identifier> <secs>   exit 1 on timeout
  shot <file.png>            window capture
```

Exit codes: 0 ok, 1 not found or timeout, 2 Accessibility permission missing, 64 usage. Source: `bench/ux/drivers/mac-ax.swift`.

### Extension: ux-driver

```text
node --experimental-strip-types extension/e2e/ux-driver.ts --run <runDir> --port 47950 --no-build
```

JSON over HTTP on `127.0.0.1:47950` (POST needs `Content-Type: application/json`):

```text
POST /goto     {url}                      open a page (only the fictional test sites answer)
GET  /snapshot                            {url, title, snapshot, frames[]}: ARIA tree of the page and extension frames
POST /click    {selector, frame?}         click an element
POST /type     {selector, text, frame?}   click the field, then type with real keystrokes
POST /key      {combo}                    "Tab", "ArrowDown", "Meta+Shift+L"
POST /shot     {file}                     PNG under <runDir>/shots (a name like "login.png")
POST /popup    {}                         open the extension popup as the active page
GET  /health                              {ok}
```

Selectors are Playwright selectors: `role=button[name="Se connecter"]`, `role=textbox[name="Adresse e-mail"]`, `text=...`, `label=...`, `placeholder=...`, or CSS. `frame` is `menu`, `overlay` or `save` and aims the selector at that extension frame instead of the page. Test sites: `https://atlas-cloud.test/` (login, 2FA, passkey), `docs.atlas-cloud.test`, plus trap pages (`evil.test`, `atlass-cloud.test`, lookalikes) defined in `extension/e2e/server.ts`.

## Screens

The fixed vocabulary for the `screen` field. A screen is recognised by any identifier with the listed prefix. iOS identifiers are mostly `rx.*` for the RX look and plain dotted names elsewhere; Mac uses `rx.mac.*` for the RX home and the plain names in the item list, detail and settings.

| Screen | iOS prefix | Mac prefix |
|---|---|---|
| `lock` | `lock.` | `lock.` |
| `onboarding` | `onboarding.` (intro `onboarding.intro.page.`, `onboarding.v2.`) | `onboarding.` |
| `onboarding.import` | `onboarding.v2.import.`, `onboarding.v2.source.` | same |
| `home` | `rx.home.`, `rx.homeCards`, `rx.plan`, `home.` | `rx.mac.home`, `rx.mac.score`, `rx.mac.favorites`, `rx.mac.recents`, `rx.mac.generate` |
| `items.list` | `rx.list`, `list.` (`list.row.`, `list.title`, `list.empty.`) | `rx.mac.home.results`, `rx.mac.sidebar`, `sidebar.`, `list.row.` |
| `search` | `tab.search`, `search.`, `items.search` | `rx.mac.home.search` |
| `item.detail` | `item.` (`item.title`), `rx.item.`, `field.` | `item.`, `rx.item.`, `field.` |
| `item.editor` | `editor.` | `editor.` |
| `item.new` | `newItem.`, `items.new`, `categoryList.new` | `newItem.`, `rx.mac.newItem` |
| `watchtower` | `tab.watchtower`, `rx.watchtower.`, `watchtower.`, `page.watchtower` | `rx.mac.watchtower`, `watchtower.` |
| `duplicates` | `duplicates.`, `home.duplicates` | `duplicates.` |
| `generator` | `generator.`, `rx.home.generate` | `generator.`, `rx.mac.generate` |
| `settings` | `rx.settings`, `settings.` | `settings.` |
| `settings.autofill` | `autofill.`, `fillAnywhere.` | `autofill.`, `fillAnywhere.` |
| `settings.security` | `settings.changePassword`, `settings.biometrics`, `settings.autoLock`, `settings.guard` | same |
| `settings.devices` | `settings.devices.`, `bridge.`, `pairing.` | same |
| `settings.sync` | `settings.sync.`, `sync.` | same |
| `settings.developer` | `settings.developer.`, `agents.`, `agentRequest` | same |
| `settings.travel` | `settings.travel.`, `travel.`, `trip.` | same |
| `import` | `import.`, `settings.import` | `import.` |
| `backup` | `settings.backup.`, `restore.`, `safeExit.` | same |
| `profile` | `profile.`, `rx.profileQR`, `account.` | `account.`, `accounts.` |
| `vaults` | `settings.vaults.`, `vault.editor.`, `rx.home.vaults` | `sidebar.vaults.`, `vault.editor.` |
| `sharing` | `sharing.`, `family.`, `org.` | same |
| `passkeys` | `passkeyMigration.`, `item.addPasskey`, `field.passkey.` | same |
| `paywall` | `pro.` | `pro.` |
| `crypto` | `crypto.`, `home.crypto`, `page.crypto` | `crypto.` |
| `scan` | `scan.`, `scanner.`, `addOtp.` | n/a |
| `ext.menu` | n/a | n/a (extension frame `menu`) |
| `ext.overlay` | n/a | n/a (extension frame `overlay`) |
| `ext.save` | n/a | n/a (extension frame `save`) |
| `ext.popup` | n/a | n/a (extension `popup.html`) |
| `ext.page` | n/a | n/a (the host page, for example `atlas-cloud.test`) |

On the extension the `platform` is `ext` and the screen is the frame the problem is in: `ext.menu` (the fill menu on a field), `ext.overlay` (the in-page overlay), `ext.save` (the save and update prompt), `ext.popup` (the toolbar popup), `ext.page` (the site itself).

Screens produced by the design pass (`xcresult-findings.mjs`): `home` (`testHomeAccessibilityAudit`), `item.detail` (`testItemAccessibilityAudit`, capture `iphone-password-*`), `watchtower` and `settings` (any `test<Name>AccessibilityAudit`, name kebab-cased). Other captures keep their `iphone-<name>-<theme>` name as the screen.

If a screen has no name here, pick the closest and say so in `observed`; the vocabulary is extended in a commit, not ad hoc.
