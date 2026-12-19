# Cleon UX bench: design and user testing that files issues

Date: 2026-12-19. Card: OP-56. Status: design approved by Quentin on 2026-12-19, spec under review.

Model: the Fondation protocol (`~/Desktop/Soma/fondation-e2e-protocol/PROTOCOL.md`, 2026-12-17): personas, exploratory sessions where an agent drives the UI and thinks aloud, a UI grid, one report per pass. This bench keeps the method and changes the output: its product is **GitHub issues**, not a PASS/FAIL table.

## 1. Goal and decisions

| Decision | Choice |
|---|---|
| Output | GitHub issues on `soma-intelligence/onepass`, created automatically, deduplicated, each with evidence and steps to reproduce. |
| Platforms | iPhone (reserved simulator `Cleon`), Mac app, browser extension. |
| Focus | User testing and design review together; one issue per problem, with the evidence of both sources when both saw it. |
| Driving | Agents first (V1). A deterministic XCUITest command server and exact replay come in V2. |
| Cadence | On demand only: `/ux-bench`. No nightly run, so no cap on issues per pass. |

The repository is **public**. Two consequences shape the design: issues are written in English and contain demo data only, and findings of category `security` are never published (section 6.4).

Out of V1: XCUITest command server and `--replay`, nightly lane, Android, performance metrics (Fondation H1 to H4), real iPhone hardware.

## 2. Reserved simulator

`Cleon` (iPhone 17 Pro, iOS 27.2, UDID `DFD80D8C-0B24-48E4-BF7E-69F3E173345C`) is the only simulator the bench uses. It is listed in `~/.config/sim-sweep/keep.txt`, so `~/.claude/hooks/sim-sweep.sh` never renames or deletes it, and `~/.claude/hooks/block-sim-create.sh` lets it be recreated by that exact name if it is lost. Other tests keep using `iPhone`. The bench shuts `Cleon` down at the end of every pass.

## 3. Architecture

```text
                 /ux-bench skill (Claude, main thread = orchestrator)
                 |
   setup.sh  ->  build, install, demo data, lock, run folder
                 |
   +-------------+-------------------+---------------------+
   |             |                   |                     |
 persona      persona             persona              design review
 agents iOS   agents Mac          agents extension     (deterministic + grader agent)
 agent-device mac-ax.swift        ext.mjs (Playwright) RXBridgeUITests, dbdiff,
 on Cleon                                              accessibility audit, grid
   |             |                   |                     |
   +------ explore-<persona>-<platform>.jsonl -------+  grid.json, audit.json
                 |
           findings.jsonl  (one schema, section 5)
                 |
           triage agent: merge, fingerprint, dedupe against GitHub
                 |
           publish.mjs: assets branch, gh issue create / comment
                 |
           teardown.sh: shutdown Cleon, quit Mac app, stop host, unlock
```

### 3.1 Files

| Path | Content | Versioned |
|---|---|---|
| `bench/ux/README.md` | How to run the bench, rules of section 4. | yes |
| `bench/ux/personas/P1.md` ... `P6.md` | Persona sheets (section 7.1). | yes |
| `bench/ux/grid.md` | UI grid U1 to U9 and S1 to S7 adapted to Cleon (section 7.2). | yes |
| `bench/ux/schema/finding.schema.json` | JSON Schema of a finding (section 5). | yes |
| `bench/ux/drivers/mac-ax.swift` | Mac driver: `dump`, `press <id>`, `type <id> <text>`, `key <combo>`, `wait <id> <timeout>`, `shot <file>`. | yes |
| `bench/ux/drivers/ext.mjs` | Extension driver: Playwright Chromium with the extension and the dev native host loaded, small HTTP command server on `127.0.0.1:47950` (`goto`, `snapshot`, `click`, `type`, `key`, `shot`). | yes |
| `scripts/ux-bench/setup.sh` | Lock, run folder, builds, installs, boots `Cleon`. | yes |
| `scripts/ux-bench/design-pass.sh` | `RXBridgeUITests` on `Cleon` and on the Mac in the capture matrix, then `dbdiff`. | yes |
| `scripts/ux-bench/publish.mjs` | Pushes evidence to `ux-bench-assets`, creates issues or comments, writes `published.json`. | yes |
| `scripts/ux-bench/teardown.sh` | Cleanup, always run, even after a failure. | yes |
| `.claude/skills/ux-bench/SKILL.md` | Orchestration: arguments, order, agent briefs, triage rules. | yes |
| `build/ux-bench/<date>-<n>/` | Everything a pass produces. | no (`.gitignore`) |

## 4. Rules of a pass

| Rule | Why |
|---|---|
| iOS: `Cleon` only. The app is uninstalled at the start of a pass, then installed fresh and launched with `-OnePassDemoData YES -OnePassRX YES`. | Same starting point every pass; the demo account is fictional and lives in a temporary database, its own defaults suite and an in-memory keychain (`apple/App/Root/DemoData.swift`). |
| Mac: Debug build launched with `-OnePassDemoData YES -OnePassRX YES`, from `build/ux-bench/<run>/mac/`. The real vault and `/Applications` are never touched. | Same isolation as iOS. The plan checks that the Debug demo path writes nothing to the real store before the first pass. |
| Extension: the dev native host with the fictional fixture vault (`extension/e2e/host.ts`), a fresh Chromium profile per pass. | Never the real browser profile or a real vault. |
| One pass at a time: lock `build/ux-bench/.lock` (a directory, created atomically). A second pass refuses to start and names the holder. | Fondation pilot of 2026-12-15 was falsified by a second session clicking in the app. |
| Teardown always runs: `xcrun simctl shutdown "Cleon"`, Mac app quit, Chromium and host stopped, lock removed. | Nothing left behind. |
| No git worktree. | Global rule. |
| Persona agents see only the UI: accessibility tree, captures, and their driver. No source code, no API. | They must behave like a user, not like a developer. |
| Budget per persona session: 60 actions or 20 minutes, whichever comes first. | Cost and focus. |

## 5. Finding schema

Every source writes findings to `findings.jsonl` with one schema:

```json
{
  "source": "explore | grid | audit | dbdiff",
  "platform": "ios | mac | ext",
  "screen": "home | item.detail | settings.autofill | onboarding.import | ...",
  "element": "rx.home.search",
  "category": "bug | ux | visual | accessibility | copy | i18n | security",
  "severity": "blocker | major | minor",
  "title": "Search field loses its text after a lock",
  "observed": "The field is empty after unlocking; the results list still shows the old query.",
  "expected": "The query and its results come back together, or both are cleared.",
  "steps": ["Open Cleon with the demo account", "Type 'bank' in search", "Lock", "Unlock with the master password"],
  "persona": "P3",
  "intent": "I want to find my bank login again after unlocking",
  "evidence": ["shots/ios-P3-014.png", "video/ios-P3.mp4#t=41"],
  "env": { "sha": "abc1234", "device": "Cleon (iPhone 17 Pro)", "os": "iOS 27.2", "theme": "dark", "text_size": "L", "locale": "en" }
}
```

`screen` uses a fixed vocabulary listed in `bench/ux/README.md` (one name per real screen), so that the same screen always has the same name across sources and passes. `element` is the accessibility identifier when there is one, otherwise `-`.

## 6. Sources, triage and publication

### 6.1 Persona sessions (user testing)

The skill launches one agent per (persona, platform) pair asked for. Each agent receives its persona sheet, a goal, the budget and the commands of its driver only. At each step it appends one line to `explore-<persona>-<platform>.jsonl`:

```json
{"t":12.4,"intent":"I want to copy my bank password","action":"tap rx.item.copy.password","observed":"No toast; I do not know if it worked","feeling":"doubt","severity":"minor"}
```

`intent` is written before the action and `observed` after: the think-aloud of a classic user test. At the end the agent converts its painful steps (`feeling` of doubt, confusion or frustration, dead clicks, back-outs, error texts) into findings of `source: explore`, with the steps taken from its own log. iOS captures and video come from the `agent-device` command that `device_open` returns; Mac captures from `mac-ax shot`; extension captures from `ext.mjs`.

Invariants checked on every step by the agent and added as `bug` findings when broken: no crash (new report in `~/Library/Logs/DiagnosticReports` for the app), no raw JSON, error code or stack text on screen, no spinner over 30 s, no secret shown in clear without a reveal action.

### 6.2 Design review

1. `design-pass.sh` runs `RXBridgeUITests` on `Cleon` with `DB_SCREENSHOT_DIR`, over the matrix light and dark, text size L and AX3, locale `en` and `fr`, then on the Mac in light and dark. The accessibility audit of that suite (`performAccessibilityAudit`) writes its issues to `audit.json`; each becomes a finding of `source: audit`.
2. `dbdiff` compares the captures with the Penpot boards. A difference over its threshold becomes a finding of `source: dbdiff`, category `visual`, with the capture, the board and the diff image as evidence.
3. A grader agent scores each captured screen on `bench/ux/grid.md` (0 absent, 1 partial, 2 met) into `grid.json`. Every 0, and every 1 on an S line, becomes a finding of `source: grid` that names the rule and what on the capture breaks it.

### 6.3 Triage

A triage agent reads `findings.jsonl` and:

1. **Merges** findings about the same problem: same `platform`, `screen` and `element`, and the same problem in substance. A persona finding and a grid finding on the same element become one finding with both evidences and the higher severity. The same problem on two platforms stays two findings, cross-linked in the issue body.
2. **Fingerprints** each merged finding: `sha1(platform | screen | element | category | normalized title)`, first 12 hex characters. The normalized title is lowercase, without digits or punctuation. The agent may reuse the fingerprint of an existing issue when the problem is clearly the same with a different title; it records why in `triage.md`.
3. **Deduplicates** against GitHub: `gh issue list --label ux-bench --state all --json number,state,body` and the marker `<!-- ux-bench:fp=<fingerprint> -->` in each body.
   - Open issue with the same fingerprint: comment only if the evidence is new (another platform, persona or build). The comment says "Seen again on <date>, <sha>" with the new evidence.
   - Closed issue with the same fingerprint: new issue, labeled `regression`, linking the closed one.
   - No match: new issue.
4. Drops findings without evidence, and findings that only restate a rule without showing it broken. Dropped findings are listed in `triage.md` with the reason.

### 6.4 Publication

`publish.mjs` takes the triage output (`to-publish.json`) and:

1. **Security guard first.** Every finding of category `security`, and every finding whose text mentions a secret shown, sent or stored in clear, an origin check, pairing or a crypto error, is removed from publication and written to `build/ux-bench/<run>/security.md`. The skill tells Quentin at the end of the pass that they exist and that they follow SECURITY.md, never a public issue.
2. **Evidence.** Captures are copied to the orphan branch `ux-bench-assets` under `<date>/<fingerprint>/`, as PNG only (videos stay local and their path is quoted in the issue). One commit per pass, pushed. Issue bodies link the images by raw URL pinned to that commit SHA, so a later push never changes an old issue. Only demo data appears in captures (section 4).
3. **Issues.** `gh issue create` with labels `ux-bench`, the category label (`bug`, `accessibility`, `enhancement` for `ux`, `visual`, `copy`, `i18n`), and `regression` when it applies. Missing labels `ux-bench` and `regression` are created once by `publish.mjs`. Body template:

   ```markdown
   ## Summary
   <one or two sentences>

   ## Steps to reproduce
   1. ...

   ## Expected
   ## Observed
   ## Evidence
   <images, video paths, grid rule, dbdiff score>

   ## Persona and intent
   P3 (Hurried): "<intent>"   (absent for grid, audit and dbdiff findings)

   ## Environment
   Cleon <sha>, iOS 27.2 on Cleon (iPhone 17 Pro), dark, text L, en

   <!-- ux-bench:fp=<fingerprint> run=<run id> -->
   ```

4. Writes `published.json` (fingerprint, issue number, URL, created or commented) and the pass summary `report.md`: counts by source, platform and category, issue links, security count, grid scores per screen.

`--dry-run` stops after step 1: bodies are written to `build/ux-bench/<run>/drafts/` and nothing is pushed or created.

## 7. Content

### 7.1 Personas

| Id | Persona | Platforms | Goal | Typical behavior | Watched |
|---|---|---|---|---|---|
| P1 | Discoverer | iOS, Mac | Understand Cleon in 5 minutes and save a first login. | Taps everything visible, reads little, skips texts. | Onboarding without help, empty states, first item saved. |
| P2 | Switcher | Mac, iOS | Move from 1Password or Bitwarden. | Looks for "Import" right away, uses the fictional export of the demo onboarding. | Import found alone, result understood, nothing lost or duplicated. |
| P3 | Hurried | iOS, ext | Sign in to a site fast. | Search, copy password, TOTP code, autofill in the extension on the `extension/e2e` pages. | Actions per goal, toasts after copy, autofill offered at the right field. |
| P4 | Careful | iOS, Mac | Check that the vault is healthy. | Watchtower, weak and reused passwords, passkeys, Travel Mode. | Alerts understood, one obvious action per alert. |
| P5 | Chaotic | all | "See if it breaks." Fixed random seed, written in the report. | Double taps, pastes 50 000 characters, locks mid-edit, kills the app, rotates, switches theme and text size, back in bursts. | No crash, no stuck state, no raw text, no lost edit. |
| P6 | Accessibility | iOS, Mac | Use Cleon with VoiceOver and large text. | VoiceOver order, AX3, Reduce Motion, keyboard only on the Mac. | Every control labeled, nothing cut, focus visible. |

Each sheet in `bench/ux/personas/` holds the goal, the behavior, the frustrations to report, and three starting tasks, so a session is never aimless.

### 7.2 UI grid

From Fondation section 7, kept where it applies to a password manager, plus the Soma touch:

- U1 one primary action per screen; U2 search always reachable from the home; U3 an item's secret actions (copy, reveal, TOTP) in one tap; U4 feedback after every copy or save (toast); U5 alerts as cards with one clear action; U6 lists readable at a glance (title, account, favicon); U7 keyboard first on the Mac (cmd+F, cmd+N, cmd+C on a selected item); U8 minimal chrome; U9 the iPhone made for finding and filling, not a copy of the Mac.
- S1 one accent color (SomaUI indigo) for the primary action and active state only; S2 grouped system backgrounds, flat dark page; S3 bold titles and rounded bold numbers, Dynamic Type everywhere; S4 springs that settle once, Reduce Motion respected; S5 only necessary text, no explanatory subtitle; S6 short human messages, never raw codes; S7 SF Symbols in one weight, no colored icons in the UI.

## 8. Running it

```text
/ux-bench                                  all platforms, all personas, publish
/ux-bench --platforms ios --personas P1,P5 a subset
/ux-bench --design-only                    design review only (section 6.2)
/ux-bench --explore-only                   persona sessions only (section 6.1)
/ux-bench --dry-run                        everything, drafts only, nothing published
```

Order: `setup.sh`, then the design pass and the persona agents in parallel (iOS and Mac sessions share no device; the extension runs in its own Chromium), then triage, `publish.mjs`, `teardown.sh`. The skill ends with a short summary: issues created and commented with their links, findings dropped, security findings held back.

## 9. Error handling

| Failure | Behavior |
|---|---|
| Lock held | Refuse to start, print the holder's run id and start time. A lock older than 6 hours is stale and removed. |
| Build fails on a platform | That platform is marked BLOCKED in `report.md` with the build log; the others run. |
| A persona agent fails or runs out of budget | Its log so far is kept and triaged; the report says so. |
| `Cleon` missing | `setup.sh` recreates it by name (allowed by the hook) and says so. |
| `gh` not authenticated or offline | Publication stops before anything is pushed; drafts are kept so `publish.mjs --run <id>` can be rerun. |
| Publication fails halfway | `published.json` is written after each issue; a rerun skips fingerprints already published by that run. |
| Any failure | `teardown.sh` runs from a trap. |

## 10. Testing the bench itself

- `publish.mjs`: unit tests (Node test runner) on fingerprinting, the security guard (fixtures of findings that must be held back), body rendering and the dedupe decision (open, closed, absent), with `gh` stubbed.
- `finding.schema.json`: the triage output and every source writer are validated against it in those tests.
- `mac-ax.swift` and `ext.mjs`: a smoke script that opens the demo account and reads one known identifier.
- First real pass with `--dry-run`, reviewed by Quentin, before the first publishing pass.

## 11. V2 (not in this spec)

XCUITest command server in the `Cleon` simulator (Fondation section 2.2) and `--replay explore-*.jsonl`, so an issue's steps become a regression scenario; nightly lane with an issue cap; performance metrics.
