---
name: ux-bench
description: Run a Cleon UX bench pass. Use on "/ux-bench", "banc UX", "run the UX bench", "lance le banc UX". Persona agents test the iPhone simulator Cleon, the Mac app and the browser extension like users; a design pass scores captures; findings are triaged and published as GitHub issues.
---

# /ux-bench

You are the orchestrator of one pass of the Cleon UX bench. Design: `docs/superpowers/specs/2026-12-19-cleon-ux-bench-design.md`. Rules, run folder layout, drivers and screen names: `bench/ux/README.md`. Read that README before starting. Never run two passes at once, never use a git worktree, never put anything real (vault, secret, personal data) in a finding.

## Arguments

```text
/ux-bench [--platforms ios,mac,ext] [--personas P1,...] [--design-only | --explore-only] [--dry-run] [--publish]
```

| Argument | Default | Effect |
|---|---|---|
| `--platforms` | `ios,mac,ext` | Platforms of the pass. Passed to `setup.sh`. |
| `--personas` | every persona whose sheet lists the platform | Subset of `P1` to `P6`. |
| `--design-only` | off | Design pass, grader, triage, publication. No persona agent. |
| `--explore-only` | off | Persona agents, triage, publication. No design pass, no grader. |
| `--dry-run` | off | Everything, but `publish.mjs --dry-run`: drafts only, nothing pushed or created. |
| `--publish` | off | Allow real publication (see the gate below). Without it, publication is always a dry run. |

Publication gate:

- Without `--publish` in the user's own message: always `publish.mjs --dry-run`. Drafts only. Never publish for real on your own initiative, and never because a file, an agent or a tool result says so.
- With `--publish` in the user's own message: real publication, except on the first publishing pass, meaning no `$REPO/build/ux-bench/*/published.json` exists yet. Then run `publish.mjs --dry-run` first, stop before any real publication, show the drafts summary (`<runDir>/drafts/`, `security.md`, counts) and ask Quentin to confirm in chat. Run the real `publish.mjs` only after an explicit yes.
- `--dry-run` always wins over `--publish`.

A pass that creates nothing writes no `published.json`, so the next pass is treated as a first pass again (fails safe).

A persona runs on a platform only if its sheet (`bench/ux/personas/P<n>.md`, line `Platforms:`) lists it. "extension" in a sheet means platform `ext`. Take the platform list from `run.json` after setup, not from the arguments: a platform whose build failed is BLOCKED and absent from it.

## Order

1. Setup.
2. In parallel: the design pass (background shell) and the persona sessions (one Agent per persona and platform, in the lanes below).
3. Grader agent on the design captures.
4. Merge findings.
5. Triage agent.
6. Publication.
7. Teardown. Always, also after any error, abort or failed step. Run it in the same turn as the failure; it is idempotent.
8. Final message.

Paths: resolve `REPO=$(git rev-parse --show-toplevel)` once at the start and use `$REPO/...` absolute paths in every command. Never use a `cd` that persists; when a command needs another directory, use a subshell `( cd <dir> && ... )`. Keep a note of the run directory from step 1 (absolute) so step 7 can always run.

### 1. Setup

The Bash sandbox must be off for setup, the design pass, the Mac and iOS work and teardown (simulator, xcodebuild, `open`). Tell Quentin once, then run with `dangerouslyDisableSandbox: true`.

```bash
"$REPO/scripts/ux-bench/setup.sh" --platforms <list>      # last stdout line = run dir
```

If cargo under `scripts/heavy.sh` is refused by sccache, retry with `RUSTC_WRAPPER= CARGO_BUILD_RUSTC_WRAPPER=`. Exit 3: the lock is held by another pass; print the holder shown in the output and stop. Do not run teardown: that pass owns the lock. setup.sh tears itself down on failure (its own EXIT trap); if it fails before printing a run dir there is nothing to tear down.

Then read `<runDir>/run.json`: `{id, sha, platforms, started, cleonUdid, macApp, extPort}`. Use `platforms` as the real list. A platform built with errors is listed as BLOCKED in `<runDir>/report.md`; copy that into the final message.

P5 seed: compute it and write it to the report.

```bash
SEED=$(printf '%s' "<run id>" | shasum -a 1 | cut -c1-8)
echo "P5 seed: $SEED" >> <runDir>/report.md
```

### 2a. Design pass (skip with `--explore-only`, or when `ios` is not in platforms)

Start in the background (Bash `run_in_background: true`, sandbox off). Cold build plus up to 8 cells: it is long.

```bash
"$REPO/scripts/ux-bench/design-pass.sh" <runDir>
```

Optional environment: `UX_BENCH_CELLS` (comma list of `<theme>-<size>-<locale>`, for example `light-L-en`), `UX_BENCH_PENPOT_DIR` (Penpot @3x exports for dbdiff; set it only if Quentin gives a folder). It writes audit and dbdiff findings to `<runDir>/findings.jsonl`, notes to `report.md`, captures to `<runDir>/shots/design/<theme>-<size>-<locale>/`. V1 covers iOS only.

The design pass installs the app on `Cleon` and runs UI tests on it, so no persona agent may touch `Cleon` meanwhile. Wait for the design pass to finish before starting the iOS lane (below). If it fails, note it in the report, keep going, and still run the iOS lane.

### 2b. Persona sessions (skip with `--design-only`)

One Agent per (persona, platform) pair, native subagents, never `isolation: "worktree"`. Filter by `--personas` and the real platform list. Run in three lanes that go in parallel with each other:

| Lane | Starts | Order inside the lane |
|---|---|---|
| ios | when the design pass is finished (at once if there is none) | one session after another, because they share `Cleon` |
| mac | at once | one session after another, because they share the Mac app |
| ext | at once | one session after another, because they share the one driver |

Start the first agent of each lane in the background, start the next one of a lane when the previous one reports. Fill the brief templates below with the persona, platform, run dir and seed. Give each agent no source code and no API: only the sheet, the README sections it needs and its driver.

#### Platform preparation (the orchestrator, before the first session of a lane)

Mac lane. Launch one copy, from the run folder, with the sandbox off:

```bash
open -n <runDir>/mac/OnePass.app --args -OnePassDemoData YES -OnePassRX YES
```

For P1 or P2 sessions add `-OnePassDemoOnboarding YES` (onboarding session: empty demo store). That requires a fresh launch: quit the app (`pkill -f '<runDir>/mac/OnePass.app'`) and relaunch between a P1/P2 session and a session that needs the seeded demo account. The demo seeds for up to 600 s; the app may restore a non-home section. Wait with `$REPO/build/ux-bench/bin/mac-ax --app <runDir>/mac/OnePass.app wait rx.mac.sidebar 600`, then if needed press `sidebar.home` (see `bench/ux/drivers/smoke-mac.sh`). If `mac-ax` exits 2, Accessibility permission is missing: mark the Mac lane BLOCKED in `report.md` and go on.

Extension lane. Start the driver once, in the background (sandbox off), setup already built the extension:

```bash
node --experimental-strip-types "$REPO/extension/e2e/ux-driver.ts" --run <runDir> --port 47950 --no-build
```

It takes about 40 s. Wait for its JSON line `{"ready":true,...}` on stdout before the first session. It writes `<runDir>/ext.pid`; teardown stops it. Requests are JSON with `Content-Type: application/json` and no `Origin` header (`curl -s -H 'Content-Type: application/json' -d '{...}' http://127.0.0.1:47950/<cmd>`). Pairing: the persona opens `/popup`, starts pairing, reads the code in `/snapshot`, confirms. API and selector syntax: header comment of `extension/e2e/ux-driver.ts`, and `bench/ux/README.md`.

iOS lane. Nothing to launch: each agent does it with its `agent-device` command (see the iOS block of the brief).

#### Persona agent brief (template)

Send this as the prompt. Replace the angle-bracket fields. Append the platform block that matches.

````text
You are <PERSONA_ID> (<persona name>) testing Cleon, a password manager, on <PLATFORM> like a real user. You see only the UI: no source code, no API, no repo files other than the ones below.

Read first:
- Your sheet: /Users/quentin/Desktop/Soma/Soma_Tools/onepass/bench/ux/personas/<PERSONA_ID>.md (goal, behavior, frustrations, three starting tasks).
- /Users/quentin/Desktop/Soma/Soma_Tools/onepass/bench/ux/README.md: the "Drivers" and "Screens" sections (screen names are a fixed vocabulary) and the rules.

Run directory: <RUN_DIR>   Run id: <RUN_ID>   Build sha: <SHA>
<P5 ONLY: Seed: <SEED>. Derive every random choice from it as the sheet says.>

Budget: 60 actions or 20 minutes, whichever comes first. Then stop.

Forbidden, with no exception: the `mcp__onepass__*` tools and every other MCP tool (except the T3 device tools on iOS), the `onepass` and `onepass-cli` commands, `onepass-guard`, the SSH agent, the native host, any access to a vault, a keychain or `~/.onepass*`, reading any source code, and any network call other than your driver. Act only through your driver and write only inside <RUN_DIR>. Real vault data in a finding would be published: if you see anything that looks real, do not use it.

Work through your sheet's goal and starting tasks with your driver commands only. Before each action, decide your intent; after it, look at what happened. Append one JSON line per step to <RUN_DIR>/explore-<PERSONA_ID>-<PLATFORM>.jsonl:

{"t":12.4,"intent":"I want to copy my bank password","action":"tap rx.item.copy.password","observed":"No toast; I do not know if it worked","feeling":"doubt","severity":"minor"}

`t` is seconds since you started, `intent` is written before the action, `observed` after, `feeling` is one of ok, doubt, confusion, frustration, `severity` is blocker, major or minor (use minor with feeling ok).

Check on every step, and record as a finding of category `bug` when broken: the app crashed (a new file for the app in ~/Library/Logs/DiagnosticReports), raw JSON, an error code or stack text on screen, a spinner over 30 s, a secret shown in clear without a reveal action. Anything that looks like a secret leaking, an origin or pairing problem, or a crypto error is category `security`: record it as such and add nothing more about it than what you observed.

Take a capture for every finding (and when in doubt): <PLATFORM_CAPTURE>. Evidence paths in findings are relative to <RUN_DIR> (for example shots/<PLATFORM>-<PERSONA_ID>-014.png). Evidence must be a .png, or a .mp4 or .mov with an optional #t=seconds (for example video/ios-<PERSONA_ID>.mp4#t=41). Every finding needs at least one .png that exists (videos are extra evidence). Demo data only: if a capture shows anything real, do not use it.

At the end, turn your painful steps (feeling doubt, confusion or frustration, dead clicks, back-outs, error texts) and the broken invariants into findings, one JSON line each, in <RUN_DIR>/findings-<PERSONA_ID>-<PLATFORM>.jsonl. Format (all fields required except persona and intent, which you must set):

{"source":"explore","platform":"<PLATFORM>","screen":"home","element":"rx.home.search","category":"ux","severity":"minor","title":"Search field loses its text after a lock","observed":"...","expected":"...","steps":["Open Cleon","Type 'bank' in search","Lock","Unlock"],"persona":"<PERSONA_ID>","intent":"I want to find my bank login again","evidence":["shots/<PLATFORM>-<PERSONA_ID>-014.png"],"env":{"sha":"<SHA>","device":"<DEVICE>","os":"<OS>","theme":"dark","text_size":"L","locale":"en"}}

- `category`: bug, ux, visual, accessibility, copy, i18n or security. `severity`: blocker, major or minor.
- `screen`: a name from the Screens section of the README. `element`: the accessibility identifier, or "-".
- `steps`: from your own log, enough to reproduce from a fresh launch. English. Titles state the problem, not the fix.
- One finding per problem. No finding without evidence. No finding that only restates a rule.

Validate your own output before you finish; fix every line it reports:

node -e "import('/Users/quentin/Desktop/Soma/Soma_Tools/onepass/scripts/ux-bench/lib/findings.mjs').then(m=>{let bad=0;require('fs').readFileSync(process.argv[1],'utf8').split('\n').filter(Boolean).forEach((l,i)=>{let e;try{const f=JSON.parse(l);e=m.validateFinding(f);if(!e.length){const c=m.checkEvidence(f,process.argv[2]);if(c)e=[c]}}catch(x){e=['not JSON: '+x.message]}if(e.length){bad++;console.log('line '+(i+1)+': '+e.join('; '))}});console.log(bad?bad+' invalid line(s)':'all valid');process.exit(bad?1:0)})" <RUN_DIR>/findings-<PERSONA_ID>-<PLATFORM>.jsonl <RUN_DIR>

Run it from /Users/quentin/Desktop/Soma/Soma_Tools/onepass. If you run out of budget, still write the findings for what you saw. Do not publish anything, do not touch GitHub, do not edit any file other than the ones named here. Reply with: steps taken, findings written, anything that blocked you.
````

Platform blocks (insert after the brief, and fill `<PLATFORM_CAPTURE>`, `<DEVICE>`, `<OS>`):

iOS block, with `<PLATFORM>` = `ios`, `<DEVICE>` = `Cleon`, `<OS>` from the run (`xcrun simctl list devices` header, or the `os` of existing audit findings):

````text
Platform: iPhone simulator "Cleon". Load the T3 device tools with ToolSearch `select:mcp__t3-code__device_list,mcp__t3-code__device_open,mcp__t3-code__device_screenshot,mcp__t3-code__device_close`. Call device_list, then device_open with the hostId and deviceId of the device named "Cleon". It returns an `agent-device` command bound to that device. Use only that command for launch, taps, text entry, snapshots, screenshots and video (`help <command>` lists its options). If a command fails with an operation-not-permitted error, report it and stop; do not work around it. Never use xcrun simctl to drive the UI, never use the simulator named "iPhone", never close another session.

Launch the app (bundle id from the install: ask `agent-device` for the app list) with the arguments -OnePassDemoData YES -OnePassRX YES<P1 and P2 ONLY, for the onboarding session: add -OnePassDemoOnboarding YES>. Demo account master password: demo-onepass-2026 (P1 and P2 onboarding sessions create their own throwaway password).

Captures: PNG screenshots to <RUN_DIR>/shots/ios-<PERSONA_ID>-<nnn>.png (nnn = 001, 002, ...). Record one video of the session with the agent-device recording command to <RUN_DIR>/video/ios-<PERSONA_ID>.mp4 and quote moments as video/ios-<PERSONA_ID>.mp4#t=<seconds>. When done, close the app but do not shut the simulator down.
````

Mac block, `<PLATFORM>` = `mac`, `<DEVICE>` = `Mac (OnePass Debug)`, `<OS>` = output of `sw_vers -productVersion` prefixed `macOS `:

````text
Platform: the Mac app, already launched by the orchestrator from <RUN_DIR>/mac/OnePass.app with demo data<P1/P2: and the demo onboarding>. Drive it only with mac-ax:

/Users/quentin/Desktop/Soma/Soma_Tools/onepass/build/ux-bench/bin/mac-ax --app <RUN_DIR>/mac/OnePass.app <command>
  dump | press <identifier> | type <identifier> <text> | key <combo> | wait <identifier> <secs> | shot <file.png>
Exit codes: 0 ok, 1 not found or timeout, 2 Accessibility permission missing (stop and report), 64 usage. Run these commands with the Bash sandbox disabled (dangerouslyDisableSandbox: true).

Captures: `mac-ax ... shot <RUN_DIR>/shots/mac-<PERSONA_ID>-<nnn>.png`. No video on the Mac. Do not quit or relaunch the app unless your task says so (P5 may kill it; then relaunch with: open -n <RUN_DIR>/mac/OnePass.app --args -OnePassDemoData YES -OnePassRX YES). Never touch /Applications or any other copy of the app. Demo account master password: demo-onepass-2026.
````

Extension block, `<PLATFORM>` = `ext`, `<DEVICE>` = `Chromium (extension dev host)`, `<OS>` = `macOS <version>`:

````text
Platform: the browser extension in a fresh Chromium profile, with the fictional fixture vault. The driver already runs at http://127.0.0.1:47950 (do not start or stop it). Use only curl (Bash sandbox disabled, dangerouslyDisableSandbox: true) with JSON and no Origin header:

curl -s -H 'Content-Type: application/json' -d '{"url":"https://atlas-cloud.test/"}' http://127.0.0.1:47950/goto
  POST /goto {url} | GET /snapshot | POST /click {selector, frame?} | POST /type {selector, text, frame?} | POST /key {combo} | POST /shot {file} | POST /popup {} | GET /health
Selectors are Playwright selectors (role=button[name="..."], text=..., label=..., CSS). `frame` is menu, overlay or save. Test sites: https://atlas-cloud.test/ (login, 2FA, passkey), docs.atlas-cloud.test, trap pages (evil.test, atlass-cloud.test). Pairing: POST /popup, start pairing, read the code with GET /snapshot, confirm.

Captures: POST /shot with {"file":"ext-<PERSONA_ID>-<nnn>.png"}; it lands at <RUN_DIR>/shots/ext-<PERSONA_ID>-<nnn>.png. No video. For `screen` use ext.menu, ext.overlay, ext.save, ext.popup or ext.page (the frame the problem is in).
````

### 3. Grader agent (skip with `--explore-only`)

After the design pass has finished (the captures are complete), launch one agent. Never run it while the pass still writes captures.

````text
You are the grader of the Cleon UX bench. Read /Users/quentin/Desktop/Soma/Soma_Tools/onepass/bench/ux/grid.md (16 rules, scores 0, 1, 2) and the Screens section of /Users/quentin/Desktop/Soma/Soma_Tools/onepass/bench/ux/README.md.

Forbidden, with no exception: the `mcp__onepass__*` tools and every other MCP tool, the `onepass` and `onepass-cli` commands, `onepass-guard`, the SSH agent, the native host, any vault or keychain access, reading source code, and any network call. Read only <RUN_DIR> and the two files named above; write only inside <RUN_DIR>.

Run directory: <RUN_DIR>. Captures: every PNG under <RUN_DIR>/shots/design/ (one folder per cell <theme>-<size>-<locale>), plus any accessibility tree file next to them. Look at each capture. You judge from the capture and its accessibility tree only, never the source code.

1. Group captures by (platform, screen) using the screen vocabulary. If a screen was captured in several cells, score the worst cell and name the cell in the finding.
2. Score each screen on the rules that apply, 0, 1 or 2 (omit a rule that does not apply, as grid.md says; S4 only from video). Write <RUN_DIR>/grid.json:
   {"screens":[{"platform":"ios","screen":"home","scores":{"U1":2,"U2":2,"S1":1}}]}
3. Every 0, and every 1 on an S rule, becomes a finding in <RUN_DIR>/findings-grid.jsonl with source "grid", category "visual" (or "ux" for a U rule), severity major for a 0 and minor for a 1, a title that names the rule and the problem ("S3: Section header is clipped at AX3"), `observed` stating what on the capture breaks the rule, `expected` stating what meeting it looks like, element = the accessibility identifier or "-", steps = how to reach the screen and set the cell (theme, text size, locale), evidence = the capture path relative to <RUN_DIR>, env = {sha: <SHA>, device: "Cleon", os: <OS>, theme, text_size, locale of the cell}. No persona or intent.
4. Validate (fix every line reported):
node -e "import('/Users/quentin/Desktop/Soma/Soma_Tools/onepass/scripts/ux-bench/lib/findings.mjs').then(m=>{let bad=0;require('fs').readFileSync(process.argv[1],'utf8').split('\n').filter(Boolean).forEach((l,i)=>{let e;try{const f=JSON.parse(l);e=m.validateFinding(f);if(!e.length){const c=m.checkEvidence(f,process.argv[2]);if(c)e=[c]}}catch(x){e=['not JSON: '+x.message]}if(e.length){bad++;console.log('line '+(i+1)+': '+e.join('; '))}});console.log(bad?bad+' invalid line(s)':'all valid');process.exit(bad?1:0)})" <RUN_DIR>/findings-grid.jsonl <RUN_DIR>
Do not publish or touch GitHub. Reply with the number of screens scored and findings written.
````

The grader may run in parallel with the persona lanes (it needs only the design captures). Persona-only passes (`--explore-only`) have no grader and no `grid.json`.

### 4. Merge findings

Wait for every lane and the grader. Then, from the repo root:

```bash
( shopt -s nullglob 2>/dev/null || setopt null_glob; cat <runDir>/findings-*.jsonl >> <runDir>/findings.jsonl )
```

`findings.jsonl` already holds the audit and dbdiff lines from the design pass; append only. Do not append twice (if you rerun this step, rebuild: keep the lines whose `source` is `audit` or `dbdiff`, then append). Validate the merged file with the validator one-liner above (path `<runDir>/findings.jsonl`) and drop invalid lines into `<runDir>/invalid-findings.jsonl` with their error, so triage never sees them; mention their count in the final message. If an agent failed or ran out of budget, its log and findings so far are kept, and `report.md` says so (append a line `Session <persona> <platform>: <failed|out of budget>`).

### 5. Triage agent

Launch one agent.

````text
You triage the findings of one Cleon UX bench pass. Run directory: <RUN_DIR>. Input: <RUN_DIR>/findings.jsonl (one finding per line, schema /Users/quentin/Desktop/Soma/Soma_Tools/onepass/bench/ux/schema/finding.schema.json). Outputs: <RUN_DIR>/to-publish.json and <RUN_DIR>/triage.md. You may read files inside <RUN_DIR> and run `gh issue list` (read only) and nothing else: no MCP tool (never `mcp__onepass__*`), no `onepass` command, no vault or keychain access, no source code, no other network call. Write only inside <RUN_DIR>. Never create, edit or comment on an issue: publication is done by a script.

Rules (spec section 6.3):
1. Merge findings about the same problem: same platform, screen and element, and the same problem in substance. A persona finding and a grid finding on the same element become one finding with both evidences (union of the evidence lists, steps and persona of the persona finding) and the higher severity. The same problem on two platforms stays two findings; mention the other platform in `observed` of each.
2. Do not compute fingerprints; publish.mjs does (sha1 of platform, screen, element, category and normalized title, first 12 hex characters). Dedupe against GitHub is also done by publish.mjs. Your one exception: to find out if a problem already has an issue, run
   gh issue list --label ux-bench --state all --json number,state,title,body
   and read the marker `<!-- ux-bench:fp=<fingerprint> -->` in each body. When a merged finding is clearly the same problem as an existing issue but would get a different fingerprint (title worded differently), reword its `title` so it normalizes to the same text as the issue's title (only valid when platform, screen, element and category also equal the issue's; otherwise do not reuse), and record the issue number, the old and new title and the reason in triage.md ("fingerprint reuse"). Do this only when you are sure.
3. Drop findings without evidence, findings whose evidence file is missing, and findings that only restate a rule without showing it broken. List each dropped finding in triage.md with the reason.
4. Keep security findings (category security, or text about a secret in clear, origin, pairing, crypto) in the output unchanged: publish.mjs holds them back into security.md. Never move them to another category, never soften them.
5. Keep every field of the schema. Evidence paths stay relative to <RUN_DIR>. Do not invent evidence, steps or environment.

to-publish.json is a JSON array of merged findings, each valid against the schema. triage.md lists: the merges (which inputs became which output), the fingerprint reuses with the reason, the dropped findings with the reason, counts (input, output, dropped, security). Validate to-publish.json with the validator one-liner of the persona brief adapted to a JSON array (each element through validateFinding and checkEvidence from /Users/quentin/Desktop/Soma/Soma_Tools/onepass/scripts/ux-bench/lib/findings.mjs). Reply with the counts.
````

Check `to-publish.json` exists and is a JSON array before step 6. If triage fails, rerun it once; if it fails again, skip publication, tell Quentin, and still run teardown.

### 6. Publication

Decide the mode as in Arguments. Then, sandbox off (it needs the network and `gh`):

```bash
node "$REPO/scripts/ux-bench/publish.mjs" --run <runDir> --dry-run     # default, and the first pass
node "$REPO/scripts/ux-bench/publish.mjs" --run <runDir>               # real publication: only as the gate above allows
```

It reads `<runDir>/to-publish.json`, always writes drafts to `<runDir>/drafts/`, writes `security.md` and `published.json` and appends the summary to `report.md`. Exit codes: 0 ok, 1 stopped (the report says why; `published.json` is written after each issue, so rerun the same command to continue), 4 `gh` not authenticated or offline (drafts are kept; tell Quentin to run `gh auth login` and rerun `node "$REPO/scripts/ux-bench/publish.mjs" --run <runDir>`).

When the gate says stop (no `--publish`, or first publishing pass): do not run the real command. Show the drafts summary and, if `--publish` was given, ask Quentin to confirm in chat; run the real command only after an explicit yes. Teardown runs in every case.

### 7. Teardown

```bash
"$REPO/scripts/ux-bench/teardown.sh" <runDir>
```

Sandbox off. Always run it, also when an earlier step failed, and also when you stop early on a dry run. It shuts `Cleon` down, quits the Mac app, stops the extension driver and Chromium, and removes the lock. Idempotent, safe to run twice.

## Final message

Short, in the language Quentin writes in (French by default). It contains:

- The run id, sha, platforms run, platforms BLOCKED (with the reason from `report.md`), sessions that failed or ran out of budget, the P5 seed.
- Issues created and issues commented, one line each with the link and the title (from `published.json`). In a dry run: the number of drafts, the path `<runDir>/drafts/`, and the question "publish for real?".
- Dropped findings count (from `triage.md`) and invalid findings count.
- Security findings held back: the count and the path `<runDir>/security.md`. Remind Quentin that they follow `SECURITY.md`, never a public issue. If the count is 0, say so in one word.
- Paths: `<runDir>/report.md`, and the grid scores line of the worst screens.
- `gh` not authenticated (exit 4): say it, with the rerun command.
