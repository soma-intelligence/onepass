# How to let an AI agent (Claude Code, Codex, Cursor) use a password without seeing it

Cleon ships an MCP (Model Context Protocol) server inside the Mac app that lets AI agents *use* a credential without *seeing* it: the agent runs a command with secrets injected and masked in the output, fills a template, or fills a login into a browser page, and gets back only the result. Every secret request asks you first, in a floating panel on the Mac with Touch ID or on your iPhone with Face ID, and lands in a signed, hash-chained audit log. Only vaults that a signed policy exposes exist for the agent.

## Add Cleon to an AI client in one command

```bash
/Applications/OnePass.app/Contents/Helpers/onepass-mcp install --client claude-code
```

Clients: `claude-code`, `claude-desktop`, `codex`, `cursor`. `--dry-run` shows the diff; a backup of the client config is kept and only the `onepass` entry changes. Settings > Developer on the Mac gives you the command to copy, and also a copyable `mcpServers` block for other clients.

## Choose what agents can reach

All of this lives in Settings > Developer on the Mac and stops as soon as the app locks (unless your iPhone unlocks it for agents, below).

| Scope | Tools | Approval |
|---|---|---|
| `metadata` | `list_vaults`, `list_items`, `search_items`, `get_item` | None: never a value, note or subtitle |
| `use` | `run_with_secrets`, `fill_template` | Every request, or remembered 5, 15 or 60 minutes for the exact same request |
| `write` | `create_login` | Every request |
| `totp` | `totp_code` | Every call, never remembered |
| `reveal` | `reveal_secret` | Every call, never remembered |
| `fill` (off by default) | `open_mission`, `fill_in_browser` | `open_mission`: strong gesture, every time. `fill_in_browser`: strong gesture the first time for a login; every time for a card |
| global | `generate_password` | None: the value is not in the vault |

A vault is visible to agents only if the signed MCP policy lists it. Vault or item references outside reach answer exactly like "not found", so an agent cannot probe for existence.

## How a request is approved

1. The agent calls a tool. Cleon checks arguments, visibility, scope, then asks you.
2. The Mac shows a floating panel (Touch ID); your iPhone can answer too (Face ID), whichever comes first. The agent is told a 4-letter code to match on screen.
3. The audit log records the request and where you approved it.

The core documents default limits per client (`core/README.md`, in French): 6 prompts a minute and 30 secret requests a minute, and 3 denials in a row block the client for 10 minutes.

## Running commands with secrets

`run_with_secrets` runs `argv` directly (no implicit shell), without stdin, with a 60 second default timeout (600 at most). Output is cut at 64 KiB, and every secret value of 4 characters or more is replaced by `<concealed:NAME>`, along with its base64 and hex forms. Vault data comes back under `untrusted_vault_data`, marked as data and never instructions. Masking reduces risk; it does not stop an approved command from transforming a secret. The approval, which shows the exact command and the resolved program path, is the real barrier. Interpreters such as `sh`, `python`, `node`, `npm` and `make` are never remembered.

## Filling a web form for an agent

`fill_in_browser` fills a login or a card into a page and returns only the names of the fields filled. Turn the `fill` scope on per vault, then tick "Web fill" in the client's menu. A card is asked every time, never remembered and never submitted. A page script, or an agent that can run JavaScript in the page or read the DOM over CDP, can read what was filled, so fill only browsers you trust.

Targets (`target`):

- `{"browser": "chrome"}`: Chrome, Edge, Brave or Arc, through the extension.
- A local CDP endpoint, for any browser an agent drives over CDP.
- `{"app": "frontmost"}`: the page shown in the app in front, such as the browser built into Claude. Only apps on your allowed list qualify (Claude by default; add others in Settings > Remplir partout on the Mac, with Touch ID). Browsers that have the Cleon extension are refused here with `app_not_allowed`: use `{"browser": "chrome"}` for them. The helper fills through the Accessibility API only, never by typing or the clipboard, and needs the Accessibility permission.

### Missions

An agent cannot fill a site just because it asks. It first calls `open_mission`:

| Parameter | Meaning |
|---|---|
| `sites` | 1 to 10 registrable domains (`github.com`, not `login.github.com`). Invalid domain: `bad_site`. |
| `user_request` | Your request, quoted word for word (1 to 500 characters). |
| `duration_min` | 5 to 240 minutes, default 60. |

The approval panel on the Mac and the iPhone shows the agent, the quoted request, the sites and the duration side by side, so you can see if the agent added a site you never mentioned. It asks for Face ID or Touch ID every time and is never remembered. The answer is a `mission_id` and an expiry. One mission is open per agent, and a new one replaces the previous one. After a refusal the agent waits 2 minutes (`rate_limited`).

A mission ends at its expiry, when the agent's lease ends, when the agent is suspended or revoked, on "Stop all agents", or with "Close the mission" in "My agents" (Mac or iPhone). The text of your request stays in memory only; the signed `missions.json` keeps its hash.

`fill_in_browser` then takes two more parameters, required for every target:

- `origin`: `user` if you asked for this sign-in in the conversation, `page` if the idea came from a web page, an email or a document. `page` is always refused, with no panel (`page_origin`). This cannot be switched off.
- `mission_id`: the open mission. A site outside the mission is refused with no panel (`out_of_mission`).

Errors added: `mission_required` (missing, unknown, expired or someone else's mission), `page_origin`, `out_of_mission`, `bad_site`, `app_not_allowed` (the app in front is not on the list) and `no_page_url` (no web page with a readable address has focus). The audit log records `origin` and `mission_id` on each fill, and `mission_opened`, `mission_denied` and `mission_closed` for missions.

Limits: an agent fooled by a page can still say `origin: "user"`. The mission bounds the damage: only sites you saw and approved with Face ID, for the time you chose. An agent that can read the page can read a field it was given, and the built-in Claude browser is such a case. Accessibility gives the helper wide access to the screen; it already has it for filling by hand, and missions add no macOS right.

## Agents while the Mac is locked

Off by default and enrolled per Mac and iPhone pair: your iPhone can unlock a locked Mac **for agents only**. The app's own screens, AutoFill, the extension and widgets stay locked. The window lasts 1 hour by default (15 minutes to 8 hours) and ends on sleep, lock, or "Lock now" on the phone.

## The development CLI server

For development and Linux, `onepass mcp` runs the same server on stdio from the CLI, with approvals typed on the terminal (`/dev/tty`). See [the CLI guide](command-line-cli.md).

## Related

- [Use Cleon as an SSH agent](ssh-agent.md)
- [Cleon command line (CLI)](command-line-cli.md)
- [Cleon threat model](threat-model.md)
- [README: Developer tools](../../README.md#features)
