# Cleon: approve an agent's actions on your iPhone (git push, deploys, migrations)

Coding agents such as Claude Code or Codex run commands that cannot be undone: a push to `main`, a production deploy, a database migration, a cloud command. Cleon can stop chosen commands until you approve them on your Mac or iPhone, with the same proof as a request for a secret: a notification, the exact command on the approval screen, a four-letter code that the agent shows too, Face ID (or Touch ID on the Mac), and a signed line in the audit log that names where you approved. Nothing approves itself: there is no "always allow" and no remembered approval.

This guide covers the `onepass approve` command, the `request_approval` MCP tool, and the two ready hooks in `scripts/agent-approval/`.

## What you need

- Cleon on the Mac, with the MCP server on (Settings > Développeur).
- To approve from the iPhone: the iPhone set up as an approver (Settings > Développeur > Approuver depuis l'iPhone).
- The program that asks must be paired with Cleon, like any MCP client. A signed program (Claude Code, `git` from Apple's tools) gets a pairing prompt the first time. Its lease must be current (see "Agents" in the settings).

## The command

```bash
onepass approve --action "git push origin main" --detail "Dépôt=cleon" --wait
```

- `--action <text>`: the exact command, as it will run (200 characters at most). Never put a secret in it.
- `--detail <label>=<value>`: extra lines on the approval screen (12 at most).
- `--reason <text>`: one sentence on why.
- `--wait`: waits for your answer (the default). `--timeout <seconds>`: 10 to 600, 120 by default.
- `--socket <path>`: the app's socket, when not the default.

The code to compare appears on stderr ("Approuve sur ton Mac ou ton iPhone, code kqmt") and on the approval screen.

| Exit code | Meaning |
|---|---|
| 0 | Approved |
| 1 | Refused (or Face ID / Touch ID failed) |
| 2 | No answer in time |
| 3 | Cleon refused to ask: program not paired, lease ended, too many requests |
| 64 | Wrong arguments |
| 69 | Cleon is not running, not reachable, or locked |

`onepass approve` finds Cleon's relay (`ONEPASS_MCP_RELAY`, else `/Applications/Cleon.app/Contents/Helpers/onepass-mcp`, else `~/Applications/...`) and runs it in its place, so Cleon sees the program that called it. The relay itself takes the same arguments: `onepass-mcp approve ...`.

## The MCP tool

An agent connected to Cleon's MCP server can ask by itself:

```
request_approval { action: "vercel deploy --prod", details: [{label: "Projet", value: "site"}], reason: "release 1.4" }
```

It returns `{approved: true, approved_on: "mac" | "phone:<device>"}`, or the error "denied by the user". No vault scope is needed: pairing and a current lease are enough. Each call asks again.

An agent that asks for itself can only get a yes on the text it sent. To protect a command whatever the agent says, use a hook: the hook sends the real command.

## Git: approve pushes to protected branches

```bash
cp scripts/agent-approval/git-pre-push .git/hooks/pre-push
```

Or for every repository, from a folder the agent cannot write to:

```bash
git config --global core.hooksPath ~/.config/cleon/git-hooks
```

(with the script copied there as `pre-push`).

- Protected branches: `git config cleon.approve.branches "main master"` (the default).
- Tags too: `git config cleon.approve.tags true`.
- A push that is not a fast-forward is shown with `--force`; a branch deletion as `git push origin :main`.
- A refusal, no answer, or Cleon unreachable stops the push. Git's own option to skip hooks still works when you type it yourself.

## Claude Code: approve chosen commands

In `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/path/to/scripts/agent-approval/claude-pretooluse"}]}
    ]
  }
}
```

The hook compares each Bash command with a list of patterns. The defaults cover a push to `main` or `master`, a forced push, `vercel --prod`, `az`, `kubectl apply|delete`, `terraform apply|destroy`, `supabase db push`, `prisma migrate deploy`, `alembic upgrade`, `rails db:migrate`, `stripe` (except `stripe listen`), `npm publish`, `cargo publish`, `fly deploy`, `gcloud` and `aws`. Your own list goes in `~/.config/cleon/approve-patterns`, one regular expression per line (`#` starts a comment); it replaces the defaults.

- A match asks Cleon. Approved: the command goes on to Claude Code's usual permission check (Cleon's yes never allows it in Claude Code's place). Refused: Claude Code blocks the call and shows the reason.
- No match: the command passes without a question.
- It fails closed: Cleon unreachable, or an answer it does not know, blocks the command.

## What the audit log keeps

Each request writes one signed line: `action = external_action`, the first word of the command (the program, for example `git`) and a fingerprint `sha256:<16 hex>` of the full text, the decision and where you answered. The full text is not written, because a command can hold a token. To check which command was approved, compute the fingerprint again from your shell history.

## Limits

- A hook is a file of yours: an agent that can write to `.git/hooks` or to Claude Code's settings can remove it. Keep hooks in a folder outside the repository (`core.hooksPath`) and keep those settings out of the agent's reach.
- The text shown is the text sent. Only a hook sends the real command; an agent's own `request_approval` proves only what it chose to show.
- Approvals do not work while Cleon is locked and the iPhone cannot unlock it remotely (exit 69).
