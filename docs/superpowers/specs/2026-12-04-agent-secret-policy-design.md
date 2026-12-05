# Agent secret policy: per-item rules for AI agents using Cleon over MCP (OP-38)

Date: 2026-12-04. Status: built on branch `feat/agent-policy`, PR open, not merged.
Builds on: `2026-10-26-mcp-ssh-hardening-design.md` (paired clients, scopes, grants, limits,
signed audit), `2026-11-14-key-usage-log-design.md` (per-item key-use log),
`2026-11-29-agent-identity-design.md` (agent leases) and
`2026-11-29-agent-action-approval-design.md` (`request_approval`).

Quentin was away and asked for decisions to be taken: every open question is settled below as
`Ruling: decision - why - cost if wrong`, always the most prudent and reversible option.

## 1. Goal

The owner sets, on one secret (an API credential, a login, any item), how AI agents may use it
through the MCP server:

- whether agents may use it at all;
- which agents (verified client identity), which tools, which programs (`run_with_secrets`) and
  which sites (`fill_in_browser`);
- whether every use asks, or an approval may open a grant, and then the grant's lifetime, the
  number of uses it covers and an hourly cap on uses nobody approved one by one;
- a readable journal of the item's uses (the existing key-use log);
- one gesture that voids every grant on the item, on every Mac.

Success: the owner marks the Stripe key "each use asks, only Claude Code, only `stripe`". An agent
calling `run_with_secrets` with `curl` is refused before any prompt; with `stripe` it is asked
every time, even if the owner answers "allow for 15 min". On another key, "grant: 10 min, 5 uses":
the sixth call within ten minutes asks again. "Revoke agent access" on the iPhone voids the live
grants on that item on every Mac at the next call.

## 2. Where it stood (2026-12-04)

- Vault scopes (`metadata`, `use`, `fill`, `write`, `totp`, `reveal`) live in the signed MCP
  policy (`onepass-mcp/src/policy.rs`) and the paired client's scopes (`clients.json`): they are
  per vault, never per item.
- `approve` (`onepass-mcp/src/tools/secrets.rs`) checks the audit log, rate limits, then a live
  grant for exactly this request and client (`grants.json`, `onepass-guard/src/grants.rs`), else
  prompts. `AllowFor(d)` stores a grant of at most 60 min covering the exact request (argv, cwd,
  resolved references, program identity). `reveal_secret`, `totp_code`, `create_login` and
  `request_approval` never remember; interpreters and `reprompt` items never remember.
- Each use is logged on the item (`KeyUseTrailer`) and in the signed audit log.
- Nothing lets the owner say "this key, never by agents", "only this agent", "only this program",
  or "never a 60 min window on this one". Revoking grants is per client or all, never per item.

## 3. Model (`onepass-core/src/model/agent_policy.rs`)

```rust
/// Only append (postcard index).
pub enum AgentTool { RunWithSecrets, FillTemplate, RevealSecret, TotpCode, FillInBrowser }

pub struct AgentPolicy {
    pub blocked: bool,                 // agents may not use the item at all
    pub every_use: bool,               // no grant: each use is asked
    pub grant_ttl_secs: Option<u32>,   // longest grant, 60..=3600
    pub grant_max_uses: Option<u32>,   // uses one grant covers, approved one included, 1..=1000
    pub rate_per_hour: Option<u32>,    // grant-covered uses per hour on this item, 1..=1000
    pub clients: Vec<String>,          // verified client ids; empty = any paired client
    pub tools: Vec<AgentTool>,         // empty = any tool the vault scopes allow
    pub programs: Vec<String>,         // run_with_secrets programs; empty = any
    pub hosts: Vec<String>,            // fill_in_browser sites; empty = any the item matches
    pub revoked_at: Option<OffsetDateTime>, // grants created at or before are void
    pub updated_at: OffsetDateTime,
}

pub enum AgentPolicySlot { None, Set(AgentPolicy), Unreadable(Vec<u8>) }
```

`AgentPolicy::default()` (every list empty, every option `None`, both flags `false`) behaves
exactly like no policy. Every field only narrows: there is no way to express "no approval" or
"longer than 60 min". The model reads no clock.

`AgentPolicySlot::admit(&AgentRequest { client_id, tool, program, host })` returns either a
`PolicyDenial` (`Blocked`, `Client`, `Tool`, `Program`, `Host`, `Unreadable`) or a `GrantShape`
`{ remember, ttl_secs, max_uses, rate_per_hour, revoked_at }`. Several items in one request
(`run_with_secrets` with two keys) combine with `GrantShape::tighten`: the strictest of each.

Matching:

- `clients`: exact match on the verified client id (`ClientContext::client_id`, the code identity
  the registry pairs), never the name the client declares at `initialize`.
- `programs`: an entry with a `/` must equal the resolved program path; otherwise it must equal
  its file name. A program the workspace cannot resolve matches nothing.
- `hosts`: lowercase ASCII; the page host equals the entry or ends with `.` + entry.
- `normalize()` trims, lowercases hosts, drops empty and duplicate entries, cuts lists at 32
  entries of 128 characters, clamps the numbers into their ranges. The FFI refuses a policy that
  `normalize` would change in meaning (out of range, too many entries) instead of silently fixing
  it.

Ruling: hosts constrain `fill_in_browser` only - `run_with_secrets` hands the value to a process
that may call any host, and binding it would need a network proxy - cost if wrong: a later
`hosts` rule for commands needs the proxy, the field stays.

Ruling: programs constrain `run_with_secrets` only - `fill_template` writes a file, it runs
nothing - cost if wrong: none, the tool list already blocks `fill_template`.

## 4. Storage: a fourth sealed trailer, synced with the item

`vault::encode_item` writes the policy after the `KeyUseTrailer`, as postcard of
`AgentPolicyTrailer::V1(AgentPolicy)`, and forces the three earlier trailers (even empty) when it
does. An item without a policy is written byte for byte as before. `Item` skips the field in its
serde form: the MCP and the CLI never list it through `get_item`.

- A trailer present that this build cannot read (a `V2`, damage) gives
  `AgentPolicySlot::Unreadable(bytes)`: agents are refused on that item (`Unreadable`), the app
  shows "set by a newer version", and the bytes are written back unchanged on the next save, so
  this build never drops a newer policy.
- An unreadable earlier trailer hides the policy (their end is unknown): the item behaves as if it
  had none.

Ruling: synced in the item, not in the Mac's signed `mcp-policy.json` - the owner edits the rule
where the secret is, on the iPhone too, and every Mac that serves agents applies it; anyone who can
write the item can already read the secret, so the item is the right trust boundary - cost if
wrong: a shared-vault member can loosen a restriction back to the defaults (never beyond them),
and a build older than this one drops the trailer when it saves the item (same accepted trade-off
as the key-use log); moving the rule to the signed local file is a new reader in one place.

Ruling: a policy edit is a real edit (`updated_at` bumped, last writer wins in a sync conflict)
except `revoked_at`, which merges as the maximum of both sides - a revocation must survive a
concurrent edit of the item - cost if wrong: none.

`Repo::send` (a copy shared by link) drops the policy, as it drops the key-use log.

## 5. Enforcement in the MCP server

Order of the checks, unchanged before and after: arguments, pairing, visibility, vault scope,
then **item policy**, then `approve` (audit usable, rate limits, grants, prompt), strong
authentication, action. A request the item policy refuses never reaches the approver and reads no
value.

| Tool | Request the policy sees |
|---|---|
| `run_with_secrets` | each referenced item; program = resolved identity path |
| `fill_template` | each referenced item |
| `reveal_secret` | the item |
| `totp_code` | the item |
| `fill_in_browser` | the item; host = the page host |
| `create_login`, `generate_password`, `request_approval`, metadata tools | no item policy |

A refusal is the named error `agent_policy: <reason>` (`blocked`, `client`, `tool`, `program`,
`host`, `unreadable`), audit outcome `agent_policy`, decision `policy`. It never names the
allowed clients, programs or hosts.

Grant shaping inside `approve_admitted`, through `Call::grant_shape`:

- `remember = false` (`every_use`): no grant is checked or stored.
- A live grant is treated as revoked when `created_at <= revoked_at`, as expired when
  `now - created_at >= ttl_secs` or when its `uses >= max_uses`, and refused to the prompt when
  the item's uses in the last hour across the live grants reach `rate_per_hour`. Each case logs
  `grant_revoked` or `grant_expired` like today, then asks.
- A remembered use is counted in the grant (`GrantStore::consume`: `uses += 1`, the use time and
  the item ids, under the file's exclusive lock). If the count cannot be written the use is not
  remembered: the user is asked.
- `AllowFor(d)` stores a grant of `min(d, 60 min, ttl_secs)`, then counts the approved use.

Ruling: the rate cap counts only grant-covered uses - a use a human approved one by one is already
bounded by the human and by the existing prompt limit, and the count lives in the signed grants
file, so a deleted or restored file means no grant and a prompt, never a fresh budget - cost if
wrong: approved uses are not capped, which is the owner's own decision each time.

Ruling: `grant_max_uses` counts the approved use - "5 uses" means five calls in all - cost if
wrong: one use fewer than the owner expected.

`onepass-guard` changes: `Grant` gains `uses`, `items` and `use_times`, omitted when empty, so a
file without them is unchanged. An older build that reads a file holding them refuses the whole
file (`deny_unknown_fields`) and sees no grant: it asks. `use_times` keeps the last hour, 1000 at
most.

## 6. Revocation in one gesture

"Revoke agent access" on the item (`Session::revoke_item_agent_access`) sets
`revoked_at = now` (creating a default policy if none) and saves. The MCP server reads the item at
every call, so every Mac that has the item (locally, or once synced) voids every older grant
covering it at the next call, even grants it never counted.

Ruling: the revocation lives in the item, no new `Revoke::Item` selector in `grants.json` - the
selector travels in signed control notifications whose untagged format older servers would
refuse, and the item is read at every call anyway - cost if wrong: a Mac that has not synced the
item yet keeps honouring the grant until it does (grants last 60 min at most).

"Block agents" (`blocked = true`) is the stronger switch on the same screen.

## 7. FFI and apps

- `FfiAgentPolicy { state: Unset | Set | Unreadable, blocked, every_use, grant_ttl_secs,
  grant_max_uses, rate_per_hour, clients, tools: [FfiAgentTool], programs, hosts,
  revoked_at, updated_at }`.
- `Session::item_agent_policy(vault, item)`, `set_item_agent_policy(vault, item, policy)`
  (validates, bumps `updated_at`, keeps `revoked_at`), `clear_item_agent_policy` (back to
  "no policy"), `revoke_item_agent_access`.
- `ffi_item_to_core` keeps the stored policy when the app saves the item, as it keeps the key-use
  log.
- Apple app, item detail, new section "Agents IA" below "Utilisation": a summary line ("Chaque
  usage demandé", "Bloqué", "Autorisation 10 min, 5 usages", "Comme le coffre"), an editor sheet
  (switches, steppers, lists with add and remove), "Révoquer l'accès des agents" (confirmation)
  and the existing journal right above. Shown on iPhone, iPad, Mac and visionOS, editable only
  where the item is.

## 8. Out of scope

- Agent spending cards (a virtual card an agent can spend with, capped per merchant): needs a
  card issuer (Stripe Issuing, Lithic) and a KYC'd program. Not built; noted for later.
- Binding `run_with_secrets` to network hosts (needs an egress proxy).
- Policies on SSH keys used by the SSH agent (same model would apply; the SSH agent has its own
  confirmation path).
- `rotate_secret` (PR #21, not merged) is not covered: once merged, add it to `AgentTool` and the
  table above.

## 9. Tests

- Core model: default equals no policy, each denial, matching rules, `tighten`, `normalize`,
  merge of `revoked_at`, postcard round trip and enum indexes pinned.
- Wire: an item without policy encodes as before; a policy forces the earlier trailers; an
  unreadable trailer gives `Unreadable` and is written back unchanged.
- Rebase: a revocation survives a concurrent edit that wins.
- Guard: `consume` counts and persists, `Revoke::Item`, an older file still reads.
- MCP: each tool refused for each denial before any prompt or value read; `every_use` never
  remembers; TTL cap; max uses; rate cap; `revoked_at` voids an older grant; no policy behaves as
  before (existing suites unchanged).
- FFI: get, set (validation), clear, revoke, and an app save keeps the policy.
