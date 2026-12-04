//! Per-item agent policy (spec 2026-12-04, OP-38): how AI agents may use
//! one item through the MCP server. Which agents, tools, programs and
//! sites; whether each use asks or an approval may open a grant, how long
//! that grant lives, how many uses it covers and how many unattended uses
//! an hour the item allows; and when the owner last revoked agent access.
//!
//! Every field only narrows what the vault scopes and the grants already
//! allow: [`AgentPolicy::default`] behaves exactly like no policy, and no
//! value can remove an approval or stretch a grant past its usual limit.
//! The model reads no clock.
//!
//! Sealed in a fourth trailer of the item (see `vault::encode_item`), as
//! [`AgentPolicyTrailer`]: a later version adds a variant, which an older
//! build cannot read and keeps as [`AgentPolicySlot::Unreadable`] (agents
//! refused, bytes written back unchanged).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Most entries of each list.
pub const MAX_POLICY_ENTRIES: usize = 32;
/// Longest entry of a list, in characters.
pub const MAX_POLICY_ENTRY_CHARS: usize = 128;
/// Shortest and longest grant lifetime, in seconds (the grants' own cap).
pub const MIN_GRANT_TTL_SECS: u32 = 60;
pub const MAX_GRANT_TTL_SECS: u32 = 3600;
/// Most uses one grant may cover, and most unattended uses per hour.
pub const MAX_POLICY_COUNT: u32 = 1000;

/// A tool an agent calls. Postcard encodes variants by index: only append
/// (pinned by `model::wire_tests`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AgentTool {
    RunWithSecrets,
    FillTemplate,
    RevealSecret,
    TotpCode,
    FillInBrowser,
}

impl AgentTool {
    /// Every tool, in order.
    pub const ALL: [AgentTool; 5] = [
        AgentTool::RunWithSecrets,
        AgentTool::FillTemplate,
        AgentTool::RevealSecret,
        AgentTool::TotpCode,
        AgentTool::FillInBrowser,
    ];

    /// The MCP tool name.
    pub fn name(self) -> &'static str {
        match self {
            AgentTool::RunWithSecrets => "run_with_secrets",
            AgentTool::FillTemplate => "fill_template",
            AgentTool::RevealSecret => "reveal_secret",
            AgentTool::TotpCode => "totp_code",
            AgentTool::FillInBrowser => "fill_in_browser",
        }
    }

    /// The tool named `name`, if it is one an item policy governs.
    pub fn from_name(name: &str) -> Option<AgentTool> {
        AgentTool::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// The owner's rules for agents on one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    /// Agents may not use the item at all.
    pub blocked: bool,
    /// Each use is asked: no grant is checked or stored.
    pub every_use: bool,
    /// Longest grant, in seconds.
    pub grant_ttl_secs: Option<u32>,
    /// Uses one grant covers, the approved one included.
    pub grant_max_uses: Option<u32>,
    /// Grant-covered (unattended) uses of the item per hour.
    pub rate_per_hour: Option<u32>,
    /// Verified client ids allowed; empty: any paired client.
    pub clients: Vec<String>,
    /// Tools allowed; empty: any tool the vault scopes allow.
    pub tools: Vec<AgentTool>,
    /// Programs `run_with_secrets` may run: a path (with `/`) or a file
    /// name; empty: any.
    pub programs: Vec<String>,
    /// Sites `fill_in_browser` may fill: a host and its subdomains; empty:
    /// any site the item matches.
    pub hosts: Vec<String>,
    /// Grants created at or before this instant are void.
    pub revoked_at: Option<OffsetDateTime>,
    /// Last edit of the policy.
    pub updated_at: OffsetDateTime,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        AgentPolicy {
            blocked: false,
            every_use: false,
            grant_ttl_secs: None,
            grant_max_uses: None,
            rate_per_hour: None,
            clients: Vec::new(),
            tools: Vec::new(),
            programs: Vec::new(),
            hosts: Vec::new(),
            revoked_at: None,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }
}

/// The sealed form. Only append variants: an older build refuses a newer
/// one and keeps its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentPolicyTrailer {
    V1(AgentPolicy),
}

/// The policy of an item as this build sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AgentPolicySlot {
    /// No policy: the vault scopes and the usual grants apply.
    #[default]
    None,
    /// A policy this build reads.
    Set(AgentPolicy),
    /// A policy written by a newer build: agents are refused, and the
    /// sealed bytes are written back unchanged.
    Unreadable(Vec<u8>),
}

/// What an agent asks of one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRequest<'a> {
    /// The verified client id (code identity), never a declared name.
    pub client_id: &'a str,
    pub tool: AgentTool,
    /// `run_with_secrets`: the resolved program path, `None` when the
    /// workspace could not resolve it.
    pub program: Option<&'a str>,
    /// `fill_in_browser`: the page host.
    pub host: Option<&'a str>,
}

/// Why a policy refused a request. Never carries the allowed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDenial {
    Blocked,
    Client,
    Tool,
    Program,
    Host,
    Unreadable,
}

impl PolicyDenial {
    /// The machine-readable reason.
    pub fn reason(self) -> &'static str {
        match self {
            PolicyDenial::Blocked => "blocked",
            PolicyDenial::Client => "client",
            PolicyDenial::Tool => "tool",
            PolicyDenial::Program => "program",
            PolicyDenial::Host => "host",
            PolicyDenial::Unreadable => "unreadable",
        }
    }
}

/// What an approval may leave behind for a request, once every item's
/// policy admitted it. [`GrantShape::default`] is the usual behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantShape {
    /// A grant may be checked and stored.
    pub remember: bool,
    pub ttl_secs: Option<u32>,
    pub max_uses: Option<u32>,
    pub rate_per_hour: Option<u32>,
    /// Unix seconds: grants created at or before are void.
    pub revoked_at: Option<i64>,
}

impl Default for GrantShape {
    fn default() -> Self {
        GrantShape {
            remember: true,
            ttl_secs: None,
            max_uses: None,
            rate_per_hour: None,
            revoked_at: None,
        }
    }
}

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

impl GrantShape {
    /// The strictest of `self` and `other`, field by field.
    pub fn tighten(self, other: GrantShape) -> GrantShape {
        GrantShape {
            remember: self.remember && other.remember,
            ttl_secs: min_opt(self.ttl_secs, other.ttl_secs),
            max_uses: min_opt(self.max_uses, other.max_uses),
            rate_per_hour: min_opt(self.rate_per_hour, other.rate_per_hour),
            revoked_at: self.revoked_at.max(other.revoked_at),
        }
    }

    /// Whether a grant created at `created_at`, already used `uses` times,
    /// still covers a use at `now` (all Unix seconds).
    pub fn grant_covers(&self, created_at: i64, uses: u32, now: i64) -> GrantVerdict {
        if !self.remember {
            return GrantVerdict::NotRemembered;
        }
        if self.revoked_at.is_some_and(|r| created_at <= r) {
            return GrantVerdict::Revoked;
        }
        if self
            .ttl_secs
            .is_some_and(|t| now.saturating_sub(created_at) >= i64::from(t))
        {
            return GrantVerdict::Expired;
        }
        if self.max_uses.is_some_and(|m| uses >= m) {
            return GrantVerdict::Expired;
        }
        GrantVerdict::Covers
    }
}

/// What [`GrantShape::grant_covers`] says of a live grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantVerdict {
    Covers,
    /// The policy forbids remembering: the grant is ignored.
    NotRemembered,
    /// Revoked by the owner on the item.
    Revoked,
    /// Past the item's lifetime or use count.
    Expired,
}

/// `host` equals `entry` or is a subdomain of it (ASCII, case ignored).
fn host_matches(host: &str, entry: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let entry = entry.trim_end_matches('.').to_ascii_lowercase();
    !entry.is_empty()
        && (host == entry
            || host
                .strip_suffix(entry.as_str())
                .is_some_and(|rest| rest.ends_with('.')))
}

/// `program` (a resolved path) matches `entry`: the same path when the
/// entry holds a `/`, else the same file name.
fn program_matches(program: &str, entry: &str) -> bool {
    if entry.contains('/') {
        program == entry
    } else {
        program.rsplit('/').next() == Some(entry)
    }
}

/// A list entry as stored: trimmed, without control characters, cut.
fn clean_entry(s: &str) -> String {
    let kept: String = s.chars().filter(|c| !c.is_control()).collect();
    kept.trim().chars().take(MAX_POLICY_ENTRY_CHARS).collect()
}

fn clean_list(list: &[String], lower: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in list {
        let mut c = clean_entry(e);
        if lower {
            c = c.trim_end_matches('.').to_ascii_lowercase();
        }
        if !c.is_empty() && !out.contains(&c) {
            out.push(c);
        }
    }
    out.truncate(MAX_POLICY_ENTRIES);
    out
}

/// Why a policy was refused by [`AgentPolicy::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyInvalid {
    GrantTtl,
    GrantMaxUses,
    RatePerHour,
    TooManyEntries,
    EntryTooLong,
}

impl AgentPolicy {
    /// The policy as stored: entries trimmed, hosts lowercase, empty and
    /// duplicate entries dropped, lists cut at [`MAX_POLICY_ENTRIES`],
    /// numbers clamped into their ranges.
    pub fn normalize(&self) -> AgentPolicy {
        let mut tools = self.tools.clone();
        tools.sort();
        tools.dedup();
        let clamp = |v: Option<u32>, lo: u32, hi: u32| v.map(|n| n.clamp(lo, hi));
        AgentPolicy {
            blocked: self.blocked,
            every_use: self.every_use,
            grant_ttl_secs: clamp(self.grant_ttl_secs, MIN_GRANT_TTL_SECS, MAX_GRANT_TTL_SECS),
            grant_max_uses: clamp(self.grant_max_uses, 1, MAX_POLICY_COUNT),
            rate_per_hour: clamp(self.rate_per_hour, 1, MAX_POLICY_COUNT),
            clients: clean_list(&self.clients, false),
            tools,
            programs: clean_list(&self.programs, false),
            hosts: clean_list(&self.hosts, true),
            revoked_at: self.revoked_at,
            updated_at: self.updated_at,
        }
    }

    /// Refuses a policy [`Self::normalize`] would have to clamp or cut
    /// (the owner never gets a silently different rule).
    pub fn validate(&self) -> Result<(), PolicyInvalid> {
        let within = |v: Option<u32>, lo: u32, hi: u32| v.is_none_or(|n| (lo..=hi).contains(&n));
        if !within(self.grant_ttl_secs, MIN_GRANT_TTL_SECS, MAX_GRANT_TTL_SECS) {
            return Err(PolicyInvalid::GrantTtl);
        }
        if !within(self.grant_max_uses, 1, MAX_POLICY_COUNT) {
            return Err(PolicyInvalid::GrantMaxUses);
        }
        if !within(self.rate_per_hour, 1, MAX_POLICY_COUNT) {
            return Err(PolicyInvalid::RatePerHour);
        }
        for list in [&self.clients, &self.programs, &self.hosts] {
            if list.len() > MAX_POLICY_ENTRIES {
                return Err(PolicyInvalid::TooManyEntries);
            }
            if list
                .iter()
                .any(|e| e.chars().count() > MAX_POLICY_ENTRY_CHARS)
            {
                return Err(PolicyInvalid::EntryTooLong);
            }
        }
        Ok(())
    }

    /// The grant shape of this policy, or why `req` is refused.
    pub fn admit(&self, req: &AgentRequest<'_>) -> Result<GrantShape, PolicyDenial> {
        if self.blocked {
            return Err(PolicyDenial::Blocked);
        }
        if !self.clients.is_empty() && !self.clients.iter().any(|c| c == req.client_id) {
            return Err(PolicyDenial::Client);
        }
        if !self.tools.is_empty() && !self.tools.contains(&req.tool) {
            return Err(PolicyDenial::Tool);
        }
        if req.tool == AgentTool::RunWithSecrets && !self.programs.is_empty() {
            let ok = req
                .program
                .is_some_and(|p| self.programs.iter().any(|e| program_matches(p, e)));
            if !ok {
                return Err(PolicyDenial::Program);
            }
        }
        if req.tool == AgentTool::FillInBrowser && !self.hosts.is_empty() {
            let ok = req
                .host
                .is_some_and(|h| self.hosts.iter().any(|e| host_matches(h, e)));
            if !ok {
                return Err(PolicyDenial::Host);
            }
        }
        Ok(GrantShape {
            remember: !self.every_use,
            ttl_secs: self.grant_ttl_secs,
            max_uses: self.grant_max_uses,
            rate_per_hour: self.rate_per_hour,
            revoked_at: self.revoked_at.map(OffsetDateTime::unix_timestamp),
        })
    }

    /// True when the policy says nothing beyond the defaults (a revocation
    /// time is something).
    pub fn is_default(&self) -> bool {
        AgentPolicy {
            updated_at: OffsetDateTime::UNIX_EPOCH,
            ..self.clone()
        } == AgentPolicy::default()
    }
}

impl AgentPolicySlot {
    /// The grant shape for `req`, or why it is refused. No policy admits
    /// everything with the usual shape.
    pub fn admit(&self, req: &AgentRequest<'_>) -> Result<GrantShape, PolicyDenial> {
        match self {
            AgentPolicySlot::None => Ok(GrantShape::default()),
            AgentPolicySlot::Set(p) => p.admit(req),
            AgentPolicySlot::Unreadable(_) => Err(PolicyDenial::Unreadable),
        }
    }

    /// The readable policy, if any.
    pub fn policy(&self) -> Option<&AgentPolicy> {
        match self {
            AgentPolicySlot::Set(p) => Some(p),
            _ => None,
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, AgentPolicySlot::None)
    }

    /// Voids every grant created up to `now`: sets `revoked_at` (never
    /// earlier than it was), creating a default policy when there is none.
    /// An unreadable policy is left alone (`false`): this build cannot
    /// write it back changed.
    pub fn revoke(&mut self, now: OffsetDateTime) -> bool {
        match self {
            AgentPolicySlot::Unreadable(_) => false,
            AgentPolicySlot::None => {
                *self = AgentPolicySlot::Set(AgentPolicy {
                    revoked_at: Some(now),
                    updated_at: now,
                    ..AgentPolicy::default()
                });
                true
            }
            AgentPolicySlot::Set(p) => {
                p.revoked_at = Some(p.revoked_at.map_or(now, |r| r.max(now)));
                p.updated_at = now;
                true
            }
        }
    }
}

/// The policy to keep when two versions of an item meet in a sync merge:
/// the winner's, with the later `revoked_at` of both sides, so a
/// revocation survives a concurrent edit.
pub fn merge_agent_policy(winner: &AgentPolicySlot, loser: &AgentPolicySlot) -> AgentPolicySlot {
    let lost = loser.policy().and_then(|p| p.revoked_at);
    match (winner, lost) {
        (_, None) | (AgentPolicySlot::Unreadable(_), _) => winner.clone(),
        (AgentPolicySlot::None, Some(r)) => AgentPolicySlot::Set(AgentPolicy {
            revoked_at: Some(r),
            updated_at: r,
            ..AgentPolicy::default()
        }),
        (AgentPolicySlot::Set(p), Some(r)) => {
            let mut p = p.clone();
            p.revoked_at = Some(p.revoked_at.map_or(r, |w| w.max(r)));
            AgentPolicySlot::Set(p)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const CLAUDE: &str = "team:ABCDE12345:com.anthropic.claude-code";

    fn req(tool: AgentTool) -> AgentRequest<'static> {
        AgentRequest {
            client_id: CLAUDE,
            tool,
            program: None,
            host: None,
        }
    }

    fn run(program: Option<&'static str>) -> AgentRequest<'static> {
        AgentRequest {
            program,
            ..req(AgentTool::RunWithSecrets)
        }
    }

    fn fill(host: &'static str) -> AgentRequest<'static> {
        AgentRequest {
            host: Some(host),
            ..req(AgentTool::FillInBrowser)
        }
    }

    #[test]
    fn no_policy_and_default_policy_change_nothing() {
        for t in AgentTool::ALL {
            assert_eq!(
                AgentPolicySlot::None.admit(&req(t)),
                Ok(GrantShape::default())
            );
            assert_eq!(
                AgentPolicy::default().admit(&req(t)),
                Ok(GrantShape::default())
            );
        }
        assert!(AgentPolicy::default().is_default());
        let g = GrantShape::default();
        assert_eq!(g.grant_covers(0, 900, 3599), GrantVerdict::Covers);
    }

    #[test]
    fn blocked_refuses_every_tool() {
        let p = AgentPolicy {
            blocked: true,
            ..AgentPolicy::default()
        };
        for t in AgentTool::ALL {
            assert_eq!(p.admit(&req(t)), Err(PolicyDenial::Blocked));
        }
        assert!(!p.is_default());
    }

    #[test]
    fn unreadable_refuses() {
        let s = AgentPolicySlot::Unreadable(vec![9, 9]);
        assert_eq!(
            s.admit(&req(AgentTool::RevealSecret)),
            Err(PolicyDenial::Unreadable)
        );
    }

    #[test]
    fn clients_match_the_verified_id_exactly() {
        let p = AgentPolicy {
            clients: vec![CLAUDE.into()],
            ..AgentPolicy::default()
        };
        assert!(p.admit(&req(AgentTool::RevealSecret)).is_ok());
        let other = AgentRequest {
            client_id: "team:ABCDE12345:com.anthropic.claude-code-evil",
            ..req(AgentTool::RevealSecret)
        };
        assert_eq!(p.admit(&other), Err(PolicyDenial::Client));
    }

    #[test]
    fn tools_list_restricts() {
        let p = AgentPolicy {
            tools: vec![AgentTool::RunWithSecrets],
            ..AgentPolicy::default()
        };
        assert!(p.admit(&run(Some("/usr/bin/stripe"))).is_ok());
        assert_eq!(
            p.admit(&req(AgentTool::RevealSecret)),
            Err(PolicyDenial::Tool)
        );
        assert_eq!(p.admit(&fill("a.com")), Err(PolicyDenial::Tool));
    }

    #[test]
    fn programs_match_by_name_or_path_and_only_bind_commands() {
        let p = AgentPolicy {
            programs: vec!["stripe".into(), "/opt/bin/gh".into()],
            ..AgentPolicy::default()
        };
        assert!(p.admit(&run(Some("/usr/local/bin/stripe"))).is_ok());
        assert!(p.admit(&run(Some("/opt/bin/gh"))).is_ok());
        assert_eq!(
            p.admit(&run(Some("/usr/bin/gh"))),
            Err(PolicyDenial::Program)
        );
        assert_eq!(
            p.admit(&run(Some("/usr/bin/curl"))),
            Err(PolicyDenial::Program)
        );
        assert_eq!(
            p.admit(&run(Some("/tmp/stripe-wrapper"))),
            Err(PolicyDenial::Program)
        );
        // A program the workspace could not resolve matches nothing.
        assert_eq!(p.admit(&run(None)), Err(PolicyDenial::Program));
        // Other tools are not bound by programs.
        assert!(p.admit(&req(AgentTool::FillTemplate)).is_ok());
    }

    #[test]
    fn hosts_match_subdomains_and_only_bind_fills() {
        let p = AgentPolicy {
            hosts: vec!["github.com".into()],
            ..AgentPolicy::default()
        };
        assert!(p.admit(&fill("github.com")).is_ok());
        assert!(p.admit(&fill("Gist.GitHub.com")).is_ok());
        assert_eq!(p.admit(&fill("evilgithub.com")), Err(PolicyDenial::Host));
        assert_eq!(
            p.admit(&fill("github.com.evil.io")),
            Err(PolicyDenial::Host)
        );
        let no_host = req(AgentTool::FillInBrowser);
        assert_eq!(p.admit(&no_host), Err(PolicyDenial::Host));
        assert!(p.admit(&run(Some("/bin/true"))).is_ok());
    }

    #[test]
    fn shape_carries_the_grant_rules() {
        let p = AgentPolicy {
            every_use: true,
            grant_ttl_secs: Some(600),
            grant_max_uses: Some(5),
            rate_per_hour: Some(20),
            revoked_at: Some(datetime!(2026-12-04 10:00 UTC)),
            ..AgentPolicy::default()
        };
        let s = p.admit(&req(AgentTool::FillTemplate)).unwrap();
        assert!(!s.remember);
        assert_eq!(s.ttl_secs, Some(600));
        assert_eq!(s.max_uses, Some(5));
        assert_eq!(s.rate_per_hour, Some(20));
        assert_eq!(
            s.revoked_at,
            Some(datetime!(2026-12-04 10:00 UTC).unix_timestamp())
        );
    }

    #[test]
    fn tighten_keeps_the_strictest() {
        let a = GrantShape {
            remember: true,
            ttl_secs: Some(600),
            max_uses: None,
            rate_per_hour: Some(50),
            revoked_at: Some(10),
        };
        let b = GrantShape {
            remember: false,
            ttl_secs: Some(900),
            max_uses: Some(3),
            rate_per_hour: None,
            revoked_at: Some(20),
        };
        let t = a.tighten(b);
        assert_eq!(
            t,
            GrantShape {
                remember: false,
                ttl_secs: Some(600),
                max_uses: Some(3),
                rate_per_hour: Some(50),
                revoked_at: Some(20),
            }
        );
        assert_eq!(a.tighten(b), b.tighten(a));
        assert_eq!(GrantShape::default().tighten(a), a);
    }

    #[test]
    fn grant_covers_follows_the_shape() {
        let s = GrantShape {
            remember: true,
            ttl_secs: Some(600),
            max_uses: Some(5),
            rate_per_hour: None,
            revoked_at: Some(1000),
        };
        assert_eq!(s.grant_covers(1000, 0, 1001), GrantVerdict::Revoked);
        assert_eq!(s.grant_covers(1001, 0, 1601), GrantVerdict::Expired);
        assert_eq!(s.grant_covers(1001, 0, 1600), GrantVerdict::Covers);
        assert_eq!(s.grant_covers(1001, 5, 1002), GrantVerdict::Expired);
        assert_eq!(s.grant_covers(1001, 4, 1002), GrantVerdict::Covers);
        let never = GrantShape {
            remember: false,
            ..s
        };
        assert_eq!(
            never.grant_covers(1001, 0, 1002),
            GrantVerdict::NotRemembered
        );
    }

    #[test]
    fn normalize_and_validate() {
        let p = AgentPolicy {
            grant_ttl_secs: Some(5),
            grant_max_uses: Some(0),
            rate_per_hour: Some(5000),
            clients: vec!["  a ".into(), "a".into(), "".into()],
            tools: vec![
                AgentTool::TotpCode,
                AgentTool::RunWithSecrets,
                AgentTool::TotpCode,
            ],
            programs: vec!["stripe\n".into()],
            hosts: vec!["GitHub.COM.".into(), "github.com".into()],
            ..AgentPolicy::default()
        };
        assert_eq!(p.validate(), Err(PolicyInvalid::GrantTtl));
        let n = p.normalize();
        assert_eq!(n.grant_ttl_secs, Some(60));
        assert_eq!(n.grant_max_uses, Some(1));
        assert_eq!(n.rate_per_hour, Some(1000));
        assert_eq!(n.clients, ["a"]);
        assert_eq!(n.tools, [AgentTool::RunWithSecrets, AgentTool::TotpCode]);
        assert_eq!(n.programs, ["stripe"]);
        assert_eq!(n.hosts, ["github.com"]);
        assert_eq!(n.validate(), Ok(()));
        let many = AgentPolicy {
            hosts: (0..33).map(|i| format!("h{i}.com")).collect(),
            ..AgentPolicy::default()
        };
        assert_eq!(many.validate(), Err(PolicyInvalid::TooManyEntries));
        assert_eq!(many.normalize().hosts.len(), MAX_POLICY_ENTRIES);
        let long = AgentPolicy {
            programs: vec!["x".repeat(129)],
            ..AgentPolicy::default()
        };
        assert_eq!(long.validate(), Err(PolicyInvalid::EntryTooLong));
        for (bad, why) in [
            (
                AgentPolicy {
                    grant_max_uses: Some(1001),
                    ..AgentPolicy::default()
                },
                PolicyInvalid::GrantMaxUses,
            ),
            (
                AgentPolicy {
                    rate_per_hour: Some(0),
                    ..AgentPolicy::default()
                },
                PolicyInvalid::RatePerHour,
            ),
        ] {
            assert_eq!(bad.validate(), Err(why));
        }
    }

    #[test]
    fn revoke_sets_or_creates_and_never_moves_back() {
        let t1 = datetime!(2026-12-04 10:00 UTC);
        let t0 = datetime!(2026-12-04 09:00 UTC);
        let mut s = AgentPolicySlot::None;
        assert!(s.revoke(t1));
        let p = s.policy().unwrap().clone();
        assert_eq!(p.revoked_at, Some(t1));
        assert!(!p.blocked && !p.every_use);
        assert!(s.revoke(t0));
        assert_eq!(s.policy().unwrap().revoked_at, Some(t1));
        let mut u = AgentPolicySlot::Unreadable(vec![1]);
        assert!(!u.revoke(t1));
        assert_eq!(u, AgentPolicySlot::Unreadable(vec![1]));
    }

    #[test]
    fn merge_keeps_the_latest_revocation() {
        let t1 = datetime!(2026-12-04 10:00 UTC);
        let t2 = datetime!(2026-12-04 11:00 UTC);
        let revoked = |t| {
            AgentPolicySlot::Set(AgentPolicy {
                revoked_at: Some(t),
                ..AgentPolicy::default()
            })
        };
        let blocked = AgentPolicySlot::Set(AgentPolicy {
            blocked: true,
            revoked_at: Some(t1),
            ..AgentPolicy::default()
        });
        let m = merge_agent_policy(&blocked, &revoked(t2));
        let p = m.policy().unwrap();
        assert!(p.blocked);
        assert_eq!(p.revoked_at, Some(t2));
        assert_eq!(merge_agent_policy(&revoked(t2), &blocked), revoked(t2));
        let m = merge_agent_policy(&AgentPolicySlot::None, &revoked(t1));
        assert_eq!(m.policy().unwrap().revoked_at, Some(t1));
        assert_eq!(
            merge_agent_policy(&AgentPolicySlot::None, &AgentPolicySlot::None),
            AgentPolicySlot::None
        );
        let u = AgentPolicySlot::Unreadable(vec![7]);
        assert_eq!(merge_agent_policy(&u, &revoked(t2)), u);
    }

    #[test]
    fn trailer_round_trips() {
        let p = AgentPolicy {
            every_use: true,
            tools: vec![AgentTool::FillInBrowser],
            hosts: vec!["github.com".into()],
            revoked_at: Some(datetime!(2026-12-04 10:00 UTC)),
            updated_at: datetime!(2026-12-04 10:00 UTC),
            ..AgentPolicy::default()
        };
        let bytes = postcard::to_allocvec(&AgentPolicyTrailer::V1(p.clone())).unwrap();
        let back: AgentPolicyTrailer = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(back, AgentPolicyTrailer::V1(p));
        // A later variant is refused, never misread.
        let mut v2 = bytes.clone();
        v2[0] = 1;
        assert!(postcard::from_bytes::<AgentPolicyTrailer>(&v2).is_err());
    }

    #[test]
    fn tool_names() {
        for t in AgentTool::ALL {
            assert_eq!(AgentTool::from_name(t.name()), Some(t));
        }
        assert_eq!(AgentTool::from_name("create_login"), None);
    }
}
