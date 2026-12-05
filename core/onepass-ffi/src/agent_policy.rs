//! Agent policy of an item for the detail screen (spec 2026-12-04, OP-38):
//! how AI agents may use it through the MCP server, and "Revoke agent
//! access" in one gesture. The rules are enforced by the MCP server; this
//! module only reads and writes them (see `onepass_core::model::agent_policy`).

use onepass_core::model::{AgentPolicy, AgentPolicySlot, AgentTool};
use time::OffsetDateTime;

use crate::convert::{from_ts, parse_id, ts};
use crate::error::{OnePassError, invalid};
use crate::session::{Session, find_vault};

/// Whether the item has a policy this build reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAgentPolicyState {
    /// No policy: the vault scopes and the usual grants apply.
    Unset,
    Set,
    /// Written by a newer version: agents are refused on the item, and
    /// this version cannot edit it.
    Unreadable,
}

/// A tool an item policy governs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAgentTool {
    RunWithSecrets,
    FillTemplate,
    RevealSecret,
    TotpCode,
    FillInBrowser,
}

impl From<AgentTool> for FfiAgentTool {
    fn from(t: AgentTool) -> Self {
        match t {
            AgentTool::RunWithSecrets => Self::RunWithSecrets,
            AgentTool::FillTemplate => Self::FillTemplate,
            AgentTool::RevealSecret => Self::RevealSecret,
            AgentTool::TotpCode => Self::TotpCode,
            AgentTool::FillInBrowser => Self::FillInBrowser,
        }
    }
}

impl From<FfiAgentTool> for AgentTool {
    fn from(t: FfiAgentTool) -> Self {
        match t {
            FfiAgentTool::RunWithSecrets => Self::RunWithSecrets,
            FfiAgentTool::FillTemplate => Self::FillTemplate,
            FfiAgentTool::RevealSecret => Self::RevealSecret,
            FfiAgentTool::TotpCode => Self::TotpCode,
            FfiAgentTool::FillInBrowser => Self::FillInBrowser,
        }
    }
}

/// The agent policy of an item. Every field only narrows the vault scopes
/// and the usual grants; `state = Unset` with the defaults behaves exactly
/// like no policy.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAgentPolicy {
    pub state: FfiAgentPolicyState,
    /// Agents may not use the item at all.
    pub blocked: bool,
    /// Each use is asked: no grant is remembered.
    pub every_use: bool,
    /// Longest grant, seconds (60 to 3600).
    pub grant_ttl_secs: Option<u32>,
    /// Uses one grant covers, the approved one included (1 to 1000).
    pub grant_max_uses: Option<u32>,
    /// Unattended uses of the item per hour (1 to 1000).
    pub rate_per_hour: Option<u32>,
    /// Verified client ids allowed (the ids of the paired agents); empty:
    /// any paired agent.
    pub clients: Vec<String>,
    /// Tools allowed; empty: any the vault scopes allow.
    pub tools: Vec<FfiAgentTool>,
    /// Programs `run_with_secrets` may run (a file name, or a full path);
    /// empty: any.
    pub programs: Vec<String>,
    /// Sites `fill_in_browser` may fill (a host and its subdomains);
    /// empty: any the item matches.
    pub hosts: Vec<String>,
    /// Unix seconds: grants created up to then are void.
    pub revoked_at: Option<i64>,
    /// Unix seconds, 0 when unset.
    pub updated_at: i64,
}

fn to_ffi(slot: &AgentPolicySlot) -> FfiAgentPolicy {
    let (state, p) = match slot {
        AgentPolicySlot::None => (FfiAgentPolicyState::Unset, AgentPolicy::default()),
        AgentPolicySlot::Set(p) => (FfiAgentPolicyState::Set, p.clone()),
        AgentPolicySlot::Unreadable(_) => (FfiAgentPolicyState::Unreadable, AgentPolicy::default()),
    };
    FfiAgentPolicy {
        state,
        blocked: p.blocked,
        every_use: p.every_use,
        grant_ttl_secs: p.grant_ttl_secs,
        grant_max_uses: p.grant_max_uses,
        rate_per_hour: p.rate_per_hour,
        clients: p.clients,
        tools: p.tools.into_iter().map(Into::into).collect(),
        programs: p.programs,
        hosts: p.hosts,
        revoked_at: p.revoked_at.map(ts),
        updated_at: ts(p.updated_at),
    }
}

/// The core policy of `f`, normalized (lists trimmed, hosts lowercase,
/// duplicates dropped); values out of range are refused, never clamped.
fn from_ffi(f: FfiAgentPolicy) -> Result<AgentPolicy, OnePassError> {
    let p = AgentPolicy {
        blocked: f.blocked,
        every_use: f.every_use,
        grant_ttl_secs: f.grant_ttl_secs,
        grant_max_uses: f.grant_max_uses,
        rate_per_hour: f.rate_per_hour,
        clients: f.clients,
        tools: f.tools.into_iter().map(Into::into).collect(),
        programs: f.programs,
        hosts: f.hosts,
        revoked_at: f.revoked_at.map(from_ts).transpose()?,
        updated_at: OffsetDateTime::UNIX_EPOCH,
    };
    p.validate().map_err(|_| invalid("agent policy"))?;
    Ok(p.normalize())
}

#[uniffi::export]
impl Session {
    /// The item's agent policy (`state = Unset` when it has none).
    pub fn item_agent_policy(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<FfiAgentPolicy, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item = crate::session::find_item(repo, &vault, item_id)?;
            Ok(to_ffi(&item.agent_policy))
        })
    }

    /// Sets the item's agent policy; `state = Unset` clears it (back to the
    /// vault scopes and the usual grants). A revocation on record is kept.
    /// Out-of-range values are refused (`Invalid`).
    pub fn set_item_agent_policy(
        &self,
        vault_id: String,
        item_id: String,
        policy: FfiAgentPolicy,
    ) -> Result<FfiAgentPolicy, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let unset = policy.state == FfiAgentPolicyState::Unset;
        if policy.state == FfiAgentPolicyState::Unreadable {
            return Err(invalid("agent policy"));
        }
        let core = if unset { None } else { Some(from_ffi(policy)?) };
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item =
                repo.set_agent_policy(&vault, item_id, core.clone(), OffsetDateTime::now_utc())?;
            Ok(to_ffi(&item.agent_policy))
        })
    }

    /// "Revoke agent access": every grant on the item made up to now is
    /// void, on every Mac at the agent's next call once the item synced.
    pub fn revoke_item_agent_access(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<FfiAgentPolicy, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item = repo.revoke_agent_access(&vault, item_id, OffsetDateTime::now_utc())?;
            Ok(to_ffi(&item.agent_policy))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_validation() {
        let f = FfiAgentPolicy {
            state: FfiAgentPolicyState::Set,
            blocked: false,
            every_use: true,
            grant_ttl_secs: Some(600),
            grant_max_uses: Some(5),
            rate_per_hour: None,
            clients: vec![" team:X:y ".into()],
            tools: vec![FfiAgentTool::RunWithSecrets],
            programs: vec!["stripe".into()],
            hosts: vec!["GitHub.com".into()],
            revoked_at: None,
            updated_at: 0,
        };
        let p = from_ffi(f.clone()).unwrap();
        assert_eq!(p.clients, ["team:X:y"]);
        assert_eq!(p.hosts, ["github.com"]);
        let back = to_ffi(&AgentPolicySlot::Set(p));
        assert_eq!(back.tools, f.tools);
        assert_eq!(back.state, FfiAgentPolicyState::Set);
        let bad = FfiAgentPolicy {
            grant_ttl_secs: Some(10),
            ..f
        };
        assert!(from_ffi(bad).is_err());
        assert_eq!(
            to_ffi(&AgentPolicySlot::Unreadable(vec![1])).state,
            FfiAgentPolicyState::Unreadable
        );
        assert_eq!(
            to_ffi(&AgentPolicySlot::None).state,
            FfiAgentPolicyState::Unset
        );
    }
}
