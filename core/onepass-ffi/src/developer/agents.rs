//! The agent identity manager (agent identity spec 2026-11-29): every paired
//! client as one identity with its code identity, scopes, lease, live grants,
//! open connections and last activity; suspending, revoking and stopping
//! agents; the signed roster sent to the phones and the orders they send
//! back.
//!
//! Nothing here is stored: the view is computed from the signed registry,
//! the grants, the signed audit log and the open sessions of this process
//! ([`GuardState::live`]).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use onepass_guard::missions::MissionEnd;
use onepass_guard::{
    AuditRecord, ClientRecord, LeaseState, Revoke, Surface, SystemClock, sanitize_for_display,
    verify_log,
};
use serde::{Deserialize, Serialize};

use super::admin::{
    FfiGrant, GuardState, LiveConnection, audit_admin_on, edit_registry, guard_state, lock, norm,
    revoke, signed_id, surface_name,
};
use super::agent_missions::{
    FfiMissionView, end_all_missions, end_lapsed_missions, end_mission, mission_view,
};
use super::{AUDIT_FILE, CLIENTS_FILE, SessionSigner, data_dir, guard_account_id, guard_error};
use crate::error::{OnePassError, invalid};
use crate::remote::{FfiApproverKeys, FfiNotice, FfiNoticeKind, FfiSealedRequest};
use crate::session::Session;

/// Default lease of a new pairing or a renewal, in days (spec 3.1).
pub const DEFAULT_LEASE_DAYS: u32 = 30;
/// The lease lengths the settings offer.
pub const LEASE_DAY_CHOICES: [u32; 4] = [1, 7, 30, 90];
/// How far back the activity count looks.
const ACTIVITY_WINDOW_SECS: i64 = 30 * 86_400;
/// Most agents a roster carries (the body list limit of `remote`).
pub(crate) const MAX_ROSTER_AGENTS: usize = 63;
/// Most bytes of roster lines; above, the missions' request texts are left
/// out, then their sites cut (`roster_lines`). The sealed body is padded to
/// the next power of two, so it must stay under 32 KiB to seal in 32 KiB;
/// keys and signature add a few KiB, well under the 64 KiB message limit of
/// `remote`.
const ROSTER_TEXT_BUDGET: usize = 30 * 1024;

/// The lease of new pairings and renewals, in seconds (set by the app).
static LEASE_SECS: AtomicI64 = AtomicI64::new(DEFAULT_LEASE_DAYS as i64 * 86_400);

/// The lease of new pairings and renewals.
pub(crate) fn lease_secs() -> i64 {
    LEASE_SECS.load(Ordering::Relaxed)
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Sets the lease of new pairings and renewals: one of
/// [`LEASE_DAY_CHOICES`], else the default.
#[uniffi::export]
pub fn set_agent_lease_days(days: u32) {
    let days = if LEASE_DAY_CHOICES.contains(&days) {
        days
    } else {
        DEFAULT_LEASE_DAYS
    };
    LEASE_SECS.store(i64::from(days) * 86_400, Ordering::Relaxed);
}

/// The lease lengths offered, in days.
#[uniffi::export]
pub fn agent_lease_day_choices() -> Vec<u32> {
    LEASE_DAY_CHOICES.to_vec()
}

/// Where a lease stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FfiLeaseState {
    /// Paired before leases existed: no end.
    Unbounded,
    Active,
    Expired,
}

impl From<LeaseState> for FfiLeaseState {
    fn from(s: LeaseState) -> Self {
        match s {
            LeaseState::Unbounded => FfiLeaseState::Unbounded,
            LeaseState::Active { .. } => FfiLeaseState::Active,
            LeaseState::Expired { .. } => FfiLeaseState::Expired,
        }
    }
}

/// The scopes of an agent on one vault.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAgentScope {
    pub vault_id: String,
    /// The vault's name, as this session knows it (the id when unknown).
    pub vault_name: String,
    pub scopes: Vec<String>,
}

/// One agent: a paired client seen as an identity.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAgent {
    /// Code identity (`team:...`, `platform:...`, `adhoc:...`).
    pub id: String,
    /// `mcp` or `ssh`.
    pub surface: String,
    pub label: String,
    /// The system vouches for its code (platform or team identity).
    pub signed: bool,
    /// The verified code identity in one line (team and identifier, or
    /// path).
    pub code: String,
    pub paired_at: i64,
    pub lease_granted_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
    pub lease_state: FfiLeaseState,
    /// MCP: scopes per vault.
    pub scopes: Vec<FfiAgentScope>,
    /// SSH: the key fingerprints it may use; `None` = every key.
    pub ssh_keys: Option<Vec<String>>,
    /// Its live grants.
    pub grants: Vec<FfiGrant>,
    /// Sessions open right now in this process's servers.
    pub connections: u32,
    /// Its last line in the signed audit log.
    pub last_activity_at: Option<i64>,
    pub last_action: Option<String>,
    /// Its lines in the last 30 days.
    pub actions_30d: u32,
    /// Its live mission (agent fill missions spec 3.2).
    pub mission: Option<FfiMissionView>,
}

/// The code identity of a record in one line.
fn code_line(code: &serde_json::Value, id: &str) -> String {
    let s = |k: &str| code.get(k).and_then(|v| v.as_str()).unwrap_or_default();
    let line = match s("kind") {
        "team" => format!("{} ({})", s("identifier"), s("team_id")),
        "platform" => s("identifier").to_owned(),
        "adhoc" | "unsigned" => s("path").to_owned(),
        _ => id.to_owned(),
    };
    sanitize_for_display(if line.is_empty() { id } else { &line })
}

/// Last activity per client id from the verified audit log: time, action
/// and number of lines in the activity window.
fn activity(dir: &Path, signer: &SessionSigner, now: i64) -> HashMap<String, (i64, String, u32)> {
    let mut out: HashMap<String, (i64, String, u32)> = HashMap::new();
    let path = dir.join(AUDIT_FILE);
    if !path.exists() {
        return out;
    }
    let Ok(verified) = verify_log(&path, signer) else {
        return out;
    };
    for AuditRecord { ts, entry, .. } in verified.records {
        let Some(id) = entry.client_id else { continue };
        let Ok(at) =
            time::OffsetDateTime::parse(&ts, &time::format_description::well_known::Rfc3339)
        else {
            continue;
        };
        let at = at.unix_timestamp();
        let e = out.entry(id).or_insert((at, entry.action.clone(), 0));
        if at >= e.0 {
            e.0 = at;
            e.1 = entry.action.clone();
        }
        if now - at <= ACTIVITY_WINDOW_SECS {
            e.2 += 1;
        }
    }
    out
}

/// Open sessions per client id.
fn connections(state: &GuardState) -> HashMap<(String, String), u32> {
    let mut out = HashMap::new();
    for c in lock(&state.live).values() {
        *out.entry((surface_name(c.surface), c.client_id.clone()))
            .or_insert(0) += 1;
    }
    out
}

/// Registers an open session of a server for `client_id`; returns its
/// number for [`unregister_live`].
pub(crate) fn register_live(
    state: &GuardState,
    surface: Surface,
    client_id: &str,
    close: Box<dyn Fn() + Send>,
) -> u64 {
    let id = state.live_next.fetch_add(1, Ordering::SeqCst) + 1;
    lock(&state.live).insert(
        id,
        LiveConnection {
            surface,
            client_id: client_id.to_owned(),
            close,
        },
    );
    id
}

pub(crate) fn unregister_live(state: &GuardState, id: u64) {
    lock(&state.live).remove(&id);
}

/// Ends the open sessions of `client_id` (every session when `None`);
/// returns how many.
pub(crate) fn close_live(state: &GuardState, client_id: Option<&str>) -> usize {
    let ended: Vec<LiveConnection> = {
        let mut live = lock(&state.live);
        let ids: Vec<u64> = live
            .iter()
            .filter(|(_, c)| client_id.is_none_or(|id| c.client_id == id))
            .map(|(n, _)| *n)
            .collect();
        ids.iter().filter_map(|n| live.remove(n)).collect()
    };
    for c in &ended {
        (c.close)();
    }
    ended.len()
}

/// One vault's scopes in a roster line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct FfiRosterScope {
    pub vault_name: String,
    pub scopes: Vec<String>,
}

/// What the phone shows of one agent (a line of the signed roster). No
/// secret, no vault data: names, scopes, dates, counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct FfiRosterAgent {
    pub id: String,
    pub surface: String,
    pub label: String,
    pub signed: bool,
    pub code: String,
    pub paired_at: i64,
    #[serde(default)]
    pub lease_expires_at: Option<i64>,
    pub lease_state: FfiLeaseState,
    #[serde(default)]
    pub scopes: Vec<FfiRosterScope>,
    #[serde(default)]
    pub grants: u32,
    #[serde(default)]
    pub connections: u32,
    #[serde(default)]
    pub last_activity_at: Option<i64>,
    #[serde(default)]
    pub last_action: Option<String>,
    /// Its live mission; the request text only while the Mac holds it.
    #[serde(default)]
    pub mission: Option<FfiMissionView>,
}

impl FfiRosterAgent {
    fn of(a: &FfiAgent) -> Self {
        FfiRosterAgent {
            id: a.id.clone(),
            surface: a.surface.clone(),
            label: a.label.clone(),
            signed: a.signed,
            code: a.code.clone(),
            paired_at: a.paired_at,
            lease_expires_at: a.lease_expires_at,
            lease_state: a.lease_state,
            scopes: a
                .scopes
                .iter()
                .map(|s| FfiRosterScope {
                    vault_name: s.vault_name.clone(),
                    scopes: s.scopes.clone(),
                })
                .collect(),
            grants: u32::try_from(a.grants.len()).unwrap_or(u32::MAX),
            connections: a.connections,
            last_activity_at: a.last_activity_at,
            last_action: a.last_action.clone(),
            mission: a.mission.clone(),
        }
    }

    /// A roster line read on the phone, cleaned for display.
    pub(crate) fn parse(json: &str) -> Option<Self> {
        let mut a: FfiRosterAgent = serde_json::from_str(json).ok()?;
        a.label = sanitize_for_display(&a.label);
        a.code = sanitize_for_display(&a.code);
        a.mission = a.mission.map(FfiMissionView::sanitized);
        Some(a)
    }
}

/// What `apply_agent_order` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiAgentOrderOutcome {
    /// Applied (the agent was suspended, revoked, its mission closed, or
    /// every agent stopped).
    Applied,
    /// Not an agent order (`Lock`, `ForgetUnlock`): nothing done here.
    NotAnOrder,
    /// The agent is not paired on this Mac, or has no mission to close
    /// (nothing to do).
    UnknownAgent,
}

#[uniffi::export]
impl Session {
    /// Every paired client as an agent, verified, sorted by label.
    pub fn agents(self: Arc<Self>, data_dir_path: String) -> Result<Vec<FfiAgent>, OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let account = guard_account_id(&self)?;
        let state = guard_state(&dir, &account);
        let signer = SessionSigner(self.clone());
        let reg = lock(&state.loader)
            .load(&dir.join(CLIENTS_FILE), &signer, &account)
            .map_err(guard_error)?;
        let grants = lock(&state.grants)
            .list(&signer, &SystemClock)
            .map_err(guard_error)?;
        let now = now_unix();
        // A mission ends with its agent's lease.
        end_lapsed_missions(&self, &dir, &state, &reg.clients, now);
        let activity = activity(&dir, &signer, now);
        let open = connections(&state);
        let vaults: HashMap<String, String> = self.with(|repo| {
            Ok(repo
                .vaults()?
                .into_iter()
                .map(|v| (norm(&v.id.to_string()), v.meta.name.clone()))
                .collect())
        })?;
        let mut out: Vec<FfiAgent> = reg
            .clients
            .iter()
            .map(|c| {
                let mut a = agent_of(c, now, &grants, &activity, &open, &vaults);
                if c.surface == Surface::Mcp {
                    a.mission = mission_view(&state.missions, &signer, &c.id, now);
                }
                a
            })
            .collect();
        out.sort_by_key(|a| a.label.to_lowercase());
        Ok(out)
    }

    /// Suspends `client_id` (spec 3.3): its lease ends now, its grants are
    /// revoked, its open sessions end. `origin`: where it was asked (`mac`
    /// or `phone:<device_id>`), for the audit log.
    pub fn suspend_agent(
        self: Arc<Self>,
        data_dir_path: String,
        client_id: String,
        origin: Option<String>,
    ) -> Result<(), OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let account = guard_account_id(&self)?;
        let now = now_unix();
        let state = guard_state(&dir, &account);
        // The mission first: once the lease reads as ended, the server's
        // lease hook would end it as `lease_ended`.
        end_mission(
            &self,
            &dir,
            &state,
            &client_id,
            MissionEnd::Suspended,
            origin.clone(),
        );
        let mut found = false;
        edit_registry(&self, &data_dir_path, |reg| {
            for c in reg.clients.iter_mut().filter(|c| c.id == client_id) {
                c.expire_lease(now);
                found = true;
            }
            Ok(())
        })?;
        if !found {
            return Err(OnePassError::NotFound);
        }
        lock(&state.loader).apply_suspensions(now, Some(&client_id));
        revoke(&self, &dir, &account, Revoke::Client(client_id.clone()))?;
        close_live(&state, Some(&client_id));
        audit_admin_on(
            &self,
            &dir,
            "client_suspended",
            Some(&client_id),
            None,
            origin,
            "allowed",
        );
        Ok(())
    }

    /// Revokes `client_id` (spec 3.3): unpaired, grants revoked, open
    /// sessions ended.
    pub fn revoke_agent(
        self: Arc<Self>,
        data_dir_path: String,
        client_id: String,
        origin: Option<String>,
    ) -> Result<(), OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let account = guard_account_id(&self)?;
        let now = now_unix();
        let mut unpaired = None;
        edit_registry(&self, &data_dir_path, |reg| {
            if reg.clients.iter().any(|c| c.id == client_id) {
                unpaired = Some(reg.unpair(&client_id, now));
            }
            Ok(())
        })?;
        let Some(u) = unpaired else {
            return Err(OnePassError::NotFound);
        };
        let state = guard_state(&dir, &account);
        {
            let mut loader = lock(&state.loader);
            let generation = loader.generation_seen;
            loader.apply_unpairs(generation, &[u]);
        }
        revoke(&self, &dir, &account, Revoke::Client(client_id.clone()))?;
        close_live(&state, Some(&client_id));
        end_mission(
            &self,
            &dir,
            &state,
            &client_id,
            MissionEnd::Revoked,
            origin.clone(),
        );
        audit_admin_on(
            &self,
            &dir,
            "client_unpaired",
            Some(&client_id),
            None,
            origin,
            "allowed",
        );
        Ok(())
    }

    /// The kill switch (spec 3.3): every lease ends now (unbounded ones
    /// included), every grant is revoked, every open session ends. Returns
    /// the number of sessions ended.
    pub fn stop_all_agents(
        self: Arc<Self>,
        data_dir_path: String,
        origin: Option<String>,
    ) -> Result<u32, OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let account = guard_account_id(&self)?;
        let now = now_unix();
        let state = guard_state(&dir, &account);
        // The missions first, so the lease hook cannot end them as
        // `lease_ended`.
        end_all_missions(&self, &dir, &state, MissionEnd::StopAll, origin.clone());
        // In memory first: even if the registry write fails, this process
        // serves nobody until a renewal.
        lock(&state.loader).apply_suspensions(now, None);
        let ended = close_live(&state, None);
        edit_registry(&self, &data_dir_path, |reg| {
            for c in &mut reg.clients {
                c.expire_lease(now);
            }
            Ok(())
        })?;
        revoke(&self, &dir, &account, Revoke::All)?;
        audit_admin_on(&self, &dir, "agents_stopped", None, None, origin, "allowed");
        Ok(u32::try_from(ended).unwrap_or(u32::MAX))
    }

    /// Puts a lease on an agent paired before leases existed (spec 3.1),
    /// of the configured length from now.
    pub fn limit_agent_lease(
        self: Arc<Self>,
        data_dir_path: String,
        client_id: String,
    ) -> Result<(), OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let now = now_unix();
        let mut found = false;
        edit_registry(&self, &data_dir_path, |reg| {
            for c in reg
                .clients
                .iter_mut()
                .filter(|c| c.id == client_id && c.lease_expires_at.is_none())
            {
                c.grant_lease(now, lease_secs());
                found = true;
            }
            Ok(())
        })?;
        if !found {
            return Err(OnePassError::NotFound);
        }
        audit_admin_on(
            &self,
            &dir,
            "client_lease_limited",
            Some(&client_id),
            None,
            Some("mac".into()),
            "allowed",
        );
        Ok(())
    }

    /// Renews the lease of `client_id` for the configured length, after
    /// the owner's approval (`origin`: where it was given). The app checks
    /// presence before calling this from its settings.
    pub fn renew_agent_lease(
        self: Arc<Self>,
        data_dir_path: String,
        client_id: String,
        origin: Option<String>,
    ) -> Result<(), OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        renew(&self, &dir, &data_dir_path, &client_id, origin)
    }

    /// Mac side: applies an agent order the phone sent (opened by
    /// `RemoteUnlocker::open_remote_notice`), with the phone as origin.
    pub fn apply_agent_order(
        self: Arc<Self>,
        data_dir_path: String,
        notice: FfiNotice,
    ) -> Result<FfiAgentOrderOutcome, OnePassError> {
        let origin = Some(format!("phone:{}", notice.from));
        let result = match (notice.kind, notice.client_id) {
            (FfiNoticeKind::StopAllAgents, _) => self
                .stop_all_agents(data_dir_path, origin)
                .map(|_| FfiAgentOrderOutcome::Applied),
            (FfiNoticeKind::SuspendAgent, Some(id)) => self
                .suspend_agent(data_dir_path, id, origin)
                .map(|()| FfiAgentOrderOutcome::Applied),
            (FfiNoticeKind::RevokeAgent, Some(id)) => self
                .revoke_agent(data_dir_path, id, origin)
                .map(|()| FfiAgentOrderOutcome::Applied),
            (FfiNoticeKind::CloseMission, Some(id)) => match notice.mission_id {
                Some(mission) => self
                    .close_agent_mission(data_dir_path, id, mission, origin)
                    .map(|()| FfiAgentOrderOutcome::Applied),
                None => Err(invalid("agent order")),
            },
            (
                FfiNoticeKind::SuspendAgent
                | FfiNoticeKind::RevokeAgent
                | FfiNoticeKind::CloseMission,
                None,
            ) => Err(invalid("agent order")),
            _ => Ok(FfiAgentOrderOutcome::NotAnOrder),
        };
        match result {
            Err(OnePassError::NotFound) => Ok(FfiAgentOrderOutcome::UnknownAgent),
            other => other,
        }
    }

    /// Mac side: the signed roster of this Mac's agents for the phone
    /// `phone` (spec 4.1), at most 63 agents (most recent activity first).
    pub fn seal_agent_roster(
        self: Arc<Self>,
        keys: FfiApproverKeys,
        data_dir_path: String,
        phone: String,
    ) -> Result<FfiSealedRequest, OnePassError> {
        let agents = self.clone().agents(data_dir_path)?;
        self.seal_roster_of(keys, &phone, agents)
    }
}

impl Session {
    /// [`Session::seal_agent_roster`] for the agents given (tests build
    /// rosters of any size with it). At most 63 agents, most recent activity
    /// first; the lines are fitted to the message size ([`roster_lines`]).
    #[doc(hidden)]
    pub fn seal_roster_of(
        &self,
        keys: FfiApproverKeys,
        phone: &str,
        mut agents: Vec<FfiAgent>,
    ) -> Result<FfiSealedRequest, OnePassError> {
        agents.sort_by_key(|a| std::cmp::Reverse(a.last_activity_at.unwrap_or(a.paired_at)));
        agents.truncate(MAX_ROSTER_AGENTS);
        let details = roster_lines(&agents)?;
        crate::remote::seal_roster(self, keys, phone, details)
    }
}

/// Sites a roster line keeps of a long mission when the roster must shrink,
/// in turn.
const ROSTER_SITE_STEPS: [usize; 3] = [3, 1, 0];

/// The roster lines of `agents`, within [`ROSTER_TEXT_BUDGET`]: whole first;
/// then without the request texts; then with fewer sites per mission (the
/// first ones kept, the rest counted in `more_sites`).
fn roster_lines(agents: &[FfiAgent]) -> Result<Vec<(String, String)>, OnePassError> {
    let mut lines: Vec<FfiRosterAgent> = agents.iter().map(FfiRosterAgent::of).collect();
    let encode = |lines: &[FfiRosterAgent]| {
        lines
            .iter()
            .map(|l| {
                serde_json::to_string(l)
                    .map(|j| ("agent".to_owned(), j))
                    .map_err(|_| invalid("agent roster"))
            })
            .collect::<Result<Vec<_>, _>>()
    };
    let fits = |d: &[(String, String)]| {
        d.iter().map(|(k, j)| k.len() + j.len() + 4).sum::<usize>() <= ROSTER_TEXT_BUDGET
    };
    let details = encode(&lines)?;
    if fits(&details) {
        return Ok(details);
    }
    for m in lines.iter_mut().filter_map(|l| l.mission.as_mut()) {
        m.user_request = None;
    }
    let mut details = encode(&lines)?;
    for keep in ROSTER_SITE_STEPS {
        if fits(&details) {
            return Ok(details);
        }
        for m in lines.iter_mut().filter_map(|l| l.mission.as_mut()) {
            if m.sites.len() > keep {
                let cut = u32::try_from(m.sites.len() - keep).unwrap_or(u32::MAX);
                m.more_sites = m.more_sites.saturating_add(cut);
                m.sites.truncate(keep);
            }
        }
        details = encode(&lines)?;
    }
    if fits(&details) {
        Ok(details)
    } else {
        Err(invalid("agent roster"))
    }
}

/// The lease renewal itself: a new lease from now, in the file and in this
/// process's memory, and its audit line.
pub(crate) fn renew(
    session: &Arc<Session>,
    dir: &Path,
    data_dir_path: &str,
    client_id: &str,
    origin: Option<String>,
) -> Result<(), OnePassError> {
    let now = now_unix();
    let mut found = false;
    edit_registry(session, data_dir_path, |reg| {
        for c in reg.clients.iter_mut().filter(|c| c.id == client_id) {
            c.grant_lease(now, lease_secs());
            found = true;
        }
        Ok(())
    })?;
    if !found {
        return Err(OnePassError::NotFound);
    }
    if let Ok(account) = guard_account_id(session) {
        lock(&guard_state(dir, &account).loader).note_renewal(client_id, now);
    }
    audit_admin_on(
        session,
        dir,
        "client_lease_renewed",
        Some(client_id),
        None,
        origin,
        "allowed",
    );
    Ok(())
}

fn agent_of(
    c: &ClientRecord,
    now: i64,
    grants: &[onepass_guard::Grant],
    activity: &HashMap<String, (i64, String, u32)>,
    open: &HashMap<(String, String), u32>,
    vaults: &HashMap<String, String>,
) -> FfiAgent {
    let last = activity.get(&c.id);
    FfiAgent {
        id: c.id.clone(),
        surface: surface_name(c.surface),
        label: sanitize_for_display(&c.label),
        signed: signed_id(&c.id),
        code: code_line(&c.code, &c.id),
        paired_at: c.paired_at,
        lease_granted_at: c.lease_granted_at,
        lease_expires_at: c.lease_expires_at,
        lease_state: c.lease_state(now).into(),
        scopes: c
            .mcp_scopes
            .iter()
            .flatten()
            .map(|(v, s)| {
                let id = norm(v);
                FfiAgentScope {
                    vault_name: vaults.get(&id).cloned().unwrap_or_else(|| id.clone()),
                    vault_id: id,
                    scopes: s.iter().cloned().collect(),
                }
            })
            .collect(),
        ssh_keys: c
            .ssh_keys
            .as_ref()
            .map(|k: &BTreeSet<String>| k.iter().cloned().collect()),
        grants: grants
            .iter()
            .filter(|g| g.client_id == c.id && g.surface == c.surface)
            .map(|g| FfiGrant {
                id: g.id.clone(),
                client_id: g.client_id.clone(),
                surface: surface_name(g.surface),
                action: g.action.clone(),
                vault_id: g.vault_id.as_deref().map(norm),
                created_at: g.created_at,
                expires_at: g.expires_at,
            })
            .collect(),
        connections: open
            .get(&(surface_name(c.surface), c.id.clone()))
            .copied()
            .unwrap_or(0),
        last_activity_at: last.map(|l| l.0),
        last_action: last.map(|l| l.1.clone()),
        actions_30d: last.map_or(0, |l| l.2),
        mission: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_lines_name_the_identity() {
        let team =
            serde_json::json!({"kind": "team", "team_id": "ABCDE", "identifier": "com.x.agent"});
        assert_eq!(
            code_line(&team, "team:ABCDE:com.x.agent"),
            "com.x.agent (ABCDE)"
        );
        let adhoc = serde_json::json!({"kind": "adhoc", "path": "/usr/local/bin/tool"});
        assert_eq!(code_line(&adhoc, "adhoc:aa"), "/usr/local/bin/tool");
        assert_eq!(
            code_line(&serde_json::json!({}), "unsigned:x"),
            "unsigned:x"
        );
    }

    #[test]
    fn lease_days_are_one_of_the_choices() {
        set_agent_lease_days(7);
        assert_eq!(lease_secs(), 7 * 86_400);
        set_agent_lease_days(13);
        assert_eq!(lease_secs(), i64::from(DEFAULT_LEASE_DAYS) * 86_400);
    }

    #[test]
    fn live_sessions_close_by_client() {
        let state = guard_state(Path::new("/tmp/agents-test-live"), "acc");
        let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mk = |c: &Arc<std::sync::atomic::AtomicUsize>| {
            let c = c.clone();
            Box::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            }) as Box<dyn Fn() + Send>
        };
        let a = register_live(&state, Surface::Mcp, "a", mk(&closed));
        register_live(&state, Surface::Mcp, "a", mk(&closed));
        register_live(&state, Surface::Mcp, "b", mk(&closed));
        assert_eq!(connections(&state)[&("mcp".to_owned(), "a".to_owned())], 2);
        unregister_live(&state, a);
        assert_eq!(close_live(&state, Some("a")), 1);
        assert_eq!(close_live(&state, None), 1);
        assert_eq!(closed.load(Ordering::SeqCst), 2);
        assert!(lock(&state.live).is_empty());
    }
}
