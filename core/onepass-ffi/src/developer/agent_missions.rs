//! Missions in the agent identity (agent fill missions spec 2026-12-01,
//! section 3.2): a mission ends with its agent's lease, suspension,
//! revocation and "Couper tous les agents", or when the owner closes it from
//! "Mes agents" (Mac or iPhone). Each end writes its `mission_closed` line.
//!
//! The settings and the phone see the live mission of each agent: its
//! sites, its end, and the request text while this process holds it (the
//! [`MissionStore`] keeps it in memory only, from `open_mission` to the
//! mission's end; after a restart there is none). The phone keeps the texts
//! of its last roster in memory only too (`Session::roster_texts`).

use std::path::Path;
use std::sync::{Arc, Mutex};

use onepass_guard::missions::{Mission, MissionEnd, MissionStore};
use onepass_guard::{ClientRecord, LocalSigner, Surface, sanitize_for_display};
use serde::{Deserialize, Serialize};

use super::admin::{GuardState, audit_mission_closed, guard_state, lock};
use super::{SessionSigner, data_dir, guard_account_id, guard_error};
use crate::error::OnePassError;
use crate::session::Session;

/// The live mission of an agent, as the settings and the phone show it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct FfiMissionView {
    /// The mission's id (what "Fermer la mission" names).
    #[serde(default)]
    pub mission_id: String,
    /// The sites (eTLD+1) the agent may get logins filled on (on the phone,
    /// a long list may be cut: see `more_sites`).
    pub sites: Vec<String>,
    /// Sites left out of `sites` to keep the roster within its size.
    #[serde(default)]
    pub more_sites: u32,
    /// End of the mission, seconds since the Unix epoch.
    pub expires_at: i64,
    /// The user's request as the agent quoted it, while the Mac's process
    /// (and on the phone, the phone's process) still holds it; never on
    /// disk: `None` after a restart.
    #[serde(default)]
    pub user_request: Option<String>,
}

// By hand: the request text never reaches a debug print.
impl std::fmt::Debug for FfiMissionView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiMissionView")
            .field("mission_id", &self.mission_id)
            .field("sites", &self.sites)
            .field("more_sites", &self.more_sites)
            .field("expires_at", &self.expires_at)
            .field(
                "user_request",
                &self.user_request.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl FfiMissionView {
    /// A mission read on the phone, cleaned for display.
    pub(crate) fn sanitized(self) -> Self {
        FfiMissionView {
            mission_id: sanitize_for_display(&self.mission_id),
            sites: self.sites.iter().map(|s| sanitize_for_display(s)).collect(),
            more_sites: self.more_sites,
            expires_at: self.expires_at,
            user_request: self.user_request.as_deref().map(sanitize_for_display),
        }
    }
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// The live mission of `client_id`, with its request text when this process
/// holds it. A file that cannot be verified shows none.
pub(crate) fn mission_view(
    missions: &Mutex<MissionStore>,
    signer: &dyn LocalSigner,
    client_id: &str,
    now: i64,
) -> Option<FfiMissionView> {
    let mut store = lock(missions);
    let m = store.current(signer, client_id, now).ok().flatten()?;
    Some(FfiMissionView {
        user_request: store.request_text(&m.id).map(str::to_owned),
        mission_id: m.id,
        sites: m.sites,
        more_sites: 0,
        expires_at: m.expires_at,
    })
}

/// Ends the mission of `client_id` for `end` and writes its audit line
/// (`origin`: `mac` or `phone:<device_id>`). Returns it if it was live.
/// The store's failures end nothing and are not reported: the agent's own
/// refusal (lease, suspension, revocation) already stops every fill.
pub(crate) fn end_mission(
    session: &Arc<Session>,
    dir: &Path,
    state: &GuardState,
    client_id: &str,
    end: MissionEnd,
    origin: Option<String>,
) -> Option<Mission> {
    let signer = SessionSigner(session.clone());
    let closed = lock(&state.missions)
        .close(&signer, client_id, end)
        .ok()
        .flatten()?;
    if !closed.is_live(now_unix()) {
        return None;
    }
    audit_mission_closed(session, dir, client_id, &closed.id, end, origin);
    Some(closed)
}

/// Ends every mission for `end` (the kill switch), one audit line each.
pub(crate) fn end_all_missions(
    session: &Arc<Session>,
    dir: &Path,
    state: &GuardState,
    end: MissionEnd,
    origin: Option<String>,
) {
    let signer = SessionSigner(session.clone());
    let Ok(closed) = lock(&state.missions).close_all(&signer, end) else {
        return;
    };
    let now = now_unix();
    for m in closed.iter().filter(|m| m.is_live(now)) {
        audit_mission_closed(session, dir, &m.client_id, &m.id, end, origin.clone());
    }
}

/// Ends the live missions of the MCP agents of `clients` whose lease has
/// ended; returns them.
pub(crate) fn close_lapsed(
    missions: &mut MissionStore,
    signer: &dyn LocalSigner,
    clients: &[ClientRecord],
    now: i64,
) -> Vec<Mission> {
    let mut out = Vec::new();
    for c in clients
        .iter()
        .filter(|c| c.surface == Surface::Mcp && !c.lease_state(now).is_usable())
    {
        let live = matches!(missions.current(signer, &c.id, now), Ok(Some(_)));
        if !live {
            continue;
        }
        if let Ok(Some(m)) = missions.close(signer, &c.id, MissionEnd::LeaseEnded) {
            out.push(m);
        }
    }
    out
}

/// [`close_lapsed`] with its audit lines.
pub(crate) fn end_lapsed_missions(
    session: &Arc<Session>,
    dir: &Path,
    state: &GuardState,
    clients: &[ClientRecord],
    now: i64,
) {
    let signer = SessionSigner(session.clone());
    let closed = close_lapsed(&mut lock(&state.missions), &signer, clients, now);
    for m in closed {
        audit_mission_closed(
            session,
            dir,
            &m.client_id,
            &m.id,
            MissionEnd::LeaseEnded,
            None,
        );
    }
}

#[uniffi::export]
impl Session {
    /// "Fermer la mission" (Mac settings, or the phone's signed order): the
    /// agent's live mission `mission_id` ends now; the agent keeps its lease
    /// and must ask again for a new one. `origin`: `mac` or
    /// `phone:<device_id>`. `NotFound`, with nothing closed nor audited,
    /// when the agent's live mission is another one (replaced since) or
    /// there is none.
    pub fn close_agent_mission(
        self: Arc<Self>,
        data_dir_path: String,
        client_id: String,
        mission_id: String,
        origin: Option<String>,
    ) -> Result<(), OnePassError> {
        let dir = data_dir(&data_dir_path)?;
        let account = guard_account_id(&self)?;
        let state = guard_state(&dir, &account);
        let signer = SessionSigner(self.clone());
        let now = now_unix();
        // Checked and closed under one hold of the store.
        let closed = {
            let mut store = lock(&state.missions);
            let live = store
                .current(&signer, &client_id, now)
                .map_err(guard_error)?;
            if live.is_none_or(|m| m.id != mission_id) {
                return Err(OnePassError::NotFound);
            }
            store
                .close(&signer, &client_id, MissionEnd::ClosedByUser)
                .map_err(guard_error)?
                .ok_or(OnePassError::NotFound)?
        };
        audit_mission_closed(
            &self,
            &dir,
            &client_id,
            &closed.id,
            MissionEnd::ClosedByUser,
            origin,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onepass_guard::GuardError;
    use std::collections::BTreeMap;
    use std::time::Duration;

    /// Signs with a plain digest: enough for the store's own checks.
    struct FakeSigner;

    impl LocalSigner for FakeSigner {
        fn sign(&self, domain: &[u8], msg: &[u8]) -> Result<Vec<u8>, GuardError> {
            let mut d = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            d.update(domain);
            d.update(msg);
            Ok(d.finish().as_ref().to_vec())
        }

        fn verify(&self, domain: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), GuardError> {
            if self.sign(domain, msg)? == sig {
                Ok(())
            } else {
                Err(GuardError::Signature)
            }
        }
    }

    const T0: i64 = 1_800_000_000;

    fn record(id: &str, lease_end: Option<i64>) -> ClientRecord {
        ClientRecord {
            id: id.into(),
            surface: Surface::Mcp,
            label: id.into(),
            code: serde_json::json!({}),
            paired_at: T0 - 100,
            mcp_scopes: Some(BTreeMap::new()),
            ssh_keys: None,
            lease_granted_at: lease_end.map(|_| T0 - 100),
            lease_expires_at: lease_end,
        }
    }

    #[test]
    fn lease_expiry_closes_mission() {
        let dir = tempfile::tempdir().unwrap();
        let s = FakeSigner;
        let mut store = MissionStore::open(dir.path().join("missions.json"), "acc");
        let open = |store: &mut MissionStore, id: &str| {
            store
                .open_mission(
                    &s,
                    id,
                    vec!["github.com".into()],
                    "connecte-toi à GitHub",
                    Duration::from_secs(3600),
                    "mac",
                    T0,
                )
                .unwrap()
                .0
        };
        let ending = open(&mut store, "platform:ending");
        open(&mut store, "platform:active");
        open(&mut store, "platform:unbounded");
        // The first lease ends ten minutes into the mission.
        let clients = [
            record("platform:ending", Some(T0 + 600)),
            record("platform:active", Some(T0 + 86_400)),
            record("platform:unbounded", None),
        ];
        assert!(close_lapsed(&mut store, &s, &clients, T0 + 599).is_empty());
        let closed = close_lapsed(&mut store, &s, &clients, T0 + 600);
        assert_eq!(closed, vec![ending.clone()]);
        assert_eq!(
            store.current(&s, "platform:ending", T0 + 601).unwrap(),
            None
        );
        assert_eq!(store.request_text(&ending.id), None);
        assert!(
            store
                .current(&s, "platform:active", T0 + 601)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .current(&s, "platform:unbounded", T0 + 601)
                .unwrap()
                .is_some()
        );
        // Already closed: nothing more.
        assert!(close_lapsed(&mut store, &s, &clients, T0 + 700).is_empty());
    }

    #[test]
    fn lease_end_through_the_agents_view_is_audited_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("onepass.db").display().to_string();
        let session = crate::create_account_with_kdf(
            db,
            "Café-étoile".into(),
            crate::FfiKdfParams {
                m_kib: 8192,
                t: 1,
                p: 1,
            },
        )
        .unwrap()
        .session;
        let data = dir.path().join("dev").display().to_string();
        let now = now_unix();
        // A paired agent whose lease ended a minute ago, with a live mission.
        super::super::admin::edit_registry(&session, &data, |reg| {
            reg.clients.push(record("platform:lapsed", Some(now - 60)));
            Ok(())
        })
        .unwrap();
        let ddir = data_dir(&data).unwrap();
        let state = guard_state(&ddir, &guard_account_id(&session).unwrap());
        lock(&state.missions)
            .open_mission(
                &SessionSigner(session.clone()),
                "platform:lapsed",
                vec!["github.com".into()],
                "connecte-toi à GitHub",
                Duration::from_secs(3600),
                "mac",
                now,
            )
            .unwrap();
        for _ in 0..2 {
            let agents = session.clone().agents(data.clone()).unwrap();
            assert_eq!(agents[0].mission, None);
        }
        let lines: Vec<_> = session
            .clone()
            .audit_report(data)
            .unwrap()
            .entries
            .into_iter()
            .filter(|e| e.action == "mission_closed")
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].outcome, "lease_ended");
        assert_eq!(lines[0].approved_on, None);
    }

    #[test]
    fn mission_view_debug_hides_the_request() {
        let view = FfiMissionView {
            mission_id: "0123456789abcdef".into(),
            sites: vec!["github.com".into()],
            more_sites: 0,
            expires_at: T0,
            user_request: Some("connecte-toi à GitHub".into()),
        };
        let shown = format!("{view:?}");
        assert!(!shown.contains("GitHub"), "{shown}");
        assert!(shown.contains("redacted") && shown.contains("github.com"));
    }

    #[test]
    fn mission_view_carries_the_request_while_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let s = FakeSigner;
        let path = dir.path().join("missions.json");
        let store = Mutex::new(MissionStore::open(&path, "acc"));
        lock(&store)
            .open_mission(
                &s,
                "platform:a",
                vec!["github.com".into()],
                "connecte-toi à GitHub",
                Duration::from_secs(3600),
                "mac",
                T0,
            )
            .unwrap();
        let view = mission_view(&store, &s, "platform:a", T0 + 1).unwrap();
        assert_eq!(view.sites, vec!["github.com"]);
        assert_eq!(view.mission_id.len(), 16);
        assert_eq!(view.expires_at, T0 + 3600);
        assert_eq!(view.user_request.as_deref(), Some("connecte-toi à GitHub"));
        // A new process (a restart): the mission, without its text.
        let fresh = Mutex::new(MissionStore::open(&path, "acc"));
        let view = mission_view(&fresh, &s, "platform:a", T0 + 1).unwrap();
        assert_eq!(view.user_request, None);
        assert_eq!(mission_view(&fresh, &s, "platform:b", T0 + 1), None);
    }
}
