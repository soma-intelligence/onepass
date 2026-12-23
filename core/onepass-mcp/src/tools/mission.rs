//! `open_mission` (agent fill missions spec 2026-12-01, section 3.1): the
//! agent names the sites it needs and quotes the user's request, the owner
//! approves with Face ID or Touch ID, and the answer is a mission id that
//! `fill_in_browser` will have to present.
//!
//! Order of checks: the schema and the lease (before any tool), the sites
//! (`bad_site`, no prompt), the `fill` scope on at least one vault
//! (`scope_denied`, no prompt), the pause after a refusal (per client, kept
//! across connections), the rate limits and the prompt, then the strong
//! gesture. The audit line never holds the
//! request text: only its SHA-256, as `field`.

use std::time::Duration;

use data_encoding::HEXLOWER;
use onepass_guard::missions::{Mission, MissionEnd, site_of};
use serde_json::{Map, Value, json};

use super::secrets::{push_detail, str_arg};
use super::{Call, CallResult, McpTools, Refusal};
use crate::policy::Scope;
use crate::port::VaultPort;
use crate::protocol::ClientInfo;

/// The audit action and approval action of the tool.
pub(super) const OPEN_MISSION: &str = "open_mission";
/// Audit action: a mission was opened.
const MISSION_OPENED: &str = "mission_opened";
/// Audit action: the owner refused a mission.
const MISSION_DENIED: &str = "mission_denied";
/// Audit action: a mission ended.
const MISSION_CLOSED: &str = "mission_closed";

/// Minutes a mission lasts when `duration_min` is not given.
const DEFAULT_DURATION_MIN: u64 = 60;
/// How long an agent waits for a new request after a refusal.
pub(super) const DENIAL_PAUSE: Duration = Duration::from_secs(120);

/// A refusal of the tool's own, named for the agent.
fn named(code: &'static str, text: &str) -> Refusal {
    Refusal::Named {
        code,
        text: text.to_owned(),
    }
}

impl<P: VaultPort> McpTools<P> {
    /// `open_mission {sites, user_request, duration_min?}`.
    pub(super) fn open_mission(
        &mut self,
        client: &ClientInfo,
        args: &Map<String, Value>,
        call: &mut Call<'_>,
    ) -> CallResult {
        let user_request = str_arg(args, "user_request").unwrap_or_default();
        if user_request.trim().is_empty() {
            return Err(Refusal::Invalid("user_request must not be blank".into()).into());
        }
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, user_request.as_bytes());
        call.field = Some(format!(
            "request_sha256:{}",
            HEXLOWER.encode(digest.as_ref())
        ));

        let mut sites: Vec<String> = Vec::new();
        for raw in args
            .get("sites")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let Some(site) = site_of(raw) else {
                return Err(named(
                    "bad_site",
                    "each site must be a registrable domain such as github.com, without scheme, path, port or subdomain",
                )
                .into());
            };
            if !sites.contains(&site) {
                sites.push(site);
            }
        }
        let minutes = args
            .get("duration_min")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_DURATION_MIN);

        // A mission only serves fills: an agent that may fill nowhere
        // raises no panel.
        let vaults = self.visible_vaults().map_err(Refusal::from)?;
        if !vaults.iter().any(|v| self.scopes(v).contains(&Scope::Fill)) {
            return Err(named(
                "scope_denied",
                "scope 'fill' not granted on any vault for this agent",
            )
            .into());
        }

        // After a refusal this agent waits, without any panel, whichever
        // connection it asks from.
        let client_id = self.client.client_id.clone();
        let now = self.clock.monotonic();
        {
            let mut pauses = self
                .mission_pauses
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pauses.retain(|_, until| now < *until);
            if pauses.contains_key(&client_id) {
                return Err(Refusal::RateLimited.into());
            }
        }

        let mut details = Vec::new();
        push_detail(&mut details, "request", &format!("\"{user_request}\""));
        push_detail(&mut details, "sites", &sites.join(", "));
        push_detail(&mut details, "duration", &format!("{minutes} min"));

        // Audit check, rate limits, the prompt; never remembered.
        let answered = self
            .approve(
                client,
                OPEN_MISSION,
                details,
                Vec::new(),
                false,
                None,
                None,
                call,
            )
            .and_then(|()| {
                let on = call.approved_on.clone();
                self.strong_auth_for(OPEN_MISSION, "mission", on.as_deref())
            });
        if let Err(r) = answered {
            if matches!(r, Refusal::Denied | Refusal::StrongAuthFailed) {
                self.mission_pauses
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(client_id, self.clock.monotonic() + DENIAL_PAUSE);
                call.action = Some(MISSION_DENIED);
            }
            return Err(r.into());
        }

        let approved_on = call.approved_on.clone().unwrap_or_else(|| "mac".to_owned());
        let opened = self
            .missions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open_mission(
                &*self.grants_signer,
                &self.client.client_id,
                sites,
                user_request,
                Duration::from_secs(minutes * 60),
                &approved_on,
                self.clock.now_unix(),
            );
        let (mission, replaced) =
            opened.map_err(|_| Refusal::Invalid("the mission could not be recorded".into()))?;
        if let Some(old) = replaced {
            let ended = Call {
                field: Some(format!("mission:{}", old.id)),
                ..Call::default()
            };
            self.record(client, MISSION_CLOSED, &ended, MissionEnd::Replaced.code());
        }
        call.action = Some(MISSION_OPENED);
        Ok(json!({"mission_id": mission.id, "expires_at": mission.expires_at}))
    }

    /// The live mission `mission_id` of `client_id`, for `fill_in_browser`:
    /// `mission_required` when the client has none, it expired, it is
    /// another one (replaced) or the file cannot be trusted.
    pub(super) fn mission_for(
        &mut self,
        client_id: &str,
        mission_id: &str,
    ) -> Result<Mission, Refusal> {
        let live = self
            .missions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current(&*self.grants_signer, client_id, self.clock.now_unix());
        match live {
            Ok(Some(m)) if m.id == mission_id => Ok(m),
            _ => Err(named(
                "mission_required",
                "no live mission: call open_mission first, with the sites and the user's request",
            )),
        }
    }
}
