//! Per-item agent policy (spec 2026-12-04, OP-38), checked after the vault
//! scope and before [`McpTools::approve`]: the items' own rules refuse a
//! request before anyone is asked or any value is read, and shape what an
//! approval may leave behind ([`GrantShape`], carried by the [`Call`]).
//!
//! The rules come from `onepass_core::model::agent_policy`; this module
//! applies them to the grants: a grant the item's policy voids is revoked
//! in the grants file (so it never shadows a newer one), a remembered use
//! is counted in the grant when the policy caps uses, and the hourly cap
//! reads those counts.

use onepass_core::model::{AgentRequest, AgentTool, GrantShape, GrantVerdict, Item};
use onepass_guard::{Clock, Grant, Revoke, USE_WINDOW_SECS};

use super::{Call, McpTools, Refusal};
use crate::port::VaultPort;

/// Audit outcome of a remembered use refused for the item's hourly cap.
pub(crate) const OUTCOME_GRANT_RATE_CAPPED: &str = "grant_rate_capped";

/// The named refusal of a request an item's policy refuses. It names the
/// rule, never the allowed clients, programs or sites.
fn refusal(reason: &str) -> Refusal {
    Refusal::Named {
        code: "agent_policy",
        text: format!("{reason} by the item's agent policy"),
    }
}

/// What a live grant is worth under the call's grant shape.
pub(super) enum GrantUse {
    /// Covers the call (counted when the shape counts uses).
    Covers,
    /// Voided by the item: logged as revoked, then the user is asked.
    Revoked,
    /// Past the item's lifetime or uses: logged as expired, then asked.
    Expired,
    /// The item's hourly cap is reached: logged, then asked.
    RateCapped,
}

/// The shape counts uses: a use cap or an hourly cap is set. Without one
/// the grants file is written exactly as before.
fn counts(shape: &GrantShape) -> bool {
    shape.max_uses.is_some() || shape.rate_per_hour.is_some()
}

impl<P: VaultPort> McpTools<P> {
    /// Checks the agent policy of every item in `items` for `tool` (with the
    /// resolved program of `run_with_secrets` or the page host of
    /// `fill_in_browser`), then tightens the call's grant shape and records
    /// the items. Refuses with `agent_policy: <reason>` on the first item
    /// that does not admit the request.
    pub(super) fn item_policy_gate(
        &self,
        tool: AgentTool,
        items: &[&Item],
        program: Option<&str>,
        host: Option<&str>,
        call: &mut Call<'_>,
    ) -> Result<(), Refusal> {
        let req = AgentRequest {
            client_id: &self.client.client_id,
            tool,
            program,
            host,
        };
        let mut shape = call.grant_shape;
        for item in items {
            let s = item
                .agent_policy
                .admit(&req)
                .map_err(|d| refusal(d.reason()))?;
            shape = shape.tighten(s);
            let id = item.id.to_string();
            if !call.policy_items.contains(&id) {
                call.policy_items.push(id);
            }
        }
        call.grant_shape = shape;
        Ok(())
    }

    /// Judges the live grant `g` against the call's grant shape, revoking
    /// it in the grants file when the item voided or exhausted it, and
    /// counting the use when it covers the call and the shape counts uses.
    /// A count that cannot be written is no cover: the user is asked.
    pub(super) fn use_grant(&mut self, g: &Grant, call: &Call<'_>) -> GrantUse {
        let shape = call.grant_shape;
        let now = self.clock.now_unix();
        match shape.grant_covers(g.created_at, g.uses, now) {
            GrantVerdict::Covers => {}
            GrantVerdict::Revoked | GrantVerdict::NotRemembered => {
                self.drop_grant(g);
                return GrantUse::Revoked;
            }
            GrantVerdict::Expired => {
                self.drop_grant(g);
                return GrantUse::Expired;
            }
        }
        if !counts(&shape) {
            return GrantUse::Covers;
        }
        if let Some(cap) = shape.rate_per_hour {
            let since = now.saturating_sub(USE_WINDOW_SECS - 1);
            let mut store = self.grants.lock().unwrap_or_else(|e| e.into_inner());
            for item in &call.policy_items {
                match store.item_uses_since(&*self.grants_signer, item, since) {
                    Ok(n) if n < cap => {}
                    _ => return GrantUse::RateCapped,
                }
            }
        }
        match self.count_use(&g.id, call) {
            Ok(()) => GrantUse::Covers,
            Err(()) => GrantUse::RateCapped,
        }
    }

    /// Counts a use of grant `id` on the call's items, when the shape counts
    /// uses (the approved use of a new grant, or a remembered one).
    pub(super) fn count_use(&mut self, id: &str, call: &Call<'_>) -> Result<(), ()> {
        if !counts(&call.grant_shape) {
            return Ok(());
        }
        let counted = self
            .grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .consume(&*self.grants_signer, &*self.clock, id, &call.policy_items);
        match counted {
            Ok(_) => Ok(()),
            Err(err) => {
                eprintln!("onepass mcp: grant use not counted: {err}");
                Err(())
            }
        }
    }

    /// Revokes grant `g` in the grants file: voided by its item, it must not
    /// cover a later call nor shadow the grant the next approval stores.
    fn drop_grant(&mut self, g: &Grant) {
        let out = self
            .grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revoke(&*self.grants_signer, &*self.clock, Revoke::Id(g.id.clone()));
        if let Err(err) = out {
            eprintln!("onepass mcp: grant not revoked: {err}");
        }
    }
}
