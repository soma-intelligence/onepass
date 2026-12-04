//! The agent policy of an item (`crate::model::agent_policy`, spec
//! 2026-12-04): set or clear it, and revoke agent access in one gesture.
//! A policy edit is a real edit (`updated_at` moves), so it syncs and wins
//! like any other; a revocation also survives a concurrent edit (the sync
//! merge keeps the later `revoked_at`).

use time::OffsetDateTime;

use super::Repository;
use crate::id::Id;
use crate::model::Item;
use crate::model::agent_policy::{AgentPolicy, AgentPolicySlot};
use crate::store::RecordStore;
use crate::vault::Vault;
use crate::{Error, Result};

impl<S: RecordStore> Repository<S> {
    /// The live item `item_id` of `vault`, for a policy edit.
    fn item_for_policy(&mut self, vault: &Vault, item_id: Id) -> Result<Item> {
        let item = self
            .items(vault)?
            .into_iter()
            .find(|i| i.id == item_id)
            .ok_or(Error::NotFound)?;
        if item.is_profile() {
            return Err(Error::NotFound);
        }
        Ok(item)
    }

    /// Sets the item's agent policy (`None`: back to no policy, the vault
    /// scopes and the usual grants only). A policy `normalize` would change
    /// is refused, never silently fixed. A policy this build cannot read
    /// is replaced only by an explicit new one. The revocation time on
    /// record is kept: setting a policy never revives a revoked grant.
    pub fn set_agent_policy(
        &mut self,
        vault: &Vault,
        item_id: Id,
        policy: Option<AgentPolicy>,
        now: OffsetDateTime,
    ) -> Result<Item> {
        let mut item = self.item_for_policy(vault, item_id)?;
        let kept = item.agent_policy.policy().and_then(|p| p.revoked_at);
        item.agent_policy = match policy {
            None if kept.is_none() => AgentPolicySlot::None,
            None => AgentPolicySlot::Set(AgentPolicy {
                revoked_at: kept,
                updated_at: now,
                ..AgentPolicy::default()
            }),
            Some(p) => {
                if p.validate().is_err() || p.normalize() != p {
                    return Err(Error::InvalidFormat("agent policy"));
                }
                AgentPolicySlot::Set(AgentPolicy {
                    revoked_at: kept.max(p.revoked_at),
                    updated_at: now,
                    ..p
                })
            }
        };
        item.updated_at = now;
        self.save_item(vault, item.clone())?;
        Ok(item)
    }

    /// Revokes agent access to the item: every grant created up to `now`
    /// is void on every device that sees the item. Refused on a policy this
    /// build cannot read (it cannot write it back changed).
    pub fn revoke_agent_access(
        &mut self,
        vault: &Vault,
        item_id: Id,
        now: OffsetDateTime,
    ) -> Result<Item> {
        let mut item = self.item_for_policy(vault, item_id)?;
        if !item.agent_policy.revoke(now) {
            return Err(Error::InvalidFormat("agent policy"));
        }
        item.updated_at = now;
        self.save_item(vault, item.clone())?;
        Ok(item)
    }
}
