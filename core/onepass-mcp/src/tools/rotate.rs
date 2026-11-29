//! `rotate_secret {reference}`: rotates an API key whose rotation policy
//! has an automatic provider (spec 2026-11-29-key-rotation-design.md,
//! section 5). Needs the write scope and the user's approval on every
//! call. Returns dates and the provider only: the agent reaches the new
//! value through `run_with_secrets`, never in this answer.

use onepass_core::model::Item;
use onepass_core::secret_rotation::{self, OldKey, Policy};
use onepass_guard::Target;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use super::secrets::{push_detail, str_arg};
use super::{Call, CallResult, McpTools, Refusal};
use crate::policy::Scope;
use crate::port::{PortError, VaultPort};
use crate::protocol::ClientInfo;

impl<P: VaultPort> McpTools<P> {
    pub(super) fn rotate_secret(
        &mut self,
        client: &ClientInfo,
        args: &Map<String, Value>,
        call: &mut Call<'_>,
    ) -> CallResult {
        let reference = str_arg(args, "reference").unwrap_or_default();
        let (vault, mut item, _) = self.locate_restricted(reference)?;
        call.target(vault.id, item.id, None);
        self.require(&vault, Scope::Write)?;
        let policy = Policy::read(&item)
            .ok_or_else(|| Refusal::Invalid("this item has no rotation policy".into()))?;
        if !policy.provider.automatic() {
            return Err(Refusal::Invalid(
                "this provider needs the user to create the new key: rotate it in the app or the CLI"
                    .into(),
            )
            .into());
        }
        let admin = match policy.admin {
            None => None,
            Some(id) => Some(self.find_admin(id)?),
        };
        if self.rotation_http.is_none() {
            return Err(Refusal::Invalid("rotation is not available in this server".into()).into());
        }

        let mut details = Vec::new();
        push_detail(&mut details, "item", &item.title);
        push_detail(&mut details, "provider", policy.provider.id());
        push_detail(
            &mut details,
            "old key",
            &format!("revoked after {} days", policy.grace_days),
        );
        let target = Target {
            vault: vault.name.clone(),
            item: item.title.clone(),
            field: Some(policy.field.clone()),
        };
        self.approve(
            client,
            "rotate_secret",
            details,
            vec![target],
            false,
            None,
            Some(vault.id),
            call,
        )?;

        let Some(http) = self.rotation_http.take() else {
            return Err(Refusal::Invalid("rotation is not available in this server".into()).into());
        };
        let mut store_error = None;
        let result = {
            let mut save = |i: &Item| {
                self.store_item(&vault, i.clone()).map_err(|e| {
                    store_error = Some(e);
                    onepass_core::Error::Store("rotation save".into())
                })
            };
            secret_rotation::rotate(
                &mut item,
                admin.as_ref(),
                http.as_ref(),
                OffsetDateTime::now_utc(),
                None,
                &mut save,
            )
        };
        self.rotation_http = Some(http);
        let report = match result {
            Ok(r) => r,
            Err(e) => {
                if let Some(refusal) = store_error {
                    return Err(refusal.into());
                }
                return Err(
                    Refusal::Invalid(format!("rotation failed: {e} ({})", e.code())).into(),
                );
            }
        };
        let old = match report.old {
            OldKey::Revoked => "revoked".to_owned(),
            OldKey::Deferred(d) => format!("valid until {d}"),
            OldKey::Manual => "to revoke by hand at the provider".to_owned(),
            OldKey::None => "none".to_owned(),
            OldKey::RevokeFailed => "revocation failed, retried later".to_owned(),
        };
        Ok(json!({
            "item_id": item.id.to_string(),
            "provider": report.provider.id(),
            "rotated_on": report.rotated_on.to_string(),
            "expires_on": report.expires_on.map(|d| d.to_string()),
            "next_due": report.next_due.map(|d| d.to_string()),
            "old_key": old,
            "reference": format!("onepass://{}/{}/{}", vault.id, item.id, policy.field),
        }))
    }

    /// The admin item of a policy, in a vault this client sees.
    fn find_admin(&mut self, id: onepass_core::Id) -> Result<Item, Refusal> {
        for v in self.visible_vaults().map_err(Refusal::from)? {
            if let Some(i) = self.live_items(v.id)?.into_iter().find(|i| i.id == id) {
                return Ok(i);
            }
        }
        Err(Refusal::from(PortError::NotFound))
    }
}
