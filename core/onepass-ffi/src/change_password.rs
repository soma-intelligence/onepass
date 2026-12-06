//! "Changer pour moi" over the UniFFI surface (spec 2026-12-04, part B): the
//! vault side of an agent password change, as the app's driver calls it.
//!
//! `change_begin` writes the new password to the item (old one to history,
//! tag `onepass:pending-change`) and saves it before the app submits the
//! site's form. `change_confirm` drops the tag once the site took it;
//! `change_rollback` puts the old password back when the site refused it.
//! An agent-only session (OP-32) cannot call them: the change runs in the
//! app, with the user there.

use onepass_core::change_password::{self as change, ChangeError};
use onepass_core::model::{self, Item};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::convert::{item_to_ffi, parse_id};
use crate::error::{OnePassError, invalid};
use crate::session::{Session, find_item, find_vault};
use crate::types::FfiItem;

fn refused(e: ChangeError) -> OnePassError {
    invalid(e.id())
}

impl Session {
    fn change_step(
        &self,
        vault_id: &str,
        item_id: &str,
        step: impl Fn(&mut Item, OffsetDateTime) -> Result<(), ChangeError>,
    ) -> Result<FfiItem, OnePassError> {
        if self.agent_window().is_some() {
            return Err(OnePassError::ReadOnly);
        }
        let (vault_id, item_id) = (parse_id(vault_id)?, parse_id(item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let mut item = find_item(repo, &vault, item_id)?;
            let before = item.clone();
            let now = OffsetDateTime::now_utc();
            step(&mut item, now).map_err(refused)?;
            model::events::record_edit(Some(&before), &mut item, now);
            repo.save_item(&vault, item.clone())?;
            Ok(item_to_ffi(&item))
        })
    }
}

#[uniffi::export]
impl Session {
    /// Saves `next` as the login's password before the site sees it: the
    /// old one goes to the password history, the item gets
    /// `onepass:pending-change`. Errors `invalid input: not_a_login`,
    /// `bad_password` or `already_pending`. Returns the item as stored.
    pub fn change_begin(
        &self,
        vault_id: String,
        item_id: String,
        next: String,
    ) -> Result<FfiItem, OnePassError> {
        let next = Zeroizing::new(next);
        self.change_step(&vault_id, &item_id, |item, now| {
            change::begin(item, &next, now)
        })
    }

    /// The site took the new password: drops the pending tag.
    pub fn change_confirm(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<FfiItem, OnePassError> {
        self.change_step(&vault_id, &item_id, change::confirm)
    }

    /// The site refused the new password: the old one is current again.
    pub fn change_rollback(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<FfiItem, OnePassError> {
        self.change_step(&vault_id, &item_id, change::rollback)
    }

    /// The item waits for the site to confirm a change.
    pub fn change_pending(&self, vault_id: String, item_id: String) -> Result<bool, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(change::is_pending_change(&find_item(
                repo, &vault, item_id,
            )?))
        })
    }
}
