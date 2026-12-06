//! "Changer pour moi" (spec 2026-12-04, part B): the vault side of an agent
//! password change.
//!
//! The rule that matters: the new password is saved in the item, as its
//! current password, *before* the site's change form is submitted
//! ([`begin`]). The old one goes to the password history and the item gets
//! [`PENDING_CHANGE_TAG`]. Whatever happens next (the app stops, the network
//! drops, the site says nothing), both values are in the vault and synced:
//! the user is never locked out.
//!
//! - [`confirm`]: the site took the new password; the tag goes.
//! - [`rollback`]: the site refused it; the old password is current again,
//!   the refused one is dropped (it was never valid anywhere), the tag goes.
//! - Neither: the tag stays, and Watchtower reminds the user after
//!   [`PENDING_CHANGE_DAYS`] days (`pending_unused`).

use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::model::{FieldValue, Item, ItemType, PasswordHistoryEntry};

/// Set on an item whose new password was saved but not confirmed by the site.
/// Not the sign-up `PENDING_TAG`: the bridge handles that one on its own.
pub const PENDING_CHANGE_TAG: &str = "onepass:pending-change";

/// Days before Watchtower reminds an unconfirmed change.
pub const PENDING_CHANGE_DAYS: i64 = 7;

/// Lifetime of a change mission, in seconds (10 minutes).
pub const MISSION_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeError {
    /// Only a Login with a password can be changed.
    NotALogin,
    /// The new password is empty or the same as the current one.
    BadPassword,
    /// A change is already pending on this item.
    AlreadyPending,
    /// [`rollback`] or [`confirm`] on an item with no pending change.
    NotPending,
}

impl ChangeError {
    /// Stable id for the FFI and logs.
    pub fn id(self) -> &'static str {
        match self {
            Self::NotALogin => "not_a_login",
            Self::BadPassword => "bad_password",
            Self::AlreadyPending => "already_pending",
            Self::NotPending => "not_pending",
        }
    }
}

/// The item carries [`PENDING_CHANGE_TAG`].
pub fn is_pending_change(item: &Item) -> bool {
    item.tags.iter().any(|t| t == PENDING_CHANGE_TAG)
}

fn password(item: &Item) -> Option<&str> {
    if item.item_type != ItemType::Login {
        return None;
    }
    match item.field("password").map(|f| &f.value) {
        Some(FieldValue::Password(p)) if !p.is_empty() => Some(p.as_str()),
        _ => None,
    }
}

fn set_password(item: &mut Item, value: &str) {
    if let Some(f) = item.field_mut("password") {
        f.value = FieldValue::Password(Zeroizing::new(value.to_owned()));
    }
}

/// Saves `next` as the current password, the old one in history, and tags
/// the item. The caller writes the item to the vault before the site sees
/// the new password.
pub fn begin(item: &mut Item, next: &str, now: OffsetDateTime) -> Result<(), ChangeError> {
    if is_pending_change(item) {
        return Err(ChangeError::AlreadyPending);
    }
    let old = password(item).ok_or(ChangeError::NotALogin)?.to_owned();
    if next.is_empty() || next == old {
        return Err(ChangeError::BadPassword);
    }
    item.password_history.push(PasswordHistoryEntry {
        value: Zeroizing::new(old),
        replaced_at: now,
    });
    set_password(item, next);
    item.tags.push(PENDING_CHANGE_TAG.to_owned());
    item.updated_at = now;
    Ok(())
}

/// The site took the new password: drops the tag.
pub fn confirm(item: &mut Item, now: OffsetDateTime) -> Result<(), ChangeError> {
    if !is_pending_change(item) {
        return Err(ChangeError::NotPending);
    }
    item.tags.retain(|t| t != PENDING_CHANGE_TAG);
    item.updated_at = now;
    Ok(())
}

/// The site refused the new password: the last history entry (the old
/// password) is current again and leaves the history; the tag goes.
pub fn rollback(item: &mut Item, now: OffsetDateTime) -> Result<(), ChangeError> {
    if !is_pending_change(item) {
        return Err(ChangeError::NotPending);
    }
    let old = item.password_history.pop().ok_or(ChangeError::NotPending)?;
    set_password(item, &old.value);
    item.tags.retain(|t| t != PENDING_CHANGE_TAG);
    item.updated_at = now;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Id;
    use crate::model::new_item;
    use time::macros::datetime;

    const T1: OffsetDateTime = datetime!(2026-12-05 10:01 UTC);

    fn login(pw: &str) -> Item {
        let mut i = new_item(ItemType::Login, Id::new(), "site");
        set_password(&mut i, pw);
        i
    }

    fn current(i: &Item) -> &str {
        password(i).unwrap()
    }

    #[test]
    fn begin_keeps_both_passwords() {
        let mut i = login("old-pass");
        begin(&mut i, "new-pass", T1).unwrap();
        // A crash right here: the vault holds the new one as current, the old one in history.
        assert_eq!(current(&i), "new-pass");
        assert_eq!(i.password_history.last().unwrap().value.as_str(), "old-pass");
        assert_eq!(i.password_history.last().unwrap().replaced_at, T1);
        assert!(is_pending_change(&i));
    }

    #[test]
    fn confirm_drops_the_tag_only() {
        let mut i = login("old-pass");
        begin(&mut i, "new-pass", T1).unwrap();
        confirm(&mut i, T1).unwrap();
        assert!(!is_pending_change(&i));
        assert_eq!(current(&i), "new-pass");
        assert_eq!(i.password_history.len(), 1);
    }

    #[test]
    fn rollback_restores_the_old_password() {
        let mut i = login("old-pass");
        i.tags.push("perso".into());
        begin(&mut i, "new-pass", T1).unwrap();
        rollback(&mut i, T1).unwrap();
        assert_eq!(current(&i), "old-pass");
        assert!(i.password_history.is_empty());
        assert_eq!(i.tags, ["perso"]);
        // A second try starts clean.
        begin(&mut i, "other-pass", T1).unwrap();
        assert_eq!(current(&i), "other-pass");
    }

    #[test]
    fn refusals() {
        let mut i = login("old-pass");
        assert_eq!(begin(&mut i, "old-pass", T1), Err(ChangeError::BadPassword));
        assert_eq!(begin(&mut i, "", T1), Err(ChangeError::BadPassword));
        assert_eq!(confirm(&mut i, T1), Err(ChangeError::NotPending));
        assert_eq!(rollback(&mut i, T1), Err(ChangeError::NotPending));
        begin(&mut i, "new-pass", T1).unwrap();
        assert_eq!(begin(&mut i, "again", T1), Err(ChangeError::AlreadyPending));
        let mut note = new_item(ItemType::SecureNote, Id::new(), "note");
        assert_eq!(begin(&mut note, "x", T1), Err(ChangeError::NotALogin));
        let mut empty = new_item(ItemType::Login, Id::new(), "empty");
        assert_eq!(begin(&mut empty, "x", T1), Err(ChangeError::NotALogin));
    }
}
