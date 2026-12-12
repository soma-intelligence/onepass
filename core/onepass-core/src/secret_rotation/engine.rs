//! The rotation itself (spec 4): issue, verify, save, revoke.

use time::{Date, Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::id::Id;
use crate::model::events::record_edit;
use crate::model::{FieldType, FieldValue, Item, ItemType};

use super::http::Http;
use super::policy::{
    DEFAULT_WARN_DAYS, Policy, Previous, ProviderKind, Revocation, Status, history, mark_previous,
    previous_value, push_previous, utc_date,
};
use super::providers::{self, Ctx, Issued, Revoked};
use super::{RotationError, Step};

/// What became of the replaced secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldKey {
    /// Revoked at the provider right away (no grace period).
    Revoked,
    /// Still valid until this date, then `revoke_due` revokes it.
    Deferred(Date),
    /// The provider cannot revoke it: the user does, at its console.
    Manual,
    /// There was no previous value.
    None,
    /// The immediate revocation failed: `revoke_due` retries it.
    RevokeFailed,
}

/// Outcome of a rotation. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationReport {
    pub item_id: Id,
    pub provider: ProviderKind,
    pub rotated_on: Date,
    pub expires_on: Option<Date>,
    pub old: OldKey,
    pub next_due: Option<Date>,
}

type Save<'a> = &'a mut dyn FnMut(&Item) -> crate::Result<()>;

/// Rotates the secret of `target` (spec 4, steps 1 to 7).
///
/// `admin` is the item the policy's `rotation_admin` names, resolved by the
/// caller (`None` when the policy names none: the item is its own admin).
/// `supplied` is the new value for an assisted provider. `save` persists
/// the item; it is called once on success (twice when the old secret is
/// revoked at once), and once after a failure to record its status. On any
/// error the rotated field keeps its old value.
pub fn rotate(
    target: &mut Item,
    admin: Option<&Item>,
    http: &dyn Http,
    now: OffsetDateTime,
    supplied: Option<Zeroizing<String>>,
    save: Save<'_>,
) -> Result<RotationReport, RotationError> {
    let mut pol = Policy::read(target).ok_or(RotationError::NoPolicy)?;
    if pol.admin.is_some() && admin.is_none() {
        return Err(RotationError::AdminMissing);
    }
    for p in pol.provider.required_params() {
        if pol.param(p).is_none() {
            return Err(RotationError::Param(p));
        }
    }
    let snapshot = target.clone();
    let old_value = current_value(&snapshot, &pol.field);
    let ctx = Ctx {
        item: &snapshot,
        admin: admin.unwrap_or(&snapshot),
        policy: &pol,
        http,
        now,
    };

    let mut issued = if pol.provider.automatic() {
        if supplied.is_some() {
            return Err(RotationError::ValueNotExpected);
        }
        match providers::issue(&ctx) {
            Ok(i) => i,
            Err(e) => return Err(fail(target, &pol, e, save)),
        }
    } else {
        let value = supplied
            .map(|v| Zeroizing::new(v.trim().to_owned()))
            .filter(|v| !v.is_empty())
            .ok_or(RotationError::NeedsValue)?;
        if old_value
            .as_ref()
            .is_some_and(|o| o.as_str() == value.as_str())
        {
            return Err(RotationError::Param("new_value"));
        }
        Issued {
            value,
            key_id: None,
            expires_on: None,
        }
    };

    if let Err(e) = providers::verify(&ctx, &mut issued) {
        let e = match rollback(&ctx, &issued) {
            Ok(()) => e,
            Err(_) => RotationError::RollbackFailed,
        };
        return Err(fail(target, &pol, e, save));
    }

    // Apply: new value in, old value into the history.
    let today = utc_date(now);
    let revoke_after = today
        .checked_add(Duration::days(i64::from(pol.grace_days)))
        .unwrap_or(today);
    let prev_index =
        old_value.map(|old| push_previous(target, old, pol.key_id.as_deref(), today, revoke_after));
    set_value(target, &pol.field, issued.value.clone());
    set_date(target, "created_on", Some(today));
    if target.item_type == ItemType::ApiCredential || target.field("expires_on").is_some() {
        set_date(target, "expires_on", issued.expires_on);
    }
    pol.last = Some(today);
    pol.key_id = issued.key_id.clone();
    pol.status = Status::Ok;
    pol.write(target);
    target.updated_at = now;
    record_edit(Some(&snapshot), target, now);

    if save(target).is_err() {
        *target = snapshot;
        let ctx = Ctx {
            item: target,
            admin: admin.unwrap_or(target),
            policy: &pol,
            http,
            now,
        };
        return Err(match rollback(&ctx, &issued) {
            Ok(()) => RotationError::SaveFailed,
            Err(_) => RotationError::RollbackFailed,
        });
    }

    let old = match prev_index {
        None => OldKey::None,
        Some(index) if pol.grace_days == 0 => {
            let outcome = revoke_one(target, admin, http, now, index);
            // A failed second save leaves the old version pending:
            // `revoke_due` sees it again.
            let _ = save(target);
            outcome
        }
        Some(_) => OldKey::Deferred(revoke_after),
    };
    Ok(RotationReport {
        item_id: target.id,
        provider: pol.provider,
        rotated_on: today,
        expires_on: issued.expires_on,
        old,
        next_due: pol.next_due(target),
    })
}

/// Revokes the issued secret after a failed verification or save.
fn rollback(ctx: &Ctx<'_>, issued: &Issued) -> Result<(), RotationError> {
    if !ctx.policy.provider.automatic() {
        return Ok(());
    }
    match providers::revoke(ctx, issued.key_id.as_deref(), &issued.value) {
        Ok(Revoked::Done) => Ok(()),
        Ok(Revoked::Manual) | Err(_) => Err(RotationError::Provider(Step::Rollback, 0)),
    }
}

/// Records a failure on the item (status only, value untouched).
fn fail(target: &mut Item, pol: &Policy, e: RotationError, save: Save<'_>) -> RotationError {
    let mut p = pol.clone();
    p.status = Status::Failed(e.code());
    p.write(target);
    let _ = save(target);
    e
}

/// Revokes the replaced version `index` and marks it.
fn revoke_one(
    target: &mut Item,
    admin: Option<&Item>,
    http: &dyn Http,
    now: OffsetDateTime,
    index: u32,
) -> OldKey {
    let Some(pol) = Policy::read(target) else {
        return OldKey::RevokeFailed;
    };
    let Some(prev) = history(target).into_iter().find(|p| p.index == index) else {
        return OldKey::RevokeFailed;
    };
    let value = previous_value(target, index).unwrap_or_default();
    let snapshot = target.clone();
    let ctx = Ctx {
        item: &snapshot,
        admin: admin.unwrap_or(&snapshot),
        policy: &pol,
        http,
        now,
    };
    let outcome = if pol.provider == ProviderKind::GithubApp && value.is_empty() {
        Ok(Revoked::Manual)
    } else {
        providers::revoke(&ctx, prev.key_id.as_deref(), &value)
    };
    match outcome {
        Ok(Revoked::Done) => {
            mark_previous(target, index, Revocation::Revoked);
            OldKey::Revoked
        }
        Ok(Revoked::Manual) => {
            mark_previous(target, index, Revocation::Manual);
            let mut p = pol;
            p.status = Status::ManualRevoke;
            p.write(target);
            OldKey::Manual
        }
        Err(e) => {
            let mut p = pol;
            p.status = Status::Failed(e.code());
            p.write(target);
            OldKey::RevokeFailed
        }
    }
}

/// Counts of a `revoke_due` pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevokeSummary {
    pub revoked: u32,
    pub manual: u32,
    pub failed: u32,
}

/// Revokes the replaced versions whose grace period ended. Saves the
/// item once when anything changed.
pub fn revoke_due(
    target: &mut Item,
    admin: Option<&Item>,
    http: &dyn Http,
    now: OffsetDateTime,
    save: Save<'_>,
) -> Result<RevokeSummary, RotationError> {
    let pol = Policy::read(target).ok_or(RotationError::NoPolicy)?;
    if pol.admin.is_some() && admin.is_none() {
        return Err(RotationError::AdminMissing);
    }
    let today = utc_date(now);
    let mut sum = RevokeSummary::default();
    for prev in history(target) {
        if prev.revocation != Revocation::Pending || prev.revoke_after > today {
            continue;
        }
        match revoke_one(target, admin, http, now, prev.index) {
            OldKey::Revoked => sum.revoked += 1,
            OldKey::Manual => sum.manual += 1,
            _ => sum.failed += 1,
        }
    }
    if sum != RevokeSummary::default() {
        target.updated_at = now;
        save(target).map_err(|_| RotationError::SaveFailed)?;
    }
    Ok(sum)
}

/// The value of the rotated field, when it holds text.
fn current_value(item: &Item, field: &str) -> Option<Zeroizing<String>> {
    match &item.field(field)?.value {
        FieldValue::Concealed(s) | FieldValue::Password(s) => Some(s.clone()),
        FieldValue::Text(s) => Some(Zeroizing::new(s.clone())),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

fn set_value(item: &mut Item, field: &str, value: Zeroizing<String>) {
    match item.field_mut(field) {
        Some(f) => {
            f.value = match f.kind {
                FieldType::Password => FieldValue::Password(value),
                _ => {
                    f.kind = FieldType::Concealed;
                    FieldValue::Concealed(value)
                }
            };
        }
        None => {
            if let Some(sec) = item.sections.first_mut() {
                sec.fields.push(crate::model::Field {
                    id: field.to_owned(),
                    label: field.to_owned(),
                    kind: FieldType::Concealed,
                    value: FieldValue::Concealed(value),
                    required: false,
                    repeatable: false,
                    autofill: false,
                });
            }
        }
    }
}

fn set_date(item: &mut Item, field: &str, on: Option<Date>) {
    if let Some(f) = item.field_mut(field) {
        f.value = on.map_or(FieldValue::Empty, FieldValue::Date);
    }
}

/// Everything the apps show about an item's rotation. No value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationState {
    pub policy: Policy,
    pub next_due: Option<Date>,
    /// Rotation due now (the next date passed).
    pub due: bool,
    /// Within `warn_days` of the next date.
    pub soon: bool,
    pub expires_on: Option<Date>,
    pub history: Vec<Previous>,
    /// Replaced versions past their grace period, not revoked yet.
    pub revoke_pending: u32,
}

pub fn state(item: &Item, today: Date) -> Option<RotationState> {
    let policy = Policy::read(item)?;
    let next_due = policy.next_due(item);
    let warn = Duration::days(i64::from(policy.warn_days));
    let due = next_due.is_some_and(|d| d <= today);
    let soon = !due && next_due.is_some_and(|d| d - today <= warn);
    let history = history(item);
    let revoke_pending = history
        .iter()
        .filter(|p| p.revocation == Revocation::Pending && p.revoke_after <= today)
        .count();
    Some(RotationState {
        next_due,
        due,
        soon,
        expires_on: expires_on(item),
        revoke_pending: u32::try_from(revoke_pending).unwrap_or(u32::MAX),
        history,
        policy,
    })
}

fn expires_on(item: &Item) -> Option<Date> {
    match item.field("expires_on").map(|f| &f.value) {
        Some(FieldValue::Date(d)) => Some(*d),
        _ => item.expires,
    }
}

/// Live items that need work today: `rotate` are due with an automatic
/// provider (assisted ones need the user), `revoke` have versions past
/// their grace period.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DueItems {
    pub rotate: Vec<Id>,
    pub assisted: Vec<Id>,
    pub revoke: Vec<Id>,
}

pub fn due_items<'a>(items: impl IntoIterator<Item = &'a Item>, today: Date) -> DueItems {
    let mut out = DueItems::default();
    for item in items {
        if item.archived || item.trashed_at.is_some() {
            continue;
        }
        let Some(s) = state(item, today) else {
            continue;
        };
        if s.due {
            if s.policy.provider.automatic() {
                out.rotate.push(item.id);
            } else {
                out.assisted.push(item.id);
            }
        }
        if s.revoke_pending > 0 {
            out.revoke.push(item.id);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReminderKind {
    Expiry,
    Rotation,
}

/// A local notification to schedule (spec 5, apps). The title is the
/// item's title, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reminder {
    pub item_id: Id,
    pub vault_id: Id,
    pub title: String,
    pub kind: ReminderKind,
    pub on: Date,
    pub notify_on: Date,
}

/// Reminders for API credentials and rotating items whose expiry or next
/// rotation falls within `horizon_days` (past dates included: notify now).
pub fn reminders<'a>(
    items: impl IntoIterator<Item = &'a Item>,
    today: Date,
    horizon_days: u16,
) -> Vec<Reminder> {
    let end = today
        .checked_add(Duration::days(i64::from(horizon_days)))
        .unwrap_or(today);
    let mut out = Vec::new();
    for item in items {
        if item.archived || item.trashed_at.is_some() {
            continue;
        }
        let pol = Policy::read(item);
        if pol.is_none() && item.item_type != ItemType::ApiCredential {
            continue;
        }
        let warn = pol.as_ref().map_or(DEFAULT_WARN_DAYS, |p| p.warn_days);
        let notify = |on: Date| {
            on.checked_sub(Duration::days(i64::from(warn)))
                .unwrap_or(on)
                .max(today)
        };
        let mut push = |kind, on: Date| {
            if on <= end {
                out.push(Reminder {
                    item_id: item.id,
                    vault_id: item.vault_id,
                    title: item.title.clone(),
                    kind,
                    on,
                    notify_on: notify(on),
                });
            }
        };
        if let Some(on) = expires_on(item) {
            push(ReminderKind::Expiry, on);
        }
        if let Some(on) = pol.as_ref().and_then(|p| p.next_due(item)) {
            push(ReminderKind::Rotation, on);
        }
    }
    out.sort_by_key(|r| (r.notify_on, r.on));
    out
}

#[cfg(test)]
mod tests;
