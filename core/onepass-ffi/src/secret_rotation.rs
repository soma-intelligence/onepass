//! Rotation of API keys and other secrets for the apps (OP-26, spec
//! `docs/superpowers/specs/2026-11-29-key-rotation-design.md`). The core
//! engine is sans-IO: the transport here is the mailbox's TLS 1.3 agent.
//! The session lock is held only to read and to save, never during a
//! provider call. No record here carries a secret value: a new value goes
//! in (assisted providers), nothing comes back out.
//!
//! Not to confuse with `rotation.rs`, the account key rotation.

use std::collections::BTreeMap;

use onepass_core::Id;
use onepass_core::model::Item;
use onepass_core::secret_rotation::{
    self, Http, HttpError, HttpRequest, HttpResponse, OldKey, Policy, ProviderKind, ReminderKind,
    Revocation, RotationError, Status,
};
use onepass_mailbox::{MailboxError, ProviderHttp};
use time::{Date, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

use crate::convert::{date_to_ffi, id_hex, parse_id};
use crate::error::{OnePassError, invalid};
use crate::session::{Session, find_item, find_vault};
use crate::types::FfiDate;

/// Who issues and revokes the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRotationProvider {
    GithubPat,
    GithubApp,
    OpenAi,
    Stripe,
    Azure,
    Manual,
}

impl From<ProviderKind> for FfiRotationProvider {
    fn from(p: ProviderKind) -> Self {
        match p {
            ProviderKind::GithubPat => Self::GithubPat,
            ProviderKind::GithubApp => Self::GithubApp,
            ProviderKind::OpenAi => Self::OpenAi,
            ProviderKind::Stripe => Self::Stripe,
            ProviderKind::Azure => Self::Azure,
            ProviderKind::Manual => Self::Manual,
        }
    }
}

impl From<FfiRotationProvider> for ProviderKind {
    fn from(p: FfiRotationProvider) -> Self {
        match p {
            FfiRotationProvider::GithubPat => Self::GithubPat,
            FfiRotationProvider::GithubApp => Self::GithubApp,
            FfiRotationProvider::OpenAi => Self::OpenAi,
            FfiRotationProvider::Stripe => Self::Stripe,
            FfiRotationProvider::Azure => Self::Azure,
            FfiRotationProvider::Manual => Self::Manual,
        }
    }
}

/// What the editor needs to know about a provider.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationProviderInfo {
    pub provider: FfiRotationProvider,
    /// Stable id (`openai`, `github_pat`...), also the string key prefix.
    pub id: String,
    /// `true`: Cleon creates the new key itself. `false`: the user creates
    /// it at the provider and pastes it.
    pub automatic: bool,
    /// Parameters the provider needs (`project_id`, `tenant_id`...).
    pub required_params: Vec<String>,
    /// Field of the item that holds the secret by default.
    pub default_field: String,
    /// Where the user manages keys by hand, if any.
    pub console_url: Option<String>,
}

/// One provider parameter. Never a secret: secrets live in the admin item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationParam {
    pub name: String,
    pub value: String,
}

/// The editable part of a rotation policy.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationPolicy {
    pub provider: FfiRotationProvider,
    /// Item holding the provider's admin credential, if the provider needs
    /// one. Any vault of the account.
    pub admin_item_id: Option<String>,
    /// Field of the item that holds the secret.
    pub field: String,
    /// Rotate every N days; `None`: only on demand.
    pub interval_days: Option<u16>,
    /// Warn this many days before the next rotation or the expiry.
    pub warn_days: u16,
    /// Keep the old version valid this many days after a rotation.
    pub grace_days: u16,
    /// Provider id of the current version, when known.
    pub key_id: Option<String>,
    pub params: Vec<FfiRotationParam>,
}

/// What became of a replaced version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRotationRevocation {
    /// Revoked at the end of the grace period.
    Pending,
    Revoked,
    /// The user revokes it at the provider, then confirms.
    Manual,
}

/// One replaced version, never with its value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationPrevious {
    pub index: u32,
    pub key_id: Option<String>,
    pub replaced_on: FfiDate,
    pub revoke_after: FfiDate,
    pub revocation: FfiRotationRevocation,
    /// The vault still holds the old value (grace period or manual).
    pub value_kept: bool,
}

/// Outcome of the last attempt.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRotationStatus {
    Never,
    Ok,
    /// Stable code of the failure (`verify_failed`, `issue_http_401`...).
    Failed {
        code: String,
    },
    ManualRevoke,
}

/// The rotation section of an item's detail screen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationInfo {
    pub policy: FfiRotationPolicy,
    pub automatic: bool,
    pub last_rotated: Option<FfiDate>,
    pub next_due: Option<FfiDate>,
    /// The next rotation date is today or past.
    pub due: bool,
    /// The next rotation falls within the warning window.
    pub soon: bool,
    pub expires_on: Option<FfiDate>,
    pub status: FfiRotationStatus,
    /// Oldest first.
    pub history: Vec<FfiRotationPrevious>,
    pub revoke_pending: u32,
    pub console_url: Option<String>,
    /// Required parameters still empty: the policy cannot run yet.
    pub missing_params: Vec<String>,
}

/// What happened to the old version after a rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOldKey {
    Revoked,
    /// Valid until `old_key_until`, revoked then.
    Deferred,
    /// The user revokes it at the provider.
    Manual,
    /// There was no old version.
    None,
    /// Revocation failed; retried with the next due run.
    RevokeFailed,
}

/// Result of "Rotate now". A provider failure is a result, not an error,
/// so the app can show its code; `Err` is kept for a locked session, an
/// unknown item or a bad argument.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationResult {
    pub ok: bool,
    /// Stable failure code, empty when `ok`.
    pub error_code: String,
    /// English description of the failure (logs and support), empty when `ok`.
    pub error_message: String,
    pub rotated_on: Option<FfiDate>,
    pub expires_on: Option<FfiDate>,
    pub old_key: FfiOldKey,
    pub old_key_until: Option<FfiDate>,
    pub next_due: Option<FfiDate>,
}

/// Why a reminder fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRotationReminderKind {
    Expiry,
    Rotation,
}

/// A local notification to schedule. The title is the item's title.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationReminder {
    pub item_id: String,
    pub vault_id: String,
    pub title: String,
    pub kind: FfiRotationReminderKind,
    /// The expiry or rotation date.
    pub on: FfiDate,
    /// The day to notify (never before today).
    pub notify_on: FfiDate,
}

/// Summary of a pass over the due rotations and revocations.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiRotationDueSummary {
    pub rotated: u32,
    pub revoked: u32,
    /// Old versions now waiting for a revocation by hand.
    pub manual: u32,
    pub failed: u32,
    /// Due items whose provider needs the user (no automatic rotation).
    pub assisted_item_ids: Vec<String>,
}

/// Every provider, in display order.
#[uniffi::export]
pub fn secret_rotation_providers() -> Vec<FfiRotationProviderInfo> {
    ProviderKind::ALL
        .iter()
        .map(|p| FfiRotationProviderInfo {
            provider: (*p).into(),
            id: p.id().to_owned(),
            automatic: p.automatic(),
            required_params: p
                .required_params()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            default_field: p.default_field().to_owned(),
            console_url: p.console_url().map(str::to_owned),
        })
        .collect()
}

fn policy_to_ffi(p: &Policy) -> FfiRotationPolicy {
    FfiRotationPolicy {
        provider: p.provider.into(),
        admin_item_id: p.admin.map(id_hex),
        field: p.field.clone(),
        interval_days: p.interval_days,
        warn_days: p.warn_days,
        grace_days: p.grace_days,
        key_id: p.key_id.clone(),
        params: p
            .params
            .iter()
            .map(|(name, value)| FfiRotationParam {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
    }
}

fn status_to_ffi(s: &Status) -> FfiRotationStatus {
    match s {
        Status::Never => FfiRotationStatus::Never,
        Status::Ok => FfiRotationStatus::Ok,
        Status::Failed(code) => FfiRotationStatus::Failed { code: code.clone() },
        Status::ManualRevoke => FfiRotationStatus::ManualRevoke,
    }
}

fn info(item: &Item, today: Date) -> Option<FfiRotationInfo> {
    let s = secret_rotation::state(item, today)?;
    let p = &s.policy;
    let missing_params = p
        .provider
        .required_params()
        .iter()
        .filter(|n| p.param(n).is_none_or(|v| v.trim().is_empty()))
        .map(|n| (*n).to_owned())
        .collect();
    Some(FfiRotationInfo {
        policy: policy_to_ffi(p),
        automatic: p.provider.automatic(),
        last_rotated: p.last.map(date_to_ffi),
        next_due: s.next_due.map(date_to_ffi),
        due: s.due,
        soon: s.soon,
        expires_on: s.expires_on.map(date_to_ffi),
        status: status_to_ffi(&p.status),
        history: s
            .history
            .iter()
            .map(|h| FfiRotationPrevious {
                index: h.index,
                key_id: h.key_id.clone(),
                replaced_on: date_to_ffi(h.replaced_on),
                revoke_after: date_to_ffi(h.revoke_after),
                revocation: match h.revocation {
                    Revocation::Pending => FfiRotationRevocation::Pending,
                    Revocation::Revoked => FfiRotationRevocation::Revoked,
                    Revocation::Manual => FfiRotationRevocation::Manual,
                },
                value_kept: h.has_value,
            })
            .collect(),
        revoke_pending: s.revoke_pending,
        console_url: p.provider.console_url().map(str::to_owned),
        missing_params,
    })
}

fn failed(e: &RotationError) -> FfiRotationResult {
    FfiRotationResult {
        ok: false,
        error_code: e.code(),
        error_message: e.to_string(),
        rotated_on: None,
        expires_on: None,
        old_key: FfiOldKey::None,
        old_key_until: None,
        next_due: None,
    }
}

/// The target item, its vault and the policy's admin item, read under the
/// lock.
struct Loaded {
    vault_id: Id,
    item: Item,
    admin: Option<Item>,
}

fn find_anywhere(repo: &mut crate::session::Repo, id: Id) -> Result<Option<Item>, OnePassError> {
    for v in repo.vaults()? {
        if let Some(i) = repo
            .items(&v)?
            .into_iter()
            .find(|i| i.id == id && i.trashed_at.is_none())
        {
            return Ok(Some(i));
        }
    }
    Ok(None)
}

impl Session {
    fn rotation_load(&self, vault_id: Id, item_id: Id) -> Result<Loaded, OnePassError> {
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item = find_item(repo, &vault, item_id)?;
            let admin = match Policy::read(&item).and_then(|p| p.admin) {
                Some(a) => find_anywhere(repo, a)?,
                None => None,
            };
            Ok(Loaded {
                vault_id,
                item,
                admin,
            })
        })
    }

    fn rotation_save(&self, vault_id: Id, item: &Item) -> onepass_core::Result<()> {
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.save_item(&vault, item.clone())?)
        })
        .map_err(|_| onepass_core::Error::Store("rotation save".into()))
    }

    /// "Rotate now" over a given transport. The apps call
    /// [`Session::secret_rotation_rotate`]; the tests pass a scripted one.
    #[doc(hidden)]
    pub fn secret_rotation_rotate_using(
        &self,
        vault_id: String,
        item_id: String,
        new_value: Option<String>,
        http: &dyn Http,
    ) -> Result<FfiRotationResult, OnePassError> {
        let (vid, iid) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let mut l = self.rotation_load(vid, iid)?;
        let supplied = new_value.map(Zeroizing::new);
        let mut save = |i: &Item| self.rotation_save(l.vault_id, i);
        let now = OffsetDateTime::now_utc();
        Ok(
            match secret_rotation::rotate(
                &mut l.item,
                l.admin.as_ref(),
                http,
                now,
                supplied,
                &mut save,
            ) {
                Err(e) => failed(&e),
                Ok(r) => {
                    let (old_key, old_key_until) = match r.old {
                        OldKey::Revoked => (FfiOldKey::Revoked, None),
                        OldKey::Deferred(d) => (FfiOldKey::Deferred, Some(date_to_ffi(d))),
                        OldKey::Manual => (FfiOldKey::Manual, None),
                        OldKey::None => (FfiOldKey::None, None),
                        OldKey::RevokeFailed => (FfiOldKey::RevokeFailed, None),
                    };
                    FfiRotationResult {
                        ok: true,
                        error_code: String::new(),
                        error_message: String::new(),
                        rotated_on: Some(date_to_ffi(r.rotated_on)),
                        expires_on: r.expires_on.map(date_to_ffi),
                        old_key,
                        old_key_until,
                        next_due: r.next_due.map(date_to_ffi),
                    }
                }
            },
        )
    }

    /// The due pass over a given transport (see
    /// [`Session::secret_rotation_run_due`]).
    #[doc(hidden)]
    pub fn secret_rotation_run_due_using(
        &self,
        http: &dyn Http,
    ) -> Result<FfiRotationDueSummary, OnePassError> {
        let now = OffsetDateTime::now_utc();
        let today = now.date();
        let (due, places) = self.with(|repo| {
            let mut all: Vec<(Id, Item)> = Vec::new();
            for v in repo.vaults()? {
                for i in repo.items(&v)? {
                    all.push((v.id, i));
                }
            }
            let due = secret_rotation::due_items(all.iter().map(|(_, i)| i), today);
            let places: BTreeMap<Id, Id> = all.iter().map(|(v, i)| (i.id, *v)).collect();
            Ok((due, places))
        })?;
        let mut sum = FfiRotationDueSummary {
            rotated: 0,
            revoked: 0,
            manual: 0,
            failed: 0,
            assisted_item_ids: due.assisted.iter().map(|i| id_hex(*i)).collect(),
        };
        for id in due.rotate.iter().chain(due.revoke.iter()) {
            let Some(vid) = places.get(id).copied() else {
                continue;
            };
            // Reload: a rotation earlier in this pass may have saved it.
            let Ok(mut l) = self.rotation_load(vid, *id) else {
                sum.failed += 1;
                continue;
            };
            let mut save = |i: &Item| self.rotation_save(vid, i);
            let rotate_now = due.rotate.contains(id)
                && secret_rotation::state(&l.item, today).is_some_and(|s| s.due);
            if rotate_now {
                match secret_rotation::rotate(
                    &mut l.item,
                    l.admin.as_ref(),
                    http,
                    now,
                    None,
                    &mut save,
                ) {
                    Ok(r) => {
                        sum.rotated += 1;
                        match r.old {
                            OldKey::Revoked => sum.revoked += 1,
                            OldKey::Manual => sum.manual += 1,
                            OldKey::RevokeFailed => sum.failed += 1,
                            OldKey::Deferred(_) | OldKey::None => {}
                        }
                    }
                    Err(_) => sum.failed += 1,
                }
            } else {
                match secret_rotation::revoke_due(
                    &mut l.item,
                    l.admin.as_ref(),
                    http,
                    now,
                    &mut save,
                ) {
                    Ok(s) => {
                        sum.revoked += s.revoked;
                        sum.manual += s.manual;
                        sum.failed += s.failed;
                    }
                    Err(_) => sum.failed += 1,
                }
            }
        }
        Ok(sum)
    }
}

#[uniffi::export]
impl Session {
    /// The rotation section of an item, `None` without a policy.
    pub fn secret_rotation_info(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<Option<FfiRotationInfo>, OnePassError> {
        let (vid, iid) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let item = self.with(|repo| {
            let vault = find_vault(repo, vid)?;
            find_item(repo, &vault, iid)
        })?;
        Ok(info(&item, OffsetDateTime::now_utc().date()))
    }

    /// Set the policy (`Some`) or remove it with its history (`None`). The
    /// state (last rotation, status, history) survives a policy edit.
    pub fn secret_rotation_set_policy(
        &self,
        vault_id: String,
        item_id: String,
        policy: Option<FfiRotationPolicy>,
    ) -> Result<(), OnePassError> {
        let (vid, iid) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let admin = match policy.as_ref().and_then(|p| p.admin_item_id.as_deref()) {
            Some(a) if !a.is_empty() => Some(parse_id(a)?),
            _ => None,
        };
        if let Some(p) = &policy {
            if p.field.trim().is_empty() {
                return Err(invalid("field"));
            }
            if p.interval_days == Some(0) {
                return Err(invalid("interval_days"));
            }
        }
        self.with(|repo| {
            let vault = find_vault(repo, vid)?;
            let mut item = find_item(repo, &vault, iid)?;
            match &policy {
                None => Policy::clear(&mut item),
                Some(f) => {
                    if admin == Some(item.id) && f.provider != FfiRotationProvider::Azure {
                        // Only Azure rotates its own credential.
                        return Err(invalid("admin_item_id"));
                    }
                    let provider = ProviderKind::from(f.provider);
                    let mut p = Policy::read(&item).unwrap_or_else(|| Policy::new(provider));
                    p.provider = provider;
                    p.admin = admin;
                    p.field = f.field.trim().to_owned();
                    p.interval_days = f.interval_days;
                    p.warn_days = f.warn_days;
                    p.grace_days = f.grace_days;
                    p.key_id = f.key_id.clone().filter(|k| !k.trim().is_empty());
                    p.params = f
                        .params
                        .iter()
                        .filter(|kv| !kv.name.trim().is_empty())
                        .map(|kv| (kv.name.trim().to_owned(), kv.value.trim().to_owned()))
                        .collect();
                    p.write(&mut item);
                }
            }
            Ok(repo.save_item(&vault, item)?)
        })
    }

    /// "Rotate now". `new_value` is required by the assisted providers
    /// (GitHub PAT, Stripe, manual) and refused by the automatic ones.
    /// Network calls run without the session lock.
    pub fn secret_rotation_rotate(
        &self,
        vault_id: String,
        item_id: String,
        new_value: Option<String>,
    ) -> Result<FfiRotationResult, OnePassError> {
        let http = AppHttp::new()?;
        self.secret_rotation_rotate_using(vault_id, item_id, new_value, &http)
    }

    /// The user revoked replaced version `index` at the provider: its value
    /// is erased from the vault.
    pub fn secret_rotation_confirm_revoked(
        &self,
        vault_id: String,
        item_id: String,
        index: u32,
    ) -> Result<(), OnePassError> {
        let (vid, iid) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vid)?;
            let mut item = find_item(repo, &vault, iid)?;
            if !secret_rotation::history(&item)
                .iter()
                .any(|h| h.index == index)
            {
                return Err(OnePassError::NotFound);
            }
            secret_rotation::confirm_manual_revoke(&mut item, index);
            Ok(repo.save_item(&vault, item)?)
        })
    }

    /// Rotates the automatic policies that are due and revokes the old
    /// versions whose grace period ended. Run at unlock and foreground,
    /// best effort.
    pub fn secret_rotation_run_due(&self) -> Result<FfiRotationDueSummary, OnePassError> {
        let http = AppHttp::new()?;
        self.secret_rotation_run_due_using(&http)
    }

    /// Notifications to schedule for API credentials and rotating items
    /// whose expiry or next rotation falls within `horizon_days`.
    pub fn secret_rotation_reminders(
        &self,
        horizon_days: u16,
    ) -> Result<Vec<FfiRotationReminder>, OnePassError> {
        let today = OffsetDateTime::now_utc().date();
        let items = self.with(|repo| {
            let mut all = Vec::new();
            for v in repo.vaults()? {
                all.extend(repo.items(&v)?);
            }
            Ok(all)
        })?;
        Ok(
            secret_rotation::reminders(items.iter(), today, horizon_days)
                .into_iter()
                .map(|r| FfiRotationReminder {
                    item_id: id_hex(r.item_id),
                    vault_id: id_hex(r.vault_id),
                    title: r.title,
                    kind: match r.kind {
                        ReminderKind::Expiry => FfiRotationReminderKind::Expiry,
                        ReminderKind::Rotation => FfiRotationReminderKind::Rotation,
                    },
                    on: date_to_ffi(r.on),
                    notify_on: date_to_ffi(r.notify_on),
                })
                .collect(),
        )
    }
}

/// HTTPS to the providers through the mailbox's TLS 1.3 agent.
pub(crate) struct AppHttp(ProviderHttp);

impl AppHttp {
    pub(crate) fn new() -> Result<AppHttp, OnePassError> {
        ProviderHttp::new()
            .map(AppHttp)
            .map_err(|_| invalid("https"))
    }
}

impl Http for AppHttp {
    fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(n, v)| (n.clone(), v.as_str().to_owned()))
            .collect();
        let result = self
            .0
            .send(req.method.as_str(), &req.url, &headers, &req.body);
        // Erase the copies of the header values (bearer tokens).
        for (_, v) in &mut headers {
            v.zeroize();
        }
        match result {
            Ok(r) => Ok(HttpResponse {
                status: r.status,
                headers: r.headers,
                body: Zeroizing::new(r.body),
            }),
            Err(MailboxError::Offline) => Err(HttpError::Offline),
            Err(MailboxError::Tls(_)) => Err(HttpError::Tls),
            Err(MailboxError::Malformed("response size")) => Err(HttpError::TooLarge),
            Err(_) => Err(HttpError::Refused),
        }
    }

    fn pause(&self, millis: u64) {
        std::thread::sleep(std::time::Duration::from_millis(millis));
    }
}
