//! Rotation policy, state and history as item sections (spec 3). No new
//! wire format: an item without these sections is an item that does not
//! rotate, and an older build shows them as ordinary fields.

use std::collections::BTreeMap;
use std::fmt;

use time::{Date, Duration, OffsetDateTime, UtcOffset};
use zeroize::Zeroizing;

use crate::id::Id;
use crate::model::{Field, FieldType, FieldValue, Item, Section};

/// Section of the policy and state.
pub const POLICY_SECTION: &str = "secret_rotation";
/// Prefix of the sections of replaced versions (`secret_rotation_prev_<n>`).
pub const PREVIOUS_PREFIX: &str = "secret_rotation_prev_";
/// Prefix of provider parameter fields in the policy section.
pub const PARAM_PREFIX: &str = "rotation_param_";

pub const DEFAULT_WARN_DAYS: u16 = 14;
pub const DEFAULT_GRACE_DAYS: u16 = 7;
/// Replaced versions kept; older revoked ones are dropped.
pub const MAX_PREVIOUS: usize = 5;

const F_PROVIDER: &str = "rotation_provider";
const F_ADMIN: &str = "rotation_admin";
const F_FIELD: &str = "rotation_field";
const F_WARN: &str = "rotation_warn_days";
const F_GRACE: &str = "rotation_grace_days";
const F_LAST: &str = "rotation_last";
const F_KEY_ID: &str = "rotation_key_id";
const F_STATUS: &str = "rotation_status";

const P_VALUE: &str = "prev_value";
const P_KEY_ID: &str = "prev_key_id";
const P_REPLACED: &str = "prev_replaced_on";
const P_REVOKE_AFTER: &str = "prev_revoke_after";
const P_REVOKED: &str = "prev_revoked";

/// Who issues and revokes the secret. Stored by [`ProviderKind::id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderKind {
    GithubPat,
    GithubApp,
    OpenAi,
    Stripe,
    Azure,
    Manual,
}

impl ProviderKind {
    pub const ALL: [ProviderKind; 6] = [
        ProviderKind::GithubPat,
        ProviderKind::GithubApp,
        ProviderKind::OpenAi,
        ProviderKind::Stripe,
        ProviderKind::Azure,
        ProviderKind::Manual,
    ];

    pub fn id(self) -> &'static str {
        match self {
            ProviderKind::GithubPat => "github_pat",
            ProviderKind::GithubApp => "github_app",
            ProviderKind::OpenAi => "openai",
            ProviderKind::Stripe => "stripe",
            ProviderKind::Azure => "azure",
            ProviderKind::Manual => "manual",
        }
    }

    pub fn parse(s: &str) -> Option<ProviderKind> {
        ProviderKind::ALL.into_iter().find(|p| p.id() == s.trim())
    }

    /// The provider issues the new key itself. Otherwise the user brings it
    /// (assisted mode) and OnePass only verifies and records it.
    pub fn automatic(self) -> bool {
        matches!(
            self,
            ProviderKind::GithubApp | ProviderKind::OpenAi | ProviderKind::Azure
        )
    }

    /// The field that rotates when the policy names none.
    pub fn default_field(self) -> &'static str {
        match self {
            ProviderKind::Azure => "secret",
            _ => "key",
        }
    }

    /// Parameters the provider needs (`rotation_param_<name>`).
    pub fn required_params(self) -> &'static [&'static str] {
        match self {
            ProviderKind::OpenAi => &["project_id"],
            ProviderKind::Azure => &["tenant_id", "app_object_id"],
            ProviderKind::GithubApp => &["installation_id"],
            _ => &[],
        }
    }

    /// Where the user revokes a key by hand, for the assisted providers.
    pub fn console_url(self) -> Option<&'static str> {
        match self {
            ProviderKind::GithubPat => Some("https://github.com/settings/personal-access-tokens"),
            ProviderKind::Stripe => Some("https://dashboard.stripe.com/apikeys"),
            ProviderKind::OpenAi => {
                Some("https://platform.openai.com/settings/organization/api-keys")
            }
            ProviderKind::Azure => {
                Some("https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps")
            }
            ProviderKind::GithubApp | ProviderKind::Manual => None,
        }
    }
}

/// Outcome of the last attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Never,
    Ok,
    /// Code of the failure (`RotationError::code`), never a value.
    Failed(String),
    /// An old version waits for a revocation by hand.
    ManualRevoke,
}

impl Status {
    fn parse(s: &str) -> Status {
        match s.trim() {
            "" => Status::Never,
            "ok" => Status::Ok,
            "manual_revoke" => Status::ManualRevoke,
            other => match other.strip_prefix("failed:") {
                Some(code) => Status::Failed(code.to_owned()),
                None => Status::Never,
            },
        }
    }

    pub fn as_text(&self) -> String {
        match self {
            Status::Never => String::new(),
            Status::Ok => "ok".into(),
            Status::ManualRevoke => "manual_revoke".into(),
            Status::Failed(code) => format!("failed:{code}"),
        }
    }
}

/// Policy and state of one item. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub provider: ProviderKind,
    pub admin: Option<Id>,
    pub field: String,
    /// `Item::rotate_every_days`.
    pub interval_days: Option<u16>,
    pub warn_days: u16,
    pub grace_days: u16,
    pub last: Option<Date>,
    pub key_id: Option<String>,
    pub status: Status,
    pub params: BTreeMap<String, String>,
}

impl Policy {
    pub fn new(provider: ProviderKind) -> Policy {
        Policy {
            provider,
            admin: None,
            field: provider.default_field().to_owned(),
            interval_days: None,
            warn_days: DEFAULT_WARN_DAYS,
            grace_days: DEFAULT_GRACE_DAYS,
            last: None,
            key_id: None,
            status: Status::Never,
            params: BTreeMap::new(),
        }
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .get(name)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// The policy of `item`, `None` when it has no rotation section or an
    /// unknown provider.
    pub fn read(item: &Item) -> Option<Policy> {
        let sec = item.sections.iter().find(|s| s.id == POLICY_SECTION)?;
        let get = |id: &str| sec.fields.iter().find(|f| f.id == id).map(|f| &f.value);
        let provider = ProviderKind::parse(&text(get(F_PROVIDER)?)?)?;
        let mut p = Policy::new(provider);
        p.admin = match get(F_ADMIN) {
            Some(FieldValue::ItemLink(id)) => Some(*id),
            _ => None,
        };
        if let Some(f) = get(F_FIELD).and_then(text).filter(|s| !s.trim().is_empty()) {
            p.field = f.trim().to_owned();
        }
        p.interval_days = item.rotate_every_days.filter(|d| *d > 0);
        if let Some(n) = get(F_WARN).and_then(number) {
            p.warn_days = n;
        }
        if let Some(n) = get(F_GRACE).and_then(number) {
            p.grace_days = n;
        }
        p.last = match get(F_LAST) {
            Some(FieldValue::Date(d)) => Some(*d),
            _ => None,
        };
        p.key_id = get(F_KEY_ID).and_then(text).filter(|s| !s.is_empty());
        p.status = get(F_STATUS)
            .and_then(text)
            .map_or(Status::Never, |s| Status::parse(&s));
        for f in &sec.fields {
            if let Some(name) = f.id.strip_prefix(PARAM_PREFIX)
                && let Some(v) = text(&f.value)
            {
                p.params.insert(name.to_owned(), v.trim().to_owned());
            }
        }
        Some(p)
    }

    /// Writes the policy section (replacing it) and `rotate_every_days`.
    pub fn write(&self, item: &mut Item) {
        let mut fields = vec![
            field(
                F_PROVIDER,
                "Fournisseur",
                FieldType::Menu,
                FieldValue::Menu(self.provider.id().into()),
            ),
            field(
                F_ADMIN,
                "Accès administrateur",
                FieldType::ItemLink,
                self.admin.map_or(FieldValue::Empty, FieldValue::ItemLink),
            ),
            field(
                F_FIELD,
                "Champ qui tourne",
                FieldType::Text,
                FieldValue::Text(self.field.clone()),
            ),
            field(
                F_WARN,
                "Alerte (jours avant)",
                FieldType::Number,
                FieldValue::Number(i64::from(self.warn_days)),
            ),
            field(
                F_GRACE,
                "Période de grâce (jours)",
                FieldType::Number,
                FieldValue::Number(i64::from(self.grace_days)),
            ),
            field(
                F_LAST,
                "Dernière rotation",
                FieldType::Date,
                self.last.map_or(FieldValue::Empty, FieldValue::Date),
            ),
            field(
                F_KEY_ID,
                "Id de la clé chez le fournisseur",
                FieldType::Text,
                FieldValue::Text(self.key_id.clone().unwrap_or_default()),
            ),
            field(
                F_STATUS,
                "État",
                FieldType::Text,
                FieldValue::Text(self.status.as_text()),
            ),
        ];
        for (name, v) in &self.params {
            fields.push(field(
                &format!("{PARAM_PREFIX}{name}"),
                name,
                FieldType::Text,
                FieldValue::Text(v.clone()),
            ));
        }
        let section = Section {
            id: POLICY_SECTION.into(),
            label: "Rotation".into(),
            fields,
        };
        match item.sections.iter_mut().find(|s| s.id == POLICY_SECTION) {
            Some(s) => *s = section,
            None => item.sections.push(section),
        }
        item.rotate_every_days = self.interval_days.filter(|d| *d > 0);
    }

    /// Removes the policy (history sections stay as a trace).
    pub fn clear(item: &mut Item) {
        item.sections.retain(|s| s.id != POLICY_SECTION);
        item.rotate_every_days = None;
    }

    /// Date of the next planned rotation: last rotation (or the key's
    /// `created_on`, or the item's creation) plus the interval.
    pub fn next_due(&self, item: &Item) -> Option<Date> {
        let every = self.interval_days?;
        let base = self.last.unwrap_or_else(|| created_on(item));
        base.checked_add(Duration::days(i64::from(every)))
    }
}

/// `created_on` of the item, else the date it was created (UTC).
pub(crate) fn created_on(item: &Item) -> Date {
    match item.field("created_on").map(|f| &f.value) {
        Some(FieldValue::Date(d)) => *d,
        _ => utc_date(item.created_at),
    }
}

pub(crate) fn utc_date(t: OffsetDateTime) -> Date {
    t.checked_to_offset(UtcOffset::UTC).unwrap_or(t).date()
}

fn field(id: &str, label: &str, kind: FieldType, value: FieldValue) -> Field {
    Field {
        id: id.into(),
        label: label.into(),
        kind,
        value,
        required: false,
        repeatable: false,
        autofill: false,
    }
}

fn text(v: &FieldValue) -> Option<String> {
    match v {
        FieldValue::Text(s) | FieldValue::Menu(s) => Some(s.clone()),
        _ => None,
    }
}

fn number(v: &FieldValue) -> Option<u16> {
    match v {
        FieldValue::Number(n) => u16::try_from(*n).ok(),
        FieldValue::Text(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// What became of a replaced version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    Pending,
    Revoked,
    /// The provider has no revocation API: the user revokes it by hand.
    Manual,
}

/// One replaced version, as listed (never with its value).
#[derive(Clone, PartialEq, Eq)]
pub struct Previous {
    pub index: u32,
    pub key_id: Option<String>,
    pub replaced_on: Date,
    pub revoke_after: Date,
    pub revocation: Revocation,
    pub has_value: bool,
}

impl fmt::Debug for Previous {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Previous")
            .field("index", &self.index)
            .field("key_id", &self.key_id)
            .field("replaced_on", &self.replaced_on)
            .field("revoke_after", &self.revoke_after)
            .field("revocation", &self.revocation)
            .field("has_value", &self.has_value)
            .finish()
    }
}

/// Replaced versions, oldest first.
pub fn history(item: &Item) -> Vec<Previous> {
    let mut out: Vec<Previous> = item
        .sections
        .iter()
        .filter_map(|s| {
            let index: u32 = s.id.strip_prefix(PREVIOUS_PREFIX)?.parse().ok()?;
            let get = |id: &str| s.fields.iter().find(|f| f.id == id).map(|f| &f.value);
            let date = |id: &str| match get(id) {
                Some(FieldValue::Date(d)) => Some(*d),
                _ => None,
            };
            let replaced_on = date(P_REPLACED)?;
            let revocation = match get(P_REVOKED).and_then(text).as_deref() {
                Some("yes") => Revocation::Revoked,
                Some("manual") => Revocation::Manual,
                _ => Revocation::Pending,
            };
            Some(Previous {
                index,
                key_id: get(P_KEY_ID).and_then(text).filter(|s| !s.is_empty()),
                replaced_on,
                revoke_after: date(P_REVOKE_AFTER).unwrap_or(replaced_on),
                revocation,
                has_value: matches!(get(P_VALUE), Some(FieldValue::Concealed(v)) if !v.is_empty()),
            })
        })
        .collect();
    out.sort_by_key(|p| p.index);
    out
}

/// The value of a replaced version, while it is kept.
pub(crate) fn previous_value(item: &Item, index: u32) -> Option<Zeroizing<String>> {
    let id = format!("{PREVIOUS_PREFIX}{index}");
    let sec = item.sections.iter().find(|s| s.id == id)?;
    match &sec.fields.iter().find(|f| f.id == P_VALUE)?.value {
        FieldValue::Concealed(v) if !v.is_empty() => Some(v.clone()),
        _ => None,
    }
}

/// Keeps a replaced version and trims the oldest revoked ones beyond
/// `MAX_PREVIOUS`. Returns its index.
pub(crate) fn push_previous(
    item: &mut Item,
    value: Zeroizing<String>,
    key_id: Option<&str>,
    replaced_on: Date,
    revoke_after: Date,
) -> u32 {
    let index = history(item)
        .last()
        .map_or(1, |p| p.index.saturating_add(1));
    item.sections.push(Section {
        id: format!("{PREVIOUS_PREFIX}{index}"),
        label: "Version précédente".into(),
        fields: vec![
            field(
                P_VALUE,
                "Valeur",
                FieldType::Concealed,
                FieldValue::Concealed(value),
            ),
            field(
                P_KEY_ID,
                "Id chez le fournisseur",
                FieldType::Text,
                FieldValue::Text(key_id.unwrap_or_default().into()),
            ),
            field(
                P_REPLACED,
                "Remplacée le",
                FieldType::Date,
                FieldValue::Date(replaced_on),
            ),
            field(
                P_REVOKE_AFTER,
                "Révoquer après",
                FieldType::Date,
                FieldValue::Date(revoke_after),
            ),
            field(
                P_REVOKED,
                "Révoquée",
                FieldType::Text,
                FieldValue::Text(String::new()),
            ),
        ],
    });
    let all = history(item);
    let extra = all.len().saturating_sub(MAX_PREVIOUS);
    let drop: Vec<String> = all
        .iter()
        .filter(|p| p.revocation != Revocation::Pending)
        .take(extra)
        .map(|p| format!("{PREVIOUS_PREFIX}{}", p.index))
        .collect();
    item.sections.retain(|s| !drop.contains(&s.id));
    index
}

/// Marks a replaced version revoked (or left to the user) and erases its
/// value: once revoked at the provider, it is useless and only a risk.
pub(crate) fn mark_previous(item: &mut Item, index: u32, how: Revocation) {
    let id = format!("{PREVIOUS_PREFIX}{index}");
    let Some(sec) = item.sections.iter_mut().find(|s| s.id == id) else {
        return;
    };
    for f in &mut sec.fields {
        match f.id.as_str() {
            P_REVOKED => {
                f.value = FieldValue::Text(
                    match how {
                        Revocation::Revoked => "yes",
                        Revocation::Manual => "manual",
                        Revocation::Pending => "",
                    }
                    .into(),
                );
            }
            P_VALUE if how == Revocation::Revoked => f.value = FieldValue::Empty,
            _ => {}
        }
    }
}

/// The user revoked a version by hand: erase its value and record it.
pub fn confirm_manual_revoke(item: &mut Item, index: u32) {
    mark_previous(item, index, Revocation::Revoked);
    if let Some(mut p) = Policy::read(item) {
        let left = history(item)
            .iter()
            .any(|h| h.revocation == Revocation::Manual);
        if !left && p.status == Status::ManualRevoke {
            p.status = Status::Ok;
            p.write(item);
        }
    }
}

/// `true` for the sections the apps hide from their generic rendering.
pub fn is_rotation_section(id: &str) -> bool {
    id == POLICY_SECTION || id.starts_with(PREVIOUS_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemType, new_item};
    use time::macros::date;

    #[test]
    fn round_trip_and_legacy_item() {
        let mut item = new_item(ItemType::ApiCredential, Id([1; 16]), "OpenAI prod");
        let before = item.clone();
        assert_eq!(Policy::read(&item), None);
        assert!(history(&item).is_empty());
        // An item without policy reads the same after a no-op.
        assert_eq!(item, before);

        let mut p = Policy::new(ProviderKind::OpenAi);
        p.interval_days = Some(90);
        p.admin = Some(Id([2; 16]));
        p.params.insert("project_id".into(), "proj_1".into());
        p.last = Some(date!(2026 - 11 - 01));
        p.status = Status::Failed("verify_failed".into());
        p.write(&mut item);
        let back = Policy::read(&item).unwrap();
        assert_eq!(back, p);
        assert_eq!(item.rotate_every_days, Some(90));
        assert_eq!(back.next_due(&item), Some(date!(2027 - 01 - 30)));
        // Rewrite replaces, never duplicates.
        p.write(&mut item);
        assert_eq!(
            item.sections
                .iter()
                .filter(|s| s.id == POLICY_SECTION)
                .count(),
            1
        );
        Policy::clear(&mut item);
        assert_eq!(Policy::read(&item), None);
        assert_eq!(item.rotate_every_days, None);
    }

    #[test]
    fn history_trims_only_revoked() {
        let mut item = new_item(ItemType::ApiCredential, Id([1; 16]), "k");
        for i in 0..7u8 {
            let idx = push_previous(
                &mut item,
                Zeroizing::new(format!("old-{i}")),
                None,
                date!(2026 - 01 - 01),
                date!(2026 - 01 - 08),
            );
            if i < 3 {
                mark_previous(&mut item, idx, Revocation::Revoked);
            }
        }
        let h = history(&item);
        // Seven pushed, three revoked: the two oldest revoked are dropped.
        assert_eq!(h.len(), 5);
        assert!(h.iter().all(|p| p.index >= 3));
        assert_eq!(previous_value(&item, 3), None);
        assert_eq!(previous_value(&item, 7).unwrap().as_str(), "old-6");
        assert!(!format!("{h:?}").contains("old-"));
    }
}
