use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};

use crate::id::Id;
use crate::model::agent_policy::AgentPolicySlot;
use crate::model::events::ItemEvent;
use crate::model::field::{AttachmentRef, Field, FieldValue, PasswordHistoryEntry, Section};
use crate::model::key_use::KeyUseTrailer;
use crate::model::templates::ItemType;
use crate::model::usage::{Forgotten, SiteUsage};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchRule {
    Domain,
    ExactHost,
    ExactUrl,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemUrl {
    pub label: String,
    pub url: String,
    pub rule: MatchRule,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    pub label: String,
    pub address: Option<String>,
    pub lat: f64,
    pub lon: f64,
    pub radius_m: u32,
    pub suggest_nearby: bool,
}

/// Identity provider of a login. Postcard encodes variants by index: new variants
/// must only ever be appended at the end, never inserted or reordered
/// (pinned by `model::wire_tests`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provider {
    Google,
    Apple,
    Microsoft,
    GitHub,
    Facebook,
    X,
    LinkedIn,
    Discord,
    Slack,
    Okta,
    EntraId,
    CustomOidc(String),
    CustomSaml(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginMethod {
    Password,
    Passkey,
    Provider {
        provider: Provider,
        account: Id,
        relay_email: Option<String>,
    },
}

/// Tag of a Login the extension saved right after filling a generated
/// password, before the form was sent (spec 7). Dropped on confirmation.
pub const PENDING_TAG: &str = "onepass:pending";
/// Tag of a Login whose generated password is weak because the site imposed
/// it (under 60 bits, spec 8).
pub const WEAK_BY_SITE_TAG: &str = "onepass:weak-by-site";
/// Tag of the account profile item (`repo::profile`): never listed.
pub const PROFILE_TAG: &str = "onepass:profile";
/// Tag of the privacy request tracker (`repo::privacy`): a hidden system item like the
/// profile, never listed.
pub const PRIVACY_TAG: &str = "onepass:privacy";
/// Tag of an item that leaves the device in Travel Mode even when its vault
/// stays (`repo::travel`, spec 2026-11-02).
pub const TRAVEL_HIDDEN_TAG: &str = "onepass:travel-hidden";
/// Tag of an item behind extra protection in Travel Mode: password and
/// biometrics in the app, offered nowhere else (spec 2026-11-02).
pub const TRAVEL_GUARD_TAG: &str = "onepass:travel-guard";
/// Tag of an item whose icon is its category artwork rather than its site's
/// favicon (spec 2026-11-13, item editor in cards).
pub const ICON_CATEGORY_TAG: &str = "onepass:icon-category";
/// Tag of an item on the emergency sheet (spec 2026-12-04, OP-40).
pub const EMERGENCY_TAG: &str = "onepass:emergency";
/// Prefix of the tags naming the fields shown on the emergency sheet, one
/// tag per field: `onepass:emergency-field:<field id>`.
pub const EMERGENCY_FIELD_TAG_PREFIX: &str = "onepass:emergency-field:";

/// True for the reserved emergency tags (`EMERGENCY_TAG` and the field
/// marks): never listed as user tags.
pub fn is_emergency_tag(tag: &str) -> bool {
    tag == EMERGENCY_TAG || tag.starts_with(EMERGENCY_FIELD_TAG_PREFIX)
}

/// Add `tag` once when `on`, remove every copy otherwise.
fn set_tag(tags: &mut Vec<String>, tag: &str, on: bool) {
    tags.retain(|t| t != tag);
    if on {
        tags.push(tag.to_owned());
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub id: Id,
    pub vault_id: Id,
    pub item_type: ItemType,
    pub title: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub color: Option<String>,
    pub custom_icon: Option<AttachmentRef>,
    pub notes: String,
    pub urls: Vec<ItemUrl>,
    pub apps: Vec<String>,
    pub locations: Vec<Location>,
    pub login_methods: Vec<LoginMethod>,
    pub sections: Vec<Section>,
    pub attachments: Vec<AttachmentRef>,
    pub expires: Option<Date>,
    pub rotate_every_days: Option<u16>,
    pub reprompt: bool,
    pub hide_from_autofill: bool,
    pub watchtower_exclusions: Vec<String>,
    pub on_watch: bool,
    pub archived: bool,
    pub trashed_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub password_history: Vec<PasswordHistoryEntry>,
    /// Timeline (see `model::events`). Not part of the serde form of the
    /// item: sealed as a trailer after it, so older records still decode.
    #[serde(skip)]
    pub events: Vec<ItemEvent>,
    /// Per-site fill memory (see `model::usage`). Sealed in a second
    /// trailer, never in the serde form: the MCP and the CLI never see it.
    #[serde(skip)]
    pub usage: Vec<SiteUsage>,
    /// Sites forgotten on purpose, sealed with `usage`.
    #[serde(skip)]
    pub usage_forgotten: Vec<Forgotten>,
    /// Key-use log (see `model::key_use`). Sealed in a third trailer, never
    /// in the serde form: the MCP and the CLI never see it.
    #[serde(skip)]
    pub key_uses: KeyUseTrailer,
    /// Agent policy (see `model::agent_policy`). Sealed in a fourth
    /// trailer, never in the serde form: the MCP and the CLI never see it.
    #[serde(skip)]
    pub agent_policy: AgentPolicySlot,
}

impl Item {
    /// The key-use log and its tombstone, as sealed.
    pub fn key_use_trailer(&self) -> KeyUseTrailer {
        self.key_uses.clone()
    }

    pub fn set_key_use_trailer(&mut self, t: KeyUseTrailer) {
        self.key_uses = t;
    }

    /// Carries `PENDING_TAG`: saved before the form was sent, not confirmed yet.
    pub fn is_pending(&self) -> bool {
        self.tags.iter().any(|t| t == PENDING_TAG)
    }

    /// Carries `PROFILE_TAG`: the hidden account profile item.
    pub fn is_profile(&self) -> bool {
        self.tags.iter().any(|t| t == PROFILE_TAG)
    }

    /// Carries `PRIVACY_TAG`: the hidden privacy request tracker.
    pub fn is_privacy_tracker(&self) -> bool {
        self.tags.iter().any(|t| t == PRIVACY_TAG)
    }

    /// A hidden system item of the account (the profile, the privacy tracker): never listed,
    /// filled, exported, checked or shared.
    pub fn is_hidden_system(&self) -> bool {
        self.is_profile() || self.is_privacy_tracker()
    }

    /// Carries `TRAVEL_HIDDEN_TAG`: leaves the device in Travel Mode.
    pub fn travel_hidden(&self) -> bool {
        self.tags.iter().any(|t| t == TRAVEL_HIDDEN_TAG)
    }

    /// Carries `TRAVEL_GUARD_TAG`: extra protection in Travel Mode.
    pub fn travel_guarded(&self) -> bool {
        self.tags.iter().any(|t| t == TRAVEL_GUARD_TAG)
    }

    /// Add or remove `TRAVEL_HIDDEN_TAG` (never twice).
    pub fn set_travel_hidden(&mut self, on: bool) {
        set_tag(&mut self.tags, TRAVEL_HIDDEN_TAG, on);
    }

    /// Add or remove `TRAVEL_GUARD_TAG` (never twice).
    pub fn set_travel_guarded(&mut self, on: bool) {
        set_tag(&mut self.tags, TRAVEL_GUARD_TAG, on);
    }

    /// Carries `ICON_CATEGORY_TAG`: drawn with its category artwork.
    pub fn icon_category(&self) -> bool {
        self.tags.iter().any(|t| t == ICON_CATEGORY_TAG)
    }

    /// Add or remove `ICON_CATEGORY_TAG` (never twice).
    pub fn set_icon_category(&mut self, on: bool) {
        set_tag(&mut self.tags, ICON_CATEGORY_TAG, on);
    }

    /// Carries `EMERGENCY_TAG`: on the emergency sheet.
    pub fn is_emergency(&self) -> bool {
        self.tags.iter().any(|t| t == EMERGENCY_TAG)
    }

    /// Add or remove `EMERGENCY_TAG` (never twice). The field marks stay:
    /// turning the sheet back on finds them again.
    pub fn set_emergency(&mut self, on: bool) {
        set_tag(&mut self.tags, EMERGENCY_TAG, on);
    }

    /// The ids of the fields marked for the emergency sheet, in tag order,
    /// without duplicates.
    pub fn emergency_fields(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for id in self
            .tags
            .iter()
            .filter_map(|t| t.strip_prefix(EMERGENCY_FIELD_TAG_PREFIX))
        {
            if !id.is_empty() && !out.iter().any(|o| o == id) {
                out.push(id.to_owned());
            }
        }
        out
    }

    /// Replace the field marks by `ids` (empty and repeated ids dropped).
    pub fn set_emergency_fields(&mut self, ids: &[String]) {
        self.tags
            .retain(|t| !t.starts_with(EMERGENCY_FIELD_TAG_PREFIX));
        let mut seen: Vec<&str> = Vec::new();
        for id in ids {
            if id.is_empty() || seen.contains(&id.as_str()) {
                continue;
            }
            seen.push(id);
            self.tags.push(format!("{EMERGENCY_FIELD_TAG_PREFIX}{id}"));
        }
    }

    /// First field with this id, searching sections in order.
    pub fn field(&self, id: &str) -> Option<&Field> {
        self.sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .find(|f| f.id == id)
    }

    pub fn field_mut(&mut self, id: &str) -> Option<&mut Field> {
        self.sections
            .iter_mut()
            .flat_map(|s| s.fields.iter_mut())
            .find(|f| f.id == id)
    }

    /// Short line shown under the title: the username of a login, empty
    /// for other types.
    pub fn subtitle(&self) -> String {
        match self.item_type {
            ItemType::Login => match self.field("username").map(|f| &f.value) {
                Some(FieldValue::Text(v) | FieldValue::Email(v)) => v.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::field::{Field, FieldType, Section};
    use time::macros::{date, datetime};
    use zeroize::Zeroizing;

    fn field(id: &str, kind: FieldType, value: FieldValue) -> Field {
        Field {
            id: id.into(),
            label: id.into(),
            kind,
            value,
            required: false,
            repeatable: false,
            autofill: true,
        }
    }

    fn sample_login() -> Item {
        let place = Location {
            label: "Home".into(),
            address: Some("1 Main St".into()),
            lat: 37.44,
            lon: -122.14,
            radius_m: 200,
            suggest_nearby: true,
        };
        Item {
            id: Id::new(),
            vault_id: Id::new(),
            item_type: ItemType::Login,
            title: "GitHub".into(),
            tags: vec!["dev".into()],
            favorite: true,
            color: None,
            custom_icon: None,
            notes: String::new(),
            urls: vec![ItemUrl {
                label: "site".into(),
                url: "https://github.com".into(),
                rule: MatchRule::Domain,
                primary: true,
            }],
            apps: vec![],
            locations: vec![place.clone()],
            login_methods: vec![
                LoginMethod::Password,
                LoginMethod::Provider {
                    provider: Provider::GitHub,
                    account: Id::new(),
                    relay_email: None,
                },
            ],
            sections: vec![Section {
                id: "main".into(),
                label: "Main".into(),
                fields: vec![
                    field(
                        "username",
                        FieldType::Text,
                        FieldValue::Text("quentin@example.com".into()),
                    ),
                    field(
                        "password",
                        FieldType::Password,
                        FieldValue::Password(Zeroizing::new("hunter2".into())),
                    ),
                    field(
                        "otp",
                        FieldType::Otp,
                        FieldValue::Otp(Zeroizing::new("otpauth://totp/x?secret=ABC".into())),
                    ),
                    field("place", FieldType::Location, FieldValue::Location(place)),
                ],
            }],
            attachments: vec![],
            expires: Some(date!(2030 - 01 - 31)),
            rotate_every_days: Some(90),
            reprompt: false,
            hide_from_autofill: false,
            watchtower_exclusions: vec![],
            on_watch: false,
            archived: false,
            trashed_at: None,
            created_at: datetime!(2026-10-25 12:00 UTC),
            updated_at: datetime!(2026-10-25 12:00 UTC),
            password_history: vec![PasswordHistoryEntry {
                value: Zeroizing::new("old-secret".into()),
                replaced_at: datetime!(2026-10-01 08:00 UTC),
            }],
            events: vec![],
            usage: vec![],
            usage_forgotten: vec![],
            key_uses: KeyUseTrailer::default(),
            agent_policy: AgentPolicySlot::None,
        }
    }

    #[test]
    fn emergency_tag_toggles_once_and_keeps_field_marks() {
        let mut item = sample_login();
        assert!(!item.is_emergency());
        item.set_emergency(true);
        item.set_emergency(true);
        assert!(item.is_emergency());
        assert_eq!(item.tags.iter().filter(|t| *t == EMERGENCY_TAG).count(), 1);
        item.set_emergency_fields(&["username".into()]);
        item.set_emergency(false);
        assert!(!item.is_emergency());
        assert_eq!(item.emergency_fields(), vec!["username".to_string()]);
    }

    #[test]
    fn emergency_fields_replace_dedupe_and_skip_empty() {
        let mut item = sample_login();
        item.set_emergency_fields(&[
            "username".into(),
            String::new(),
            "password".into(),
            "username".into(),
        ]);
        assert_eq!(
            item.emergency_fields(),
            vec!["username".to_string(), "password".to_string()]
        );
        item.set_emergency_fields(&["otp".into()]);
        assert_eq!(item.emergency_fields(), vec!["otp".to_string()]);
        assert!(item.tags.contains(&"dev".to_string()));
        item.set_emergency_fields(&[]);
        assert!(item.emergency_fields().is_empty());
        assert!(!item.tags.iter().any(|t| is_emergency_tag(t)));
    }

    #[test]
    fn emergency_tags_are_reserved() {
        assert!(is_emergency_tag(EMERGENCY_TAG));
        assert!(is_emergency_tag("onepass:emergency-field:pin"));
        assert!(!is_emergency_tag("emergency"));
        assert!(!is_emergency_tag("onepass:travel-hidden"));
    }

    #[test]
    fn icon_category_tag_toggles_once() {
        let mut item = sample_login();
        assert!(!item.icon_category());
        item.set_icon_category(true);
        item.set_icon_category(true);
        assert!(item.icon_category());
        assert_eq!(
            item.tags.iter().filter(|t| *t == ICON_CATEGORY_TAG).count(),
            1
        );
        item.set_icon_category(false);
        assert!(!item.icon_category());
        assert!(!item.tags.iter().any(|t| t == ICON_CATEGORY_TAG));
    }

    #[test]
    fn item_roundtrips_through_postcard() {
        let item = sample_login();
        let bytes = postcard::to_allocvec(&item).unwrap();
        assert_eq!(postcard::from_bytes::<Item>(&bytes).unwrap(), item);
    }

    #[test]
    fn debug_masks_secret_values() {
        let s = format!("{:?}", sample_login());
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("old-secret"));
        assert!(!s.contains("secret=ABC"));
        assert!(s.contains("**"));
    }

    #[test]
    fn debug_masks_every_remaining_secret_kind() {
        use crate::model::field::{PasskeyCredential, SshKeyValue};
        let mut item = sample_login();
        item.sections.push(Section {
            id: "secrets".into(),
            label: "Secrets".into(),
            fields: vec![
                field(
                    "concealed",
                    FieldType::Concealed,
                    FieldValue::Concealed(Zeroizing::new("concealed-plain-7f3a".into())),
                ),
                field(
                    "mnemonic",
                    FieldType::Mnemonic,
                    FieldValue::Mnemonic(Zeroizing::new("mnemonic-plain-9c1d".into())),
                ),
                field(
                    "passkey",
                    FieldType::Passkey,
                    FieldValue::Passkey(PasskeyCredential {
                        rp_id: "example.com".into(),
                        user_name: "quentin".into(),
                        user_handle: vec![1, 2, 3],
                        credential_id: vec![4, 5, 6],
                        private_key: Zeroizing::new(vec![231, 232, 233, 234, 235, 236]),
                        created_at: datetime!(2026-10-25 12:00 UTC),
                    }),
                ),
                field(
                    "ssh",
                    FieldType::SshKey,
                    FieldValue::SshKey(SshKeyValue {
                        private_pem: Zeroizing::new("pem-plain-b82e".into()),
                        public_openssh: "ssh-ed25519 AAAA".into(),
                        fingerprint_sha256: "SHA256:abc".into(),
                    }),
                ),
            ],
        });
        for s in [format!("{item:?}"), format!("{item:#?}")] {
            for plain in [
                "concealed-plain-7f3a",
                "mnemonic-plain-9c1d",
                "pem-plain-b82e",
            ] {
                assert!(!s.contains(plain), "leaked {plain}");
            }
            // Six consecutive values, whitespace removed so compact and
            // pretty forms share one needle that random id bytes cannot
            // realistically produce.
            let squeezed: String = s.split_whitespace().collect();
            assert!(
                !squeezed.contains("231,232,233,234,235,236"),
                "leaked passkey private key bytes"
            );
            assert!(s.contains("**"));
        }
    }

    #[test]
    fn subtitle_uses_username() {
        assert_eq!(sample_login().subtitle(), "quentin@example.com");
    }

    #[test]
    fn field_lookup_finds_and_mutates_by_id() {
        let mut item = sample_login();
        assert!(item.field("password").is_some());
        assert!(item.field("missing").is_none());
        item.field_mut("username").unwrap().value = FieldValue::Text("bob".into());
        assert_eq!(item.subtitle(), "bob");
    }
}
