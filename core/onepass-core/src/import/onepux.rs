//! 1Password 1PUX export (spec 4.3, annex A).
//!
//! A zip whose root entry `export.data` is the JSON document
//! `accounts[].vaults[] { attrs.name, items[] }`. Every key is optional and
//! unknown keys are ignored. Each item's `categoryUuid` picks the OnePass
//! type (annex A) and its section fields are matched by field id through
//! [`FIELD_MAP`]; anything else lands in the `imported` section. Fields are
//! always matched by id, kind or designation, never by their label (labels
//! follow the language of the 1Password app). A "sign in with" field
//! (`ssoLogin`, also read as `sso` or `signInWith`) becomes the login's
//! provider method, linked to the item of that account when it is in the
//! same export, whatever the item's category: an item that signs in with a
//! provider is a Login, never a Secure Note. Its account email becomes the
//! username when the login has none. 1PUX never carries a passkey's private
//! key: a passkey there only raises `passkey_needs_cxf` (Credential Exchange
//! brings the key). Every item is tagged with its source
//! (`SOURCE_TAG_PREFIX`), so a later import finds it. Entries under `files/`
//! are attachments, skipped with a warning (ruling 19).
//! Secrets come out of serde_json as `String`s and are moved into
//! `Zeroizing` without a copy; the parser's transient buffers inside
//! serde_json are the limit of that guarantee.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use time::{Date, Month, OffsetDateTime};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::id::Id;
use crate::model::{
    Address, FieldType, FieldValue, ItemType, LoginMethod, Provider, SshKeyValue, template,
};

use super::build::Draft;
use super::json::{Lenient, Slots};
use super::limits::{MAX_RECORDS, zip_entries};
use super::{Import, SOURCE_TAG_PREFIX, Warning};
use crate::model::PasskeyCredential;

/// `(categoryUuid, 1Password field id, OnePass template field id)`.
pub(crate) const FIELD_MAP: &[(&str, &str, &str)] = &[
    // Credit Card
    ("002", "cardholder", "cardholder"),
    ("002", "ccnum", "number"),
    ("002", "cvv", "cvv"),
    ("002", "expiry", "expiry"),
    ("002", "type", "card_type"),
    ("002", "bank", "issuer"),
    ("002", "pin", "pin"),
    ("002", "validFrom", "issued_on"),
    // Identity
    ("004", "firstname", "first_name"),
    ("004", "initial", "middle_name"),
    ("004", "lastname", "last_name"),
    ("004", "birthdate", "birth_date"),
    ("004", "company", "company"),
    ("004", "jobtitle", "job_title"),
    ("004", "department", "department"),
    ("004", "address", "address"),
    ("004", "email", "email"),
    ("004", "cellphone", "mobile_phone"),
    ("004", "homephone", "home_phone"),
    ("004", "busphone", "work_phone"),
    ("004", "website", "website"),
    // Password
    ("005", "password", "password"),
    // Software License
    ("100", "product_version", "version"),
    ("100", "reg_code", "license_key"),
    ("100", "reg_name", "licensee_name"),
    ("100", "reg_email", "licensee_email"),
    ("100", "company", "company"),
    ("100", "download_link", "download_url"),
    ("100", "order_number", "order_number"),
    ("100", "order_date", "purchased_on"),
    // Bank Account
    ("101", "bankName", "bank"),
    ("101", "owner", "holder"),
    ("101", "accountType", "account_type"),
    ("101", "routingNo", "routing_number"),
    ("101", "accountNo", "account_number"),
    ("101", "swift", "bic"),
    ("101", "iban", "iban"),
    ("101", "telephonePin", "pin"),
    // Database
    ("102", "database_type", "engine"),
    ("102", "hostname", "host"),
    ("102", "port", "port"),
    ("102", "database", "database"),
    ("102", "username", "username"),
    ("102", "password", "password"),
    ("102", "sid", "service_name"),
    ("102", "alias", "alias"),
    ("102", "options", "connection_options"),
    // Driver License
    ("103", "fullname", "full_name"),
    ("103", "number", "number"),
    ("103", "address", "address"),
    ("103", "birthdate", "birth_date"),
    ("103", "sex", "sex"),
    ("103", "height", "height"),
    ("103", "class", "categories"),
    ("103", "conditions", "restrictions"),
    ("103", "state", "region"),
    ("103", "country", "country"),
    ("103", "expiry_date", "expiry"),
    // Membership
    ("105", "org_name", "organization"),
    ("105", "membership_no", "member_number"),
    ("105", "member_name", "member_name"),
    ("105", "member_since", "joined_on"),
    ("105", "expiry_date", "expiry"),
    ("105", "pin", "pin"),
    ("105", "phone", "phone"),
    ("105", "website", "website"),
    // Passport
    ("106", "type", "passport_type"),
    ("106", "issuing_country", "issuing_country"),
    ("106", "number", "number"),
    ("106", "fullname", "last_name"),
    ("106", "sex", "sex"),
    ("106", "nationality", "nationality"),
    ("106", "issuing_authority", "authority"),
    ("106", "birthdate", "birth_date"),
    ("106", "birthplace", "birth_place"),
    ("106", "issue_date", "issued_on"),
    ("106", "expiry_date", "expiry"),
    // Reward Program
    ("107", "company_name", "company"),
    ("107", "member_name", "member_name"),
    ("107", "membership_no", "member_number"),
    ("107", "pin", "pin"),
    // Social Security Number
    ("108", "name", "name"),
    ("108", "number", "number"),
    // Wireless Router
    ("109", "network_name", "ssid"),
    ("109", "wireless_password", "wifi_password"),
    ("109", "wireless_security", "security"),
    ("109", "name", "model"),
    ("109", "password", "admin_password"),
    ("109", "server", "admin_address"),
    ("109", "airport_id", "mac_address"),
    // Server
    ("110", "url", "host"),
    ("110", "username", "username"),
    ("110", "password", "password"),
    ("110", "admin_console_url", "admin_url"),
    ("110", "admin_console_username", "admin_username"),
    ("110", "admin_console_password", "admin_password"),
    ("110", "name", "hosting_name"),
    ("110", "website", "hosting_console_url"),
    ("110", "support_contact_phone", "hosting_support_phone"),
    // Email Account
    ("111", "pop_username", "incoming_username"),
    ("111", "pop_server", "incoming_server"),
    ("111", "pop_port", "incoming_port"),
    ("111", "pop_password", "password"),
    ("111", "smtp_server", "smtp_server"),
    ("111", "smtp_port", "smtp_port"),
    ("111", "smtp_username", "smtp_username"),
    ("111", "smtp_password", "smtp_password"),
    ("111", "provider", "provider"),
    // API Credential
    ("112", "credential", "key"),
    ("112", "username", "client_id"),
    ("112", "type", "credential_type"),
    ("112", "hostname", "base_url"),
    ("112", "validFrom", "created_on"),
    ("112", "expires", "expires_on"),
    // Text snippet (no OnePass type of its own): the text is the note.
    ("116", "snippet", "content"),
    // Medical Record: everything else goes to `imported`.
    ("113", "patient", "patient"),
    // SSH Key
    ("114", "private_key", "private_key"),
    // Crypto Wallet
    ("115", "recoveryPhrase", "recovery_phrase"),
    ("115", "password", "wallet_password"),
    ("115", "walletAddress", "public_addresses"),
];

/// Required name-like fields that 1Password keeps in the item title only:
/// filled from the title when the source has no value for them.
const TITLE_FALLBACK: &[(ItemType, &str)] = &[
    (ItemType::MedicalRecord, "patient"),
    // A Wi-Fi base station saved without its network name: 1Password shows
    // the title instead, and the item stays a router rather than a note.
    (ItemType::Router, "ssid"),
    // A card saved without the holder's name.
    (ItemType::CreditCard, "cardholder"),
    (ItemType::SoftwareLicense, "software"),
    (ItemType::ApiCredential, "service"),
    (ItemType::CryptoWallet, "name"),
];

/// OnePass type of a 1PUX category (annex A). Outdoor License and unknown
/// categories become SecureNotes; a Document without its file falls back
/// to a SecureNote in `Draft::finish`.
fn category_type(c: &str) -> ItemType {
    match c {
        "001" => ItemType::Login,
        "002" => ItemType::CreditCard,
        "004" => ItemType::Identity,
        "005" => ItemType::Password,
        "006" => ItemType::Document,
        "100" => ItemType::SoftwareLicense,
        "101" => ItemType::BankAccount,
        "102" => ItemType::Database,
        "103" => ItemType::DriverLicense,
        "105" => ItemType::Membership,
        "106" => ItemType::Passport,
        "107" => ItemType::RewardProgram,
        "108" => ItemType::SocialSecurityNumber,
        "109" => ItemType::Router,
        "110" => ItemType::Server,
        "111" => ItemType::Email,
        "112" => ItemType::ApiCredential,
        "113" => ItemType::MedicalRecord,
        "114" => ItemType::SshKey,
        "115" => ItemType::CryptoWallet,
        _ => ItemType::SecureNote,
    }
}

/// Router `wireless_security` menu value, case-insensitive: `wpa3*`,
/// `wpa2*`, other `wpa*`, `wep`, `none` or `open`. Anything else is kept
/// as is.
fn router_security(raw: &str) -> &str {
    let v = raw.trim().to_ascii_lowercase();
    if v.starts_with("wpa3") {
        "WPA3"
    } else if v.starts_with("wpa2") {
        "WPA2"
    } else if v.starts_with("wpa") {
        "WPA"
    } else if v == "wep" {
        "WEP"
    } else if v == "none" || v == "open" {
        "ouvert"
    } else {
        raw
    }
}

/// A JSON string, number or boolean as text; anything else is absent.
fn lenient<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    Ok(scalar(Value::deserialize(d)?).map(|s| s.to_string()))
}

/// Same, moved into `Zeroizing` right away.
fn lenient_secret<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error> {
    Ok(scalar(Value::deserialize(d)?))
}

/// A JSON array of `T`; `null` or any other type is empty, and an element
/// that does not decode is left out. Strings are moved out of the
/// intermediate `Value`, not copied.
fn lenient_vec<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> std::result::Result<Vec<T>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        _ => Vec::new(),
    })
}

/// A JSON object as `T`; `null`, any other type, or an object that does
/// not decode is `T::default()`.
fn lenient_obj<'de, D: Deserializer<'de>, T: DeserializeOwned + Default>(
    d: D,
) -> std::result::Result<T, D::Error> {
    Ok(match Value::deserialize(d)? {
        v @ Value::Object(_) => serde_json::from_value(v).unwrap_or_default(),
        _ => T::default(),
    })
}

/// Text of a scalar JSON value; a string is moved, not copied.
fn scalar(v: Value) -> Option<Zeroizing<String>> {
    match v {
        Value::String(s) => Some(Zeroizing::new(s)),
        Value::Number(n) => Some(Zeroizing::new(n.to_string())),
        Value::Bool(b) => Some(Zeroizing::new(b.to_string())),
        _ => None,
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Root {
    accounts: Lenient<Account>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Account {
    vaults: Lenient<Vault>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Vault {
    #[serde(deserialize_with = "lenient_obj")]
    attrs: VaultAttrs,
    items: Slots<RawItem>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VaultAttrs {
    #[serde(deserialize_with = "lenient")]
    uuid: Option<String>,
    #[serde(deserialize_with = "lenient")]
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawItem {
    /// 1Password's item id: "sign in with" fields of other items point to it.
    #[serde(deserialize_with = "lenient")]
    uuid: Option<String>,
    #[serde(rename = "favIndex", deserialize_with = "lenient")]
    fav_index: Option<String>,
    #[serde(rename = "createdAt", deserialize_with = "lenient")]
    created_at: Option<String>,
    #[serde(rename = "updatedAt", deserialize_with = "lenient")]
    updated_at: Option<String>,
    #[serde(deserialize_with = "lenient")]
    state: Option<String>,
    #[serde(rename = "categoryUuid", deserialize_with = "lenient")]
    category_uuid: Option<String>,
    #[serde(deserialize_with = "lenient_obj")]
    details: Details,
    #[serde(deserialize_with = "lenient_obj")]
    overview: Overview,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Details {
    #[serde(rename = "loginFields")]
    login_fields: Lenient<LoginField>,
    #[serde(rename = "notesPlain", deserialize_with = "lenient")]
    notes_plain: Option<String>,
    #[serde(deserialize_with = "lenient_secret")]
    password: Option<Zeroizing<String>>,
    sections: Lenient<RawSection>,
    #[serde(rename = "passwordHistory")]
    password_history: Lenient<HistoryEntry>,
    /// Passkey metadata, one object or a list (never the private key in
    /// the exports seen so far).
    passkey: Value,
    passkeys: Value,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct LoginField {
    #[serde(deserialize_with = "lenient_secret")]
    value: Option<Zeroizing<String>>,
    #[serde(deserialize_with = "lenient")]
    name: Option<String>,
    #[serde(rename = "fieldType", deserialize_with = "lenient")]
    field_type: Option<String>,
    #[serde(deserialize_with = "lenient")]
    designation: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawSection {
    fields: Lenient<RawField>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawField {
    #[serde(deserialize_with = "lenient")]
    title: Option<String>,
    #[serde(deserialize_with = "lenient")]
    id: Option<String>,
    /// Object with one key naming the value kind.
    value: Value,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct HistoryEntry {
    #[serde(deserialize_with = "lenient_secret")]
    value: Option<Zeroizing<String>>,
    #[serde(deserialize_with = "lenient")]
    time: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Overview {
    #[serde(deserialize_with = "lenient")]
    title: Option<String>,
    #[serde(deserialize_with = "lenient")]
    url: Option<String>,
    urls: Lenient<OverviewUrl>,
    #[serde(deserialize_with = "lenient_vec")]
    tags: Vec<Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct OverviewUrl {
    #[serde(deserialize_with = "lenient")]
    url: Option<String>,
}

/// 1PUX: the 22 categories of annex A. Trashed and deleted items are
/// skipped. The warning entry index runs over every item of every vault,
/// in document order; `attachment_skipped` warnings are numbered by the
/// order of the `files/` entries in the zip.
pub(crate) fn parse_1pux(b: &[u8]) -> Result<Import> {
    let entries = zip_entries(b)?;
    let data = entries
        .iter()
        .find(|(name, _)| name == "export.data")
        .map(|(_, data)| data)
        .ok_or(Error::InvalidFormat("1pux without export.data"))?;
    let root: Root =
        serde_json::from_slice(data).map_err(|_| Error::InvalidFormat("1pux export.data json"))?;
    let total = root
        .accounts
        .list
        .iter()
        .flat_map(|a| &a.vaults.list)
        .map(|v| v.items.0.len())
        .fold(0usize, usize::saturating_add);
    if total > MAX_RECORDS {
        return Err(Error::InvalidFormat("too many 1pux items"));
    }
    // Accounts and vaults that do not decode are unsupported entries.
    let skipped = root
        .accounts
        .list
        .iter()
        .fold(root.accounts.dropped, |n, a| {
            n.saturating_add(a.vaults.dropped)
        });
    let mut out = Import {
        skipped,
        ..Import::default()
    };
    let mut index: u32 = 0;
    // Per built item, in `out.items` order: its 1Password uuid and the uuid
    // of the account its "sign in with" field points to.
    let mut links: Vec<(Option<String>, Option<String>)> = Vec::new();
    for vault in root.accounts.list.into_iter().flat_map(|a| a.vaults.list) {
        let folder = vault.attrs.name.unwrap_or_default();
        let vault_uuid = vault.attrs.uuid.unwrap_or_default();
        for raw in vault.items.0 {
            let entry = index;
            index = index.saturating_add(1);
            let Some(raw) = raw else {
                out.skipped += 1;
                out.warnings.push(Warning {
                    entry,
                    code: "unsupported_entry",
                });
                continue;
            };
            if matches!(
                raw.state.as_deref().map(str::trim),
                Some("trashed" | "deleted")
            ) {
                out.skipped += 1;
                continue;
            }
            // Nested list elements that do not decode are reported once.
            if dropped(&raw) > 0 {
                out.warnings.push(Warning {
                    entry,
                    code: "unsupported_entry",
                });
            }
            let uuid = raw
                .uuid
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(str::to_owned);
            let (mut d, account, keyless_passkey, unsupported) = item_draft(raw);
            d.folder(&folder);
            // 1Password item uuids are unique within a vault only.
            if let Some(uuid) = &uuid {
                d.tag(&format!(
                    "{SOURCE_TAG_PREFIX}1pux:{}/{uuid}",
                    vault_uuid.trim()
                ));
            }
            d.finish(entry, &mut out);
            if keyless_passkey {
                out.warnings.push(Warning {
                    entry,
                    code: "passkey_needs_cxf",
                });
            }
            for _ in 0..unsupported {
                out.warnings.push(Warning {
                    entry,
                    code: super::passkey::UNSUPPORTED,
                });
            }
            links.push((uuid, account));
        }
    }
    link_providers(&mut out, &links);
    let attachments = entries
        .iter()
        .filter(|(name, _)| name.starts_with("files/"))
        .count();
    for i in 0..attachments {
        out.warnings.push(Warning {
            entry: u32::try_from(i).unwrap_or(u32::MAX),
            code: "attachment_skipped",
        });
    }
    Ok(out)
}

/// Gives every item a provisional id and points each provider method at
/// the item of its account. The ids are replaced when the import is
/// written, the accounts remapped with them (`onepass-ffi`). A reference
/// to an item that is not in the export keeps the placeholder
/// `Id([0; 16])`: the login keeps its provider, with no account item. A
/// provider the field did not name ("sign in with" another 1Password item)
/// is guessed from that account item (`account_provider`). A login without
/// a username takes its account item's username (the account email).
fn link_providers(out: &mut Import, links: &[(Option<String>, Option<String>)]) {
    for it in &mut out.items {
        it.item.id = Id::new();
    }
    // Per item: id, the provider it looks like, and its username.
    let facts: Vec<(Id, Provider, String)> = out
        .items
        .iter()
        .map(|it| {
            let user = match it.item.field("username").map(|f| &f.value) {
                Some(FieldValue::Text(u) | FieldValue::Email(u)) => u.trim().to_owned(),
                _ => String::new(),
            };
            (it.item.id, account_provider(&it.item), user)
        })
        .collect();
    let account_of = |uuid: &str| {
        links
            .iter()
            .zip(&facts)
            .find(|((u, _), _)| u.as_deref() == Some(uuid))
            .map(|(_, f)| f)
    };
    for (it, (_, account)) in out.items.iter_mut().zip(links) {
        let target = account.as_deref().and_then(account_of);
        let mut linked = false;
        for m in &mut it.item.login_methods {
            if let LoginMethod::Provider {
                provider,
                account: a,
                ..
            } = m
            {
                if *provider == unnamed_provider() {
                    *provider = target.map_or_else(
                        || Provider::CustomOidc(OTHER_ACCOUNT.to_owned()),
                        |(_, p, _)| p.clone(),
                    );
                }
                if let Some((id, _, _)) = target {
                    *a = *id;
                    linked = true;
                }
            }
        }
        if linked
            && let Some((_, _, user)) = target
            && !user.is_empty()
            && let Some(f) = it.item.field_mut("username")
            && is_blank_value(&f.value)
        {
            f.value = FieldValue::Text(user.clone());
        }
    }
}

fn is_blank_value(v: &FieldValue) -> bool {
    match v {
        FieldValue::Empty => true,
        FieldValue::Text(t) | FieldValue::Email(t) => t.trim().is_empty(),
        _ => false,
    }
}

/// Provider name of a "sign in with" another item whose provider is
/// unknown: the 1Password item does not say, the account item has no
/// address, nor is it in the export.
const OTHER_ACCOUNT: &str = "autre compte";

/// Placeholder of a provider to guess from the account item, replaced by
/// `link_providers` before the import is returned.
fn unnamed_provider() -> Provider {
    Provider::CustomOidc(String::new())
}

/// The provider an account item belongs to, from its title and addresses
/// ("Google", accounts.google.com); else a custom provider named by its
/// address, else by its title.
fn account_provider(item: &crate::model::Item) -> Provider {
    let hosts: Vec<String> = item
        .urls
        .iter()
        .filter_map(|u| crate::watchtower::host::host_of(&u.url))
        .collect();
    let text = std::iter::once(item.title.as_str())
        .chain(hosts.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(p) = known_provider(&text) {
        return p;
    }
    let name = hosts.first().map_or(item.title.trim(), String::as_str);
    if name.is_empty() {
        Provider::CustomOidc(OTHER_ACCOUNT.to_owned())
    } else {
        Provider::CustomOidc(name.to_owned())
    }
}

/// A well-known provider named anywhere in `text` (case-insensitive).
/// Entra comes before Microsoft ("Microsoft Entra ID").
fn known_provider(text: &str) -> Option<Provider> {
    let t = text.to_lowercase();
    let words: Vec<&str> = t
        .split(|c: char| !c.is_alphanumeric() && c != '.')
        .filter(|w| !w.is_empty())
        .collect();
    let has = |k: &str| t.contains(k);
    let word = |k: &str| words.contains(&k);
    Some(
        if has("entra") || has("azuread") || has("azure ad") || word("azure") {
            Provider::EntraId
        } else if has("google") || has("gmail") {
            Provider::Google
        } else if has("github") {
            Provider::GitHub
        } else if word("apple") || has("appleid") || has("icloud") || has("apple.com") {
            Provider::Apple
        } else if has("microsoft") || has("outlook") || has("hotmail") || has("live.com") {
            Provider::Microsoft
        } else if has("facebook") || word("meta") || has("fb.com") {
            Provider::Facebook
        } else if has("linkedin") {
            Provider::LinkedIn
        } else if has("discord") {
            Provider::Discord
        } else if has("slack") {
            Provider::Slack
        } else if has("okta") {
            Provider::Okta
        } else if word("x") || word("x.com") || has("twitter") {
            Provider::X
        } else {
            return None;
        },
    )
}

/// OnePass provider of a 1Password `ssoLogin` provider name: a known name
/// ("google", "GitHub", "facebook.com", "Sign in with Apple"), or `None`
/// when the field names no provider ("", "other", "item": sign in with
/// another 1Password item). An unknown name is kept as a custom OIDC
/// provider.
fn provider_of(raw: &str) -> Option<Provider> {
    let name = raw.trim();
    let lower = name.to_lowercase();
    let lower = lower
        .strip_prefix("sign in with ")
        .or_else(|| lower.strip_prefix("se connecter avec "))
        .unwrap_or(&lower)
        .trim();
    if matches!(
        lower,
        "" | "other" | "item" | "login" | "custom" | "1password" | "onepassword" | "1password item"
    ) {
        return None;
    }
    Some(match lower {
        "x" | "twitter" => Provider::X,
        "entra_id" | "entra" | "azure" => Provider::EntraId,
        _ => known_provider(lower).unwrap_or_else(|| Provider::CustomOidc(name.to_owned())),
    })
}

/// A field value key that holds a "sign in with" (`ssoLogin`, and the
/// spellings `sso` and `signInWith`).
fn is_sso_key(k: &str) -> bool {
    ["ssoLogin", "sso", "signInWith"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(k))
}

/// The item has a "sign in with" field.
fn has_sso(details: &Details) -> bool {
    details
        .sections
        .list
        .iter()
        .flat_map(|s| &s.fields.list)
        .any(|f| match &f.value {
            Value::Object(m) => m.keys().any(|k| is_sso_key(k)),
            _ => false,
        })
}

/// Passkey objects of an item: `details.passkey`, `details.passkeys`, and
/// section values under a `passkey` key.
fn passkey_objects(details: &Details) -> Vec<&Map<String, Value>> {
    fn objects(v: &Value) -> Vec<&Map<String, Value>> {
        match v {
            Value::Object(m) => vec![m],
            Value::Array(a) => a.iter().filter_map(Value::as_object).collect(),
            _ => Vec::new(),
        }
    }
    let mut out = objects(&details.passkey);
    out.extend(objects(&details.passkeys));
    for f in details.sections.list.iter().flat_map(|s| &s.fields.list) {
        if let Value::Object(m) = &f.value {
            for (k, v) in m {
                if k.eq_ignore_ascii_case("passkey") {
                    out.extend(objects(v));
                }
            }
        }
    }
    out
}

/// Text member `keys[0]` (or the next spelling) of a JSON object.
fn member(m: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| match m.get(*k) {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
            _ => None,
        })
        .unwrap_or_default()
}

/// A passkey with its private key, or `None` when any part is missing.
fn full_passkey(m: &Map<String, Value>) -> Option<PasskeyCredential> {
    let b64 = super::cxf::b64;
    let credential_id = b64(&member(m, &["credentialId", "credentialID", "id"]))?;
    let key = b64(&member(m, &["privateKey", "key"]))?;
    if credential_id.is_empty() || key.is_empty() {
        return None;
    }
    let user_handle = match member(m, &["userHandle", "userId"]).as_str() {
        "" => Vec::new(),
        h => b64(h)?,
    };
    Some(PasskeyCredential {
        rp_id: member(m, &["rpId", "rpID", "relyingParty"]),
        user_name: member(m, &["userName", "username"]),
        user_handle,
        credential_id,
        private_key: Zeroizing::new(key),
        created_at: OffsetDateTime::UNIX_EPOCH,
    })
}

/// Elements of the item's nested lists that did not decode.
fn dropped(raw: &RawItem) -> u32 {
    let d = &raw.details;
    d.sections
        .list
        .iter()
        .map(|s| s.fields.dropped)
        .chain([
            d.login_fields.dropped,
            d.sections.dropped,
            d.password_history.dropped,
            raw.overview.urls.dropped,
        ])
        .fold(0, u32::saturating_add)
}

fn unix(s: &str) -> Option<OffsetDateTime> {
    let n: i64 = s.trim().parse().ok()?;
    OffsetDateTime::from_unix_timestamp(n).ok()
}

/// Sets a timestamp through `apply`, or keeps the text as `bad_value`.
fn timestamp(d: &mut Draft, label: &str, raw: Option<&str>, apply: fn(&mut Draft, OffsetDateTime)) {
    if let Some(raw) = raw.filter(|r| !r.trim().is_empty()) {
        match unix(raw) {
            Some(t) => apply(d, t),
            None => d.bad_value(label, raw),
        }
    }
}

fn some(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("")
}

fn secret(s: &Option<Zeroizing<String>>) -> &str {
    s.as_deref().map_or("", String::as_str)
}

/// Kind of template field `id` of type `t`.
fn slot_kind(t: ItemType, id: &str) -> Option<FieldType> {
    template(t)
        .into_iter()
        .flat_map(|s| s.fields)
        .find(|f| f.id == id)
        .map(|f| f.kind)
}

/// The draft of one item, the 1Password uuid of the account its "sign in
/// with" field points to, whether it held a passkey without its key, and
/// how many of its passkeys had a key that cannot sign (`passkey::place`).
fn item_draft(raw: RawItem) -> (Draft, Option<String>, bool, usize) {
    let mut account: Option<String> = None;
    let RawItem {
        uuid: _,
        fav_index,
        created_at,
        updated_at,
        state,
        category_uuid,
        details,
        overview,
    } = raw;
    let category = category_uuid.unwrap_or_default();
    let category = category.trim();
    // An item that signs in with a provider is a login, whatever category
    // carried it (unknown, missing, Password): never a secure note.
    let kind = match category_type(category) {
        ItemType::SecureNote | ItemType::Password if category != "003" && has_sso(&details) => {
            ItemType::Login
        }
        k => k,
    };
    let mut d = Draft::new(kind);
    // A 1Password login stays a login, with or without username and password.
    if kind == ItemType::Login {
        d.keep_login();
    }
    let title = some(&overview.title).trim().to_owned();
    d.title(&title);
    let notes = some(&details.notes_plain);
    if kind == ItemType::SecureNote {
        d.set("content", notes);
    } else {
        d.notes(notes);
    }
    let mut seen: Vec<String> = Vec::new();
    for url in std::iter::once(some(&overview.url))
        .chain(overview.urls.list.iter().map(|u| some(&u.url)))
        .map(str::trim)
    {
        if !url.is_empty() && !seen.iter().any(|s| s == url) {
            seen.push(url.to_owned());
            d.url(url);
        }
    }
    for tag in &overview.tags {
        if let Value::String(t) = tag {
            d.tag(t);
        }
    }
    d.favorite(
        fav_index
            .as_deref()
            .and_then(|f| f.trim().parse::<i64>().ok())
            .is_some_and(|f| f > 0),
    );
    d.archived(state.as_deref().map(str::trim) == Some("archived"));
    timestamp(&mut d, "Création", created_at.as_deref(), Draft::created);
    timestamp(
        &mut d,
        "Modification",
        updated_at.as_deref(),
        Draft::updated,
    );

    let mut filled: Vec<&'static str> = Vec::new();
    let mut has_user = false;
    for f in &details.login_fields.list {
        let value = secret(&f.value);
        match f.designation.as_deref().map(str::trim) {
            Some(id @ ("username" | "password")) if !value.trim().is_empty() => {
                has_user |= id == "username";
                d.set(id, value);
            }
            _ => {
                let label = match some(&f.name).trim() {
                    "" => "Champ",
                    n => n,
                };
                let hidden = f.field_type.as_deref().map(str::trim) == Some("P");
                d.extra(label, value, hidden);
            }
        }
    }
    let password = secret(&details.password);
    if !password.trim().is_empty() {
        if slot_kind(kind, "password").is_some() {
            d.set("password", password);
            filled.push("password");
        } else {
            d.extra("password", password, true);
        }
    }
    // Passkeys: imported with their private key when the export has it,
    // else only their account name, and a `passkey_needs_cxf` warning.
    let mut keyless_passkey = false;
    let mut unsupported = 0;
    for m in passkey_objects(&details) {
        match full_passkey(m) {
            Some(p) if kind == ItemType::Login => {
                // The warning is re-tagged with the entry by the caller.
                let mut scratch = Import::default();
                super::passkey::place(&mut d, p, 0, &mut scratch);
                unsupported += scratch.warnings.len();
            }
            _ => {
                keyless_passkey = true;
                let user = member(m, &["userName", "username"]);
                if kind == ItemType::Login && !has_user && !user.is_empty() {
                    d.set("username", &user);
                    has_user = true;
                }
            }
        }
    }
    let mut first_email: Option<String> = None;
    for field in details
        .sections
        .list
        .into_iter()
        .flat_map(|s| s.fields.list)
    {
        // Passkey values were read above.
        if let Value::Object(m) = &field.value
            && m.keys().any(|k| k.eq_ignore_ascii_case("passkey"))
        {
            continue;
        }
        let id = some(&field.id).trim().to_owned();
        let label = match (some(&field.title).trim(), id.as_str()) {
            ("", "") => "Champ".to_owned(),
            ("", id) => id.to_owned(),
            (t, _) => t.to_owned(),
        };
        let target = FIELD_MAP
            .iter()
            .find(|(c, src, _)| *c == category && *src == id)
            .map(|(_, _, t)| *t);
        let (value, rest) = field_value(field.value);
        if let Val::Sso {
            provider,
            item,
            email,
        } = &value
        {
            if kind == ItemType::Login {
                let p = match provider_of(provider) {
                    Some(p) => p,
                    // Sign in with another 1Password item: guessed from it.
                    None if item.is_some() => unnamed_provider(),
                    None => Provider::CustomOidc(OTHER_ACCOUNT.to_owned()),
                };
                match email {
                    Some(e) if e.to_ascii_lowercase().ends_with("privaterelay.appleid.com") => {
                        d.provider_relay(p, e);
                    }
                    _ => d.provider(p),
                }
                if let Some(e) = email
                    && !has_user
                {
                    d.set("username", e);
                    has_user = true;
                }
                if account.is_none() {
                    account.clone_from(item);
                }
            } else {
                d.extra(&label, provider, false);
            }
            continue;
        }
        // Email accounts: the required address is the first user name
        // that looks like one.
        if category == "111"
            && first_email.is_none()
            && matches!(id.as_str(), "pop_username" | "smtp_username")
            && let Val::Text { text, .. } = &value
            && text.contains('@')
        {
            first_email = Some(text.trim().to_owned());
        }
        if let Some(t) = target
            && !value.is_blank()
        {
            filled.push(t);
        }
        apply(&mut d, kind, category, target, &label, value);
        for v in rest {
            apply(&mut d, kind, category, None, &label, v);
        }
    }
    if let Some(address) = first_email
        && !filled.contains(&"address")
    {
        d.set("address", &address);
    }
    for (t, id) in TITLE_FALLBACK {
        if *t == kind && !filled.contains(id) {
            d.set(id, &title);
        }
    }
    // A missing or unreadable entry time falls back to the item's
    // modification date, then its creation date.
    let item_time = updated_at
        .as_deref()
        .and_then(unix)
        .or_else(|| created_at.as_deref().and_then(unix))
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    for h in &details.password_history.list {
        let when = h.time.as_deref().and_then(unix).unwrap_or(item_time);
        d.history(secret(&h.value), when);
    }
    (d, account, keyless_passkey, unsupported)
}

/// A decoded 1PUX field value.
enum Val {
    Text {
        text: Zeroizing<String>,
        hidden: bool,
    },
    Totp(Zeroizing<String>),
    Date(Date),
    MonthYear {
        year: u16,
        month: u8,
    },
    /// A date or month that does not decode, as source text.
    BadDate(String),
    Address(Address),
    Ssh(SshKeyValue),
    /// "Sign in with": the provider name and the 1Password uuid of the
    /// account item, when the field names one.
    Sso {
        provider: String,
        item: Option<String>,
        email: Option<String>,
    },
    /// Unknown kind: compact JSON, hidden when it is an object.
    Unknown {
        json: Zeroizing<String>,
        hidden: bool,
    },
    None,
}

impl Val {
    /// Holds nothing to store.
    fn is_blank(&self) -> bool {
        match self {
            Val::None => true,
            Val::Text { text, .. } | Val::Totp(text) => text.trim().is_empty(),
            _ => false,
        }
    }
}

/// Value kinds this importer decodes.
const KNOWN_KINDS: [&str; 20] = [
    "string",
    "url",
    "phone",
    "menu",
    "creditCardType",
    "gender",
    "concealed",
    "creditCardNumber",
    "totp",
    "email",
    "date",
    "monthYear",
    "address",
    "sshKey",
    "reference",
    "ssoLogin",
    "sso",
    "signInWith",
    "formattedText",
    "file",
];

/// Decodes `{ "<kind>": <inner> }`. The main value comes from the first
/// known kind key (else the first key); every other key is decoded on its
/// own and returned second, for the `imported` section.
fn field_value(v: Value) -> (Val, Vec<Val>) {
    let Value::Object(mut map) = v else {
        let val = match scalar(v) {
            Some(text) => Val::Text {
                text,
                hidden: false,
            },
            None => Val::None,
        };
        return (val, Vec::new());
    };
    let main = map
        .keys()
        .find(|k| KNOWN_KINDS.contains(&k.as_str()))
        .or_else(|| map.keys().next())
        .cloned();
    let Some((kind, inner)) = main.and_then(|k| map.remove_entry(&k)) else {
        return (Val::None, Vec::new());
    };
    let rest = map
        .into_iter()
        .map(|(k, v)| decode(&k, v))
        .filter(|v| !v.is_blank())
        .collect();
    (decode(&kind, inner), rest)
}

/// Decodes the inner value of kind `kind`.
fn decode(kind: &str, inner: Value) -> Val {
    let text = |inner: Value, hidden: bool| match inner {
        Value::Null => Val::None,
        Value::Object(_) | Value::Array(_) => unknown(&inner, hidden),
        other => match scalar(other) {
            Some(text) => Val::Text { text, hidden },
            None => Val::None,
        },
    };
    match kind {
        "string" | "url" | "phone" | "menu" | "creditCardType" | "gender" => text(inner, false),
        "concealed" | "creditCardNumber" => text(inner, true),
        "totp" => match inner {
            Value::Object(_) | Value::Array(_) => unknown(&inner, true),
            other => match scalar(other) {
                Some(t) => Val::Totp(t),
                None => Val::None,
            },
        },
        "email" => match inner {
            Value::Object(mut m) => text(m.remove("email_address").unwrap_or(Value::Null), false),
            other => text(other, false),
        },
        "date" | "monthYear" if matches!(inner, Value::Object(_) | Value::Array(_)) => {
            unknown(&inner, false)
        }
        "date" => match scalar(inner) {
            None => Val::None,
            Some(raw) => match unix(&raw) {
                Some(t) => Val::Date(t.date()),
                None => Val::BadDate(raw.to_string()),
            },
        },
        "monthYear" => match scalar(inner) {
            None => Val::None,
            Some(raw) => match month_year(&raw) {
                Some((year, month)) => Val::MonthYear { year, month },
                None => Val::BadDate(raw.to_string()),
            },
        },
        "address" => match inner {
            Value::Object(m) => address(m),
            other => text(other, false),
        },
        "sshKey" => match inner {
            Value::Object(m) => ssh_key(m),
            other => text(other, true),
        },
        "reference" => Val::None,
        k if is_sso_key(k) => match inner {
            Value::Object(m) => sso(&m),
            Value::String(provider) if !provider.trim().is_empty() => Val::Sso {
                provider: provider.trim().to_owned(),
                item: None,
                email: None,
            },
            other => text(other, false),
        },
        // Rich text: its plain form.
        "formattedText" => match inner {
            Value::Object(mut m) => {
                let plain = m
                    .remove("plain_text_display_value")
                    .and_then(scalar)
                    .filter(|t| !t.trim().is_empty())
                    .or_else(|| m.remove("content").and_then(scalar));
                match plain {
                    Some(text) => Val::Text {
                        text,
                        hidden: false,
                    },
                    None => Val::None,
                }
            }
            other => text(other, false),
        },
        // An attached file: its name; the file itself is not imported.
        "file" => match inner {
            Value::Object(mut m) => {
                let name = take(&mut m, "fileName");
                if name.is_empty() {
                    Val::None
                } else {
                    Val::Text {
                        text: Zeroizing::new(name),
                        hidden: false,
                    }
                }
            }
            other => text(other, false),
        },
        _ => text(inner, false),
    }
}

/// A "sign in with" object: the provider, the account item it points to
/// (`item.itemUuid`, `item.uuid`, `itemUuid`, or `item` as a string) and
/// the account email, under the spellings seen in exports.
fn sso(m: &Map<String, Value>) -> Val {
    let provider = member(m, &["provider", "providerName", "name", "type"]);
    let item = match m.get("item") {
        Some(Value::Object(r)) => Some(member(r, &["itemUuid", "uuid", "id"])),
        Some(Value::String(u)) => Some(u.trim().to_owned()),
        _ => Some(member(m, &["itemUuid"])),
    }
    .filter(|u| !u.is_empty());
    let email = Some(member(
        m,
        &[
            "email",
            "accountEmail",
            "username",
            "userName",
            "accountName",
        ],
    ))
    .filter(|e| !e.is_empty());
    if provider.is_empty() && item.is_none() {
        Val::None
    } else {
        Val::Sso {
            provider,
            item,
            email,
        }
    }
}

/// Compact JSON of an unknown value, hidden when it is an object or
/// when `hidden`.
fn unknown(v: &Value, hidden: bool) -> Val {
    match serde_json::to_string(v) {
        Ok(json) => Val::Unknown {
            json: Zeroizing::new(json),
            hidden: hidden || v.is_object(),
        },
        Err(_) => Val::None,
    }
}

/// `YYYYMM` as an integer.
fn month_year(s: &str) -> Option<(u16, u8)> {
    let n: u32 = s.trim().parse().ok()?;
    let year = u16::try_from(n / 100).ok()?;
    let month = u8::try_from(n % 100).ok()?;
    ((1..=12).contains(&month) && (1..=9999).contains(&year)).then_some((year, month))
}

fn take(m: &mut Map<String, Value>, key: &str) -> String {
    m.remove(key)
        .and_then(scalar)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn address(mut m: Map<String, Value>) -> Val {
    let a = Address {
        line1: take(&mut m, "street"),
        line2: String::new(),
        city: take(&mut m, "city"),
        postal_code: take(&mut m, "zip"),
        region: take(&mut m, "state"),
        country: take(&mut m, "country"),
    };
    let blank = [&a.line1, &a.city, &a.postal_code, &a.region, &a.country]
        .iter()
        .all(|s| s.is_empty());
    if blank { Val::None } else { Val::Address(a) }
}

/// Without a private key, whatever else the object holds (public key,
/// fingerprint) is kept as hidden JSON.
fn ssh_key(mut m: Map<String, Value>) -> Val {
    let pem = m
        .remove("privateKey")
        .and_then(scalar)
        .filter(|p| !p.trim().is_empty());
    let Some(pem) = pem else {
        return if m.is_empty() {
            Val::None
        } else {
            unknown(&Value::Object(m), true)
        };
    };
    let mut meta = match m.remove("metadata") {
        Some(Value::Object(meta)) => meta,
        _ => Map::new(),
    };
    Val::Ssh(SshKeyValue {
        private_pem: pem,
        public_openssh: take(&mut meta, "publicKey"),
        fingerprint_sha256: take(&mut meta, "fingerprint"),
    })
}

/// `YYYY-MM-DD`, read unambiguously by `Draft::set`.
fn ymd(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// Puts one decoded value on the draft: into template field `target` when
/// there is one, else into `imported` under `label`.
fn apply(d: &mut Draft, kind: ItemType, category: &str, target: Option<&str>, label: &str, v: Val) {
    let target_kind = target.and_then(|t| slot_kind(kind, t));
    match (v, target) {
        (Val::None, _) => {}
        (Val::Text { text, .. }, Some(t)) if category == "109" && t == "security" => {
            d.set(t, router_security(&text));
        }
        (Val::Text { text, .. }, Some(t)) => d.set(t, &text),
        (Val::Text { text, hidden }, None) => d.extra(label, &text, hidden),
        (Val::Totp(t), _) => {
            if slot_kind(kind, "totp").is_some() {
                d.set("totp", &t);
            } else {
                d.extra(label, &t, true);
            }
        }
        (Val::Date(date), Some(t)) if target_kind == Some(FieldType::Date) => {
            d.set_value(t, FieldValue::Date(date));
        }
        (Val::Date(date), Some(t)) => d.set(t, &ymd(date)),
        (Val::Date(date), None) => d.extra(label, &ymd(date), false),
        (Val::MonthYear { year, month }, Some(t)) => match target_kind {
            Some(FieldType::Date) => {
                let first = Month::try_from(month)
                    .ok()
                    .and_then(|m| Date::from_calendar_date(i32::from(year), m, 1).ok());
                match first {
                    Some(date) => d.set_value(t, FieldValue::Date(date)),
                    None => d.bad_value(label, &format!("{year:04}{month:02}")),
                }
            }
            Some(FieldType::MonthYear) => d.set_value(t, FieldValue::MonthYear { year, month }),
            _ => d.set(t, &format!("{year:04}-{month:02}")),
        },
        (Val::MonthYear { year, month }, None) => {
            d.extra(label, &format!("{year:04}-{month:02}"), false);
        }
        (Val::BadDate(raw), _) => d.bad_value(label, &raw),
        (Val::Address(a), Some(t)) if target_kind == Some(FieldType::Address) => {
            d.set_value(t, FieldValue::Address(a));
        }
        (Val::Address(a), _) => {
            let text = [&a.line1, &a.postal_code, &a.city, &a.region, &a.country]
                .into_iter()
                .filter(|s| !s.is_empty())
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            d.extra(label, &text, false);
        }
        (Val::Ssh(k), Some(t)) if target_kind == Some(FieldType::SshKey) => {
            d.set_value(t, FieldValue::SshKey(k));
        }
        (Val::Ssh(k), _) => d.extra(label, &k.private_pem, true),
        (Val::Unknown { json, hidden }, _) => d.extra(label, &json, hidden),
        // Handled by the caller before `apply`.
        (Val::Sso { .. }, _) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    use super::*;
    use crate::model::{FieldValue, Item, ItemType, LoginMethod, template, validate};

    const DATA: &[u8] = include_bytes!("../../tests/fixtures/import/1pux-export.data.json");

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn fixture() -> Import {
        let bytes = zip_of(&[
            ("export.attributes", b"{\"version\":3}"),
            ("export.data", DATA),
            ("files/doc1__contract.pdf", b"%PDF-invented"),
            ("files/doc2__photo.jpg", b"invented"),
        ]);
        parse_1pux(&bytes).unwrap()
    }

    fn by_title<'a>(imp: &'a Import, title: &str) -> &'a super::super::ImportedItem {
        imp.items
            .iter()
            .find(|i| i.item.title == title)
            .unwrap_or_else(|| panic!("{title} present"))
    }

    fn text(item: &Item, id: &str) -> String {
        match item.field(id).map(|f| &f.value) {
            Some(
                FieldValue::Text(s)
                | FieldValue::Email(s)
                | FieldValue::Phone(s)
                | FieldValue::Url(s)
                | FieldValue::Menu(s),
            ) => s.clone(),
            Some(
                FieldValue::Password(s)
                | FieldValue::Concealed(s)
                | FieldValue::Otp(s)
                | FieldValue::Mnemonic(s),
            ) => s.to_string(),
            Some(FieldValue::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }

    fn imported(item: &Item) -> Vec<(String, FieldValue)> {
        item.sections
            .iter()
            .filter(|s| s.id == "imported")
            .flat_map(|s| s.fields.iter().map(|f| (f.label.clone(), f.value.clone())))
            .collect()
    }

    fn imported_text(item: &Item, label: &str) -> Option<(String, bool)> {
        imported(item)
            .into_iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| match v {
                FieldValue::Text(s) => (s, false),
                FieldValue::Concealed(s) => (s.to_string(), true),
                other => panic!("unexpected {other:?}"),
            })
    }

    #[test]
    fn login_with_totp_and_tags() {
        let imp = fixture();
        let li = by_title(&imp, "Example Mail");
        let item = &li.item;
        assert_eq!(item.item_type, ItemType::Login);
        assert!(item.favorite);
        assert!(!item.archived);
        assert_eq!(item.notes, "Main mailbox");
        assert_eq!(
            item.tags,
            vec!["mail", "work", "onepass:src:1pux:v-personal/i-login"]
        );
        let urls: Vec<_> = item.urls.iter().map(|u| u.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://mail.example.com", "https://webmail.example.com"]
        );
        assert!(item.urls[0].primary);
        assert_eq!(text(item, "username"), "alice@example.com");
        assert_eq!(text(item, "password"), "Px-Invented-1");
        assert!(text(item, "totp").starts_with("otpauth://totp/Example:alice?"));
        assert_eq!(
            imported_text(item, "remember token"),
            Some(("Remember-Invented".to_owned(), true))
        );
        assert_eq!(item.created_at.unix_timestamp(), 1_650_000_000);
        assert_eq!(item.updated_at.unix_timestamp(), 1_710_000_000);
        assert_eq!(item.password_history.len(), 1);
        assert_eq!(item.password_history[0].value.as_str(), "Old-Invented-0");
        assert_eq!(
            item.password_history[0].replaced_at.unix_timestamp(),
            1_600_000_000
        );
        // The reference field carries no data and is dropped.
        assert!(imported_text(item, "Linked").is_none());
        validate(item).unwrap();
    }

    #[test]
    fn card_and_router_mapping() {
        let imp = fixture();
        let card = &by_title(&imp, "Example Visa").item;
        assert_eq!(card.item_type, ItemType::CreditCard);
        assert_eq!(text(card, "cardholder"), "Alice Example");
        assert_eq!(text(card, "number"), "4111111111111111");
        assert_eq!(text(card, "cvv"), "123");
        assert_eq!(text(card, "pin"), "0000");
        assert_eq!(text(card, "card_type"), "visa");
        assert_eq!(text(card, "issuer"), "Example Bank");
        assert_eq!(
            card.field("expiry").map(|f| &f.value),
            Some(&FieldValue::MonthYear {
                year: 2030,
                month: 12
            })
        );
        assert_eq!(
            card.field("issued_on").map(|f| &f.value),
            Some(&FieldValue::Date(time::macros::date!(2020 - 01 - 01)))
        );
        validate(card).unwrap();

        let router = &by_title(&imp, "Home Wi-Fi").item;
        assert_eq!(router.item_type, ItemType::Router);
        assert_eq!(text(router, "ssid"), "ExampleNet");
        assert_eq!(text(router, "wifi_password"), "Wifi-Invented-1");
        assert_eq!(text(router, "security"), "WPA2");
        assert_eq!(text(router, "model"), "Example Base");
        assert_eq!(text(router, "admin_password"), "Admin-Invented-1");
        assert_eq!(text(router, "admin_address"), "192.168.1.1");
        assert_eq!(text(router, "mac_address"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(
            imported_text(router, "attached storage password"),
            Some(("Disk-Invented-1".to_owned(), true))
        );
        validate(router).unwrap();
    }

    #[test]
    fn router_security_values() {
        for (raw, want) in [
            ("wpa2p", "WPA2"),
            ("wpa2e", "WPA2"),
            ("WPA2P", "WPA2"),
            ("wpa3p", "WPA3"),
            ("wpa3e", "WPA3"),
            ("wpa", "WPA"),
            ("wpap", "WPA"),
            ("wep", "WEP"),
            ("WEP", "WEP"),
            ("none", "ouvert"),
            ("open", "ouvert"),
            ("Open", "ouvert"),
        ] {
            assert_eq!(router_security(raw), want, "{raw}");
        }
        assert_eq!(router_security("dynamic"), "dynamic");
    }

    #[test]
    fn archived_kept_trashed_skipped() {
        let imp = fixture();
        let archived = &by_title(&imp, "Old forum").item;
        assert!(archived.archived);
        assert_eq!(text(archived, "username"), "bob");
        assert!(imp.items.iter().all(|i| i.item.title != "Trashed login"));
        assert_eq!(imp.skipped, 1);
        assert_eq!(imp.items.len(), 25);
    }

    #[test]
    fn vault_name_is_folder() {
        let imp = fixture();
        assert_eq!(
            by_title(&imp, "Example Mail").folder.as_deref(),
            Some("Personal")
        );
        assert_eq!(
            by_title(&imp, "Work Portal").folder.as_deref(),
            Some("Work")
        );
    }

    #[test]
    fn attachment_entries_warn() {
        let imp = fixture();
        let n = imp
            .warnings
            .iter()
            .filter(|w| w.code == "attachment_skipped")
            .count();
        assert_eq!(n, 2);
    }

    #[test]
    fn unknown_value_kind_goes_to_extra() {
        let imp = fixture();
        let item = &by_title(&imp, "Example Mail").item;
        let (json, hidden) = imported_text(item, "Mystery").unwrap();
        assert_eq!(json, r#"{"a":1,"b":"x"}"#);
        assert!(hidden, "an object value is hidden");
        assert_eq!(
            imported_text(item, "Odd number"),
            Some(("42".to_owned(), false))
        );
    }

    #[test]
    fn every_category_maps() {
        let imp = fixture();
        let cases = [
            ("Example Mail", ItemType::Login),
            ("Example Visa", ItemType::CreditCard),
            ("Plain note", ItemType::SecureNote),
            ("Alice Identity", ItemType::Identity),
            ("Garage code", ItemType::Password),
            ("Scanned contract", ItemType::SecureNote),
            ("Example Editor", ItemType::SoftwareLicense),
            ("Example Checking", ItemType::BankAccount),
            ("Example DB", ItemType::Database),
            ("Alice DL", ItemType::DriverLicense),
            ("Fishing permit", ItemType::SecureNote),
            ("Example Gym", ItemType::Membership),
            ("Alice Passport", ItemType::Passport),
            ("Example Miles", ItemType::RewardProgram),
            ("Alice SSN", ItemType::SocialSecurityNumber),
            ("Home Wi-Fi", ItemType::Router),
            ("Example Host", ItemType::Server),
            ("Alice Mail Account", ItemType::Email),
            ("Example API", ItemType::ApiCredential),
            ("Checkup 2024", ItemType::MedicalRecord),
            ("Deploy key", ItemType::SshKey),
            ("Cold wallet", ItemType::CryptoWallet),
            ("Mystery item", ItemType::SecureNote),
        ];
        for (title, kind) in cases {
            let item = &by_title(&imp, title).item;
            assert_eq!(item.item_type, kind, "{title}");
            validate(item).unwrap_or_else(|e| panic!("{title}: {e:?}"));
        }
        for li in &imp.items {
            validate(&li.item).unwrap();
            assert_eq!(li.item.vault_id.0, [0; 16]);
        }

        let note = &by_title(&imp, "Plain note").item;
        assert_eq!(text(note, "content"), "Note body");
        let doc = &by_title(&imp, "Scanned contract").item;
        assert_eq!(text(doc, "content"), "contract scan");

        let id = &by_title(&imp, "Alice Identity").item;
        assert_eq!(text(id, "first_name"), "Alice");
        assert_eq!(text(id, "middle_name"), "B");
        assert_eq!(text(id, "last_name"), "Example");
        assert_eq!(text(id, "email"), "alice@example.com");
        assert_eq!(text(id, "mobile_phone"), "+33 6 00 00 00 00");
        assert_eq!(text(id, "job_title"), "Engineer");
        assert_eq!(text(id, "website"), "https://alice.example.com");
        assert_eq!(
            id.field("birth_date").map(|f| &f.value),
            Some(&FieldValue::Date(time::macros::date!(1990 - 01 - 01)))
        );
        let Some(FieldValue::Address(a)) = id.field("address").map(|f| &f.value) else {
            panic!("address")
        };
        assert_eq!(a.line1, "1 Example Street");
        assert_eq!(a.city, "Example City");
        assert_eq!(a.postal_code, "75000");
        assert_eq!(a.region, "IDF");
        assert_eq!(a.country, "fr");

        assert_eq!(
            text(&by_title(&imp, "Garage code").item, "password"),
            "Pw-Invented-5"
        );

        let sw = &by_title(&imp, "Example Editor").item;
        assert_eq!(text(sw, "software"), "Example Editor");
        assert_eq!(text(sw, "license_key"), "AAAA-BBBB-INVENTED");
        assert_eq!(text(sw, "licensee_email"), "alice@example.com");
        assert_eq!(text(sw, "download_url"), "https://example.com/download");
        assert_eq!(
            sw.field("purchased_on").map(|f| &f.value),
            Some(&FieldValue::Date(time::macros::date!(2022 - 01 - 01)))
        );

        let bank = &by_title(&imp, "Example Checking").item;
        assert_eq!(text(bank, "bank"), "Example Bank");
        assert_eq!(text(bank, "holder"), "Alice Example");
        assert_eq!(text(bank, "iban"), "FR76 3000 6000 0112 3456 7890 189");
        assert_eq!(text(bank, "bic"), "EXAMFRPP");
        assert_eq!(text(bank, "pin"), "4321");

        let db = &by_title(&imp, "Example DB").item;
        assert_eq!(text(db, "engine"), "mysql");
        assert_eq!(text(db, "host"), "db.example.com");
        assert_eq!(text(db, "port"), "3306");
        assert_eq!(text(db, "service_name"), "ORCL");
        assert_eq!(text(db, "connection_options"), "sslmode=require");

        let dl = &by_title(&imp, "Alice DL").item;
        assert_eq!(text(dl, "full_name"), "Alice Example");
        assert_eq!(text(dl, "number"), "DL-INVENTED-1");
        assert_eq!(text(dl, "categories"), "B");
        assert_eq!(text(dl, "restrictions"), "glasses");
        assert_eq!(text(dl, "region"), "IDF");
        assert_eq!(
            dl.field("expiry").map(|f| &f.value),
            Some(&FieldValue::Date(time::macros::date!(2030 - 05 - 01)))
        );
        // A plain-text address does not convert to an Address: kept in
        // `imported` under the template label.
        assert_eq!(
            imported_text(dl, "Adresse"),
            Some(("1 Example Street".to_owned(), false))
        );

        let outdoor = &by_title(&imp, "Fishing permit").item;
        assert_eq!(
            imported_text(outdoor, "approved wildlife").unwrap().0,
            "trout"
        );

        let gym = &by_title(&imp, "Example Gym").item;
        assert_eq!(text(gym, "organization"), "Example Gym");
        assert_eq!(text(gym, "member_number"), "M-0001");
        assert_eq!(
            gym.field("joined_on").map(|f| &f.value),
            Some(&FieldValue::Date(time::macros::date!(2019 - 01 - 01)))
        );

        let pp = &by_title(&imp, "Alice Passport").item;
        assert_eq!(text(pp, "passport_type"), "P");
        assert_eq!(text(pp, "last_name"), "Example");
        assert_eq!(text(pp, "authority"), "Prefecture");
        assert_eq!(text(pp, "sex"), "female");

        let miles = &by_title(&imp, "Example Miles").item;
        assert_eq!(text(miles, "company"), "Example Air");
        assert_eq!(text(miles, "member_number"), "R-0001");

        let srv = &by_title(&imp, "Example Host").item;
        assert_eq!(text(srv, "host"), "srv.example.com");
        assert_eq!(text(srv, "admin_url"), "https://admin.example.com");
        assert_eq!(text(srv, "admin_password"), "Console-Invented-1");
        assert_eq!(text(srv, "hosting_name"), "Example Hosting");
        assert_eq!(text(srv, "hosting_support_phone"), "+1 555 0100");

        let mail = &by_title(&imp, "Alice Mail Account").item;
        assert_eq!(text(mail, "address"), "alice@example.com");
        assert_eq!(text(mail, "incoming_server"), "imap.example.com");
        assert_eq!(text(mail, "incoming_port"), "993");
        assert_eq!(text(mail, "password"), "Mail-Invented-1");
        assert_eq!(text(mail, "smtp_password"), "Smtp-Invented-1");
        assert_eq!(text(mail, "provider"), "Example Mail Co");

        let api = &by_title(&imp, "Example API").item;
        assert_eq!(text(api, "service"), "Example API");
        assert_eq!(text(api, "key"), "api-invented-token");
        assert_eq!(text(api, "client_id"), "client-1");
        assert_eq!(text(api, "base_url"), "https://api.example.com");

        let med = &by_title(&imp, "Checkup 2024").item;
        assert_eq!(text(med, "patient"), "Checkup 2024");
        assert_eq!(imported_text(med, "location").unwrap().0, "Example Clinic");

        let ssh = &by_title(&imp, "Deploy key").item;
        let Some(FieldValue::SshKey(k)) = ssh.field("private_key").map(|f| &f.value) else {
            panic!("ssh key")
        };
        assert!(
            k.private_pem
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert_eq!(
            k.public_openssh,
            "ssh-ed25519 AAAAINVENTED alice@example.com"
        );
        assert_eq!(k.fingerprint_sha256, "SHA256:INVENTED");

        let wallet = &by_title(&imp, "Cold wallet").item;
        assert_eq!(text(wallet, "name"), "Cold wallet");
        assert_eq!(text(wallet, "wallet_password"), "Wallet-Invented-1");
        assert_eq!(text(wallet, "public_addresses"), "bc1qinvented");

        let mystery = &by_title(&imp, "Mystery item").item;
        assert_eq!(text(mystery, "content"), "future category");
        assert_eq!(imported_text(mystery, "serial").unwrap().0, "SN-1");
    }

    #[test]
    fn missing_export_data_rejected() {
        let bytes = zip_of(&[("dir/export.data", DATA), ("export.attributes", b"{}")]);
        assert_eq!(
            parse_1pux(&bytes).err(),
            Some(Error::InvalidFormat("1pux without export.data"))
        );
        assert!(matches!(
            parse_1pux(b"not a zip"),
            Err(Error::InvalidFormat(_))
        ));
        let bad = zip_of(&[("export.data", b"{not json")]);
        assert!(matches!(parse_1pux(&bad), Err(Error::InvalidFormat(_))));
    }

    #[test]
    fn field_map_ids_exist_in_templates() {
        for (cat, src, id) in FIELD_MAP {
            let kind = category_type(cat);
            assert!(
                template(kind)
                    .into_iter()
                    .flat_map(|s| s.fields)
                    .any(|f| f.id == *id),
                "{cat}: {src} -> {id}"
            );
        }
        // Every category with a typed target has entries.
        for cat in [
            "002", "004", "005", "100", "101", "102", "103", "105", "106", "107", "108", "109",
            "110", "111", "112", "113", "114", "115",
        ] {
            assert!(FIELD_MAP.iter().any(|(c, _, _)| *c == cat), "{cat}");
        }
    }

    #[test]
    fn warnings_carry_running_entry_index() {
        let imp = fixture();
        // Document (index 5) and Outdoor License (index 10) fall back to a
        // SecureNote; the Work vault's login is entry 25.
        let notes: Vec<u32> = imp
            .warnings
            .iter()
            .filter(|w| w.code == "to_secure_note")
            .map(|w| w.entry)
            .collect();
        assert!(notes.contains(&5), "{notes:?}");
        assert!(notes.contains(&10), "{notes:?}");
        assert_eq!(imp.items.last().unwrap().item.title, "Work Portal");
    }

    /// One export with the given vaults, each `(name, items JSON)`.
    fn export(vaults: &[(&str, &str)]) -> Import {
        let vaults: Vec<String> = vaults
            .iter()
            .map(|(name, items)| format!(r#"{{"attrs":{{"name":"{name}"}},"items":[{items}]}}"#))
            .collect();
        let data = format!(r#"{{"accounts":[{{"vaults":[{}]}}]}}"#, vaults.join(","));
        parse_1pux(&zip_of(&[("export.data", data.as_bytes())])).unwrap()
    }

    fn codes(imp: &Import) -> Vec<(u32, &'static str)> {
        imp.warnings.iter().map(|w| (w.entry, w.code)).collect()
    }

    const NO_USER: &str = r#"{"state":"active","categoryUuid":"001",
        "details":{"loginFields":[{"value":"pw","designation":"password"}]},
        "overview":{"title":"No user"}}"#;

    #[test]
    fn running_entry_index_across_vaults_with_skips() {
        let trashed = r#"{"state":"trashed","categoryUuid":"001","overview":{"title":"T"}}"#;
        let deleted = r#"{"state":"deleted","categoryUuid":"001","overview":{"title":"D"}}"#;
        // A card with no number cannot be a card: a fallback with a warning to index.
        let no_number = r#"{"categoryUuid":"002","overview":{"title":"No number"}}"#;
        let a = format!("{trashed},{no_number}");
        let b = format!("{deleted},{no_number}");
        let imp = export(&[("A", &a), ("B", &b)]);
        assert_eq!(imp.skipped, 2);
        assert_eq!(imp.items.len(), 2);
        assert!(
            imp.items
                .iter()
                .all(|i| i.item.item_type == ItemType::SecureNote)
        );
        assert_eq!(
            codes(&imp),
            vec![(1, "to_secure_note"), (3, "to_secure_note")]
        );
        assert_eq!(imp.items[1].folder.as_deref(), Some("B"));
    }

    #[test]
    fn bad_month_year_is_bad_date() {
        let card = r#"{"categoryUuid":"002","overview":{"title":"Card"},
            "details":{"sections":[{"fields":[
              {"title":"cardholder","id":"cardholder","value":{"string":"A"}},
              {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
              {"title":"expiry date","id":"expiry","value":{"monthYear":203013}}
            ]}]}}"#;
        let imp = export(&[("V", card)]);
        assert!(codes(&imp).contains(&(0, "bad_date")));
        let item = &imp.items[0].item;
        assert_eq!(
            imported_text(item, "expiry date"),
            Some(("203013".to_owned(), false))
        );
        validate(item).unwrap();
    }

    #[test]
    fn overview_url_dedup() {
        let login = r#"{"categoryUuid":"001","overview":{"title":"L",
            "url":"https://a.example.com",
            "urls":[{"url":"https://b.example.com"},{"url":" https://a.example.com "},
                    {"url":"https://b.example.com"}]},
            "details":{"loginFields":[{"value":"u","designation":"username"}]}}"#;
        let imp = export(&[("V", login)]);
        let urls: Vec<_> = imp.items[0]
            .item
            .urls
            .iter()
            .map(|u| u.url.as_str())
            .collect();
        assert_eq!(urls, ["https://a.example.com", "https://b.example.com"]);
    }

    #[test]
    fn email_address_from_smtp_username() {
        let mail = r#"{"categoryUuid":"111","overview":{"title":"M"},
            "details":{"sections":[{"fields":[
              {"id":"pop_username","value":{"string":"alice"}},
              {"id":"smtp_username","value":{"string":"alice@example.org"}}
            ]}]}}"#;
        let imp = export(&[("V", mail)]);
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::Email);
        assert_eq!(text(item, "address"), "alice@example.org");
        assert_eq!(text(item, "incoming_username"), "alice");
    }

    #[test]
    fn empty_patient_uses_title() {
        let med = r#"{"categoryUuid":"113","overview":{"title":"Visit"},
            "details":{"sections":[{"fields":[
              {"id":"patient","value":{"string":"  "}}
            ]}]}}"#;
        let imp = export(&[("V", med)]);
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::MedicalRecord);
        assert_eq!(text(item, "patient"), "Visit");
    }

    #[test]
    fn several_value_keys_are_all_kept() {
        let login = r#"{"categoryUuid":"001","overview":{"title":"L"},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "sections":[{"fields":[
                {"title":"Multi","id":"x","value":{"zz":"extra-x","concealed":"hidden-x"}},
                {"title":"Odd totp","id":"t","value":{"totp":{"secret":"S"}}},
                {"title":"Odd date","id":"d","value":{"date":[1,2]}},
                {"title":"Odd secret","id":"c","value":{"concealed":[1,2]}}
              ]}]}}"#;
        let imp = export(&[("V", login)]);
        let item = &imp.items[0].item;
        let multi: Vec<_> = imported(item)
            .into_iter()
            .filter(|(l, _)| l == "Multi")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(multi.len(), 2, "known kind and the other key");
        assert!(matches!(&multi[0], FieldValue::Concealed(s) if s.as_str() == "hidden-x"));
        assert!(matches!(&multi[1], FieldValue::Text(s) if s == "extra-x"));
        assert_eq!(
            imported_text(item, "Odd totp"),
            Some((r#"{"secret":"S"}"#.to_owned(), true))
        );
        assert_eq!(
            imported_text(item, "Odd date"),
            Some(("[1,2]".to_owned(), false))
        );
        assert_eq!(
            imported_text(item, "Odd secret"),
            Some(("[1,2]".to_owned(), true)),
            "a concealed kind stays hidden whatever its inner type"
        );
        assert_eq!(text(item, "totp"), "");
    }

    #[test]
    fn ssh_key_without_private_key_keeps_metadata() {
        let key = r#"{"categoryUuid":"114","overview":{"title":"K"},
            "details":{"sections":[{"fields":[
              {"title":"private key","id":"private_key","value":{"sshKey":
                {"metadata":{"publicKey":"ssh-ed25519 AAAAPUB","fingerprint":"SHA256:FP"}}}}
            ]}]}}"#;
        let imp = export(&[("V", key)]);
        let item = &imp.items[0].item;
        let (json, hidden) = imported_text(item, "private key").unwrap();
        assert!(hidden);
        assert!(json.contains("ssh-ed25519 AAAAPUB") && json.contains("SHA256:FP"));
    }

    #[test]
    fn history_without_time_uses_item_date() {
        let login = r#"{"categoryUuid":"001","createdAt":1600000000,"updatedAt":1700000000,
            "overview":{"title":"L"},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "passwordHistory":[{"value":"old-1"},{"value":"old-2","time":"soon"}]}}"#;
        let imp = export(&[("V", login)]);
        let item = &imp.items[0].item;
        assert_eq!(item.password_history.len(), 2);
        for h in &item.password_history {
            assert_eq!(h.replaced_at.unix_timestamp(), 1_700_000_000);
        }
        assert!(imp.warnings.is_empty(), "{:?}", codes(&imp));

        let created_only = r#"{"categoryUuid":"001","createdAt":1600000000,
            "overview":{"title":"L"},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "passwordHistory":[{"value":"old-1"}]}}"#;
        let imp = export(&[("V", created_only)]);
        assert_eq!(
            imp.items[0].item.password_history[0]
                .replaced_at
                .unix_timestamp(),
            1_600_000_000
        );
    }

    #[test]
    fn null_containers_are_empty() {
        let item = r#"{"categoryUuid":"001","overview":{"title":"L","urls":null,"tags":7},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "sections":[{"fields":null},null,"x"],"passwordHistory":null}}"#;
        let nulls = r#"{"categoryUuid":"003","overview":null,"details":null}"#;
        let fields_null = r#"{"categoryUuid":"001","overview":{"title":"F"},
            "details":{"loginFields":null,"sections":null}}"#;
        let imp = export(&[("V", &format!("{item},{nulls},{fields_null}"))]);
        assert_eq!(imp.items.len(), 3);
        assert_eq!(text(&imp.items[0].item, "username"), "u");
        for li in &imp.items {
            validate(&li.item).unwrap();
        }
        let data = r#"{"accounts":[{"vaults":null},{"vaults":[{"attrs":null,"items":null}]}]}"#;
        let imp = parse_1pux(&zip_of(&[("export.data", data.as_bytes())])).unwrap();
        assert!(imp.items.is_empty());
    }

    #[test]
    fn undecodable_elements_are_counted() {
        let nested = r#"{"categoryUuid":"001","overview":{"title":"N","urls":[7]},
            "details":{"loginFields":[{"value":"u","designation":"username"},"x"],
              "sections":[{"fields":[1,{"id":"a","value":{"string":"v"}}]}]}}"#;
        let imp = export(&[("V", &format!("42,\"str\",{nested}"))]);
        assert_eq!(imp.skipped, 2);
        assert_eq!(imp.items.len(), 1);
        assert_eq!(
            codes(&imp),
            vec![
                (0, "unsupported_entry"),
                (1, "unsupported_entry"),
                (2, "unsupported_entry")
            ]
        );
        assert_eq!(text(&imp.items[0].item, "username"), "u");
        let data = r#"{"accounts":[1,{"vaults":["v",{"items":[]}]}]}"#;
        let imp = parse_1pux(&zip_of(&[("export.data", data.as_bytes())])).unwrap();
        assert_eq!(imp.skipped, 2);
    }

    const APPLE_ACCOUNT: &str = r#"{"uuid":"acct1","categoryUuid":"001","overview":{"title":"Apple"},
        "details":{"loginFields":[{"value":"someone@example.com","designation":"username"},
          {"value":"pw","designation":"password"}]}}"#;

    fn sso(title: &str, uuid: &str, provider: &str, target: &str) -> String {
        format!(
            r#"{{"uuid":"{uuid}","categoryUuid":"001","overview":{{"title":"{title}","url":"https://{uuid}.example.com"}},
            "details":{{"loginFields":[],"sections":[{{"fields":[{{"title":"Se connecter avec","id":"sso",
              "value":{{"ssoLogin":{{"item":{{"itemUuid":"{target}","vaultUuid":"v1"}},"provider":"{provider}"}}}}}}]}}]}}}}"#
        )
    }

    fn providers(item: &Item) -> Vec<(crate::model::Provider, Id)> {
        item.login_methods
            .iter()
            .filter_map(|m| match m {
                LoginMethod::Provider {
                    provider, account, ..
                } => Some((provider.clone(), *account)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn sign_in_with_links_the_account_item() {
        // The account item comes after the login that points to it: the link is resolved once
        // every item is built.
        let items = format!(
            "{},{APPLE_ACCOUNT}",
            sso("Notes app", "app1", "apple", "acct1")
        );
        let imp = export(&[("Personal", &items)]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        let account = by_title(&imp, "Apple").item.id;
        assert_ne!(account, Id([0; 16]));
        let login = &by_title(&imp, "Notes app").item;
        assert_eq!(login.item_type, ItemType::Login);
        assert_eq!(
            providers(login),
            vec![(crate::model::Provider::Apple, account)]
        );
        // No password: the provider is the only way in, and no raw JSON in `imported`.
        assert!(!login.login_methods.contains(&LoginMethod::Password));
        assert!(imported(login).is_empty());
        validate(login).unwrap();
        // Ids are unique placeholders, replaced when the import is written.
        assert_ne!(imp.items[0].item.id, imp.items[1].item.id);
    }

    #[test]
    fn sign_in_with_unknown_account_or_provider() {
        let items = format!(
            "{},{}",
            sso("Missing", "m1", "google", "not-in-export"),
            sso("Custom", "c1", "NotionSSO", "")
        );
        let imp = export(&[("Personal", &items)]);
        let missing = &by_title(&imp, "Missing").item;
        assert_eq!(missing.item_type, ItemType::Login);
        assert_eq!(
            providers(missing),
            vec![(crate::model::Provider::Google, Id([0; 16]))]
        );
        let custom = &by_title(&imp, "Custom").item;
        assert_eq!(
            providers(custom),
            vec![(
                crate::model::Provider::CustomOidc("NotionSSO".into()),
                Id([0; 16])
            )]
        );
    }

    #[test]
    fn sign_in_with_and_password_keeps_both() {
        let login = r#"{"uuid":"b1","categoryUuid":"001","overview":{"title":"Both"},
            "details":{"loginFields":[{"value":"pw","designation":"password"}],
              "sections":[{"fields":[{"id":"x","value":{"ssoLogin":{"provider":"github"}}}]}]}}"#;
        let imp = export(&[("V", login)]);
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::Login);
        assert_eq!(item.login_methods[0], LoginMethod::Password);
        assert_eq!(providers(item).len(), 1);
    }

    #[test]
    fn router_without_network_name_stays_a_router_and_ignores_labels() {
        // French labels on purpose: mapping is by field id, never by label.
        let router = r#"{"categoryUuid":"109","overview":{"title":"Borne du salon"},
            "details":{"sections":[{"fields":[
              {"title":"nom du réseau","id":"network_name","value":{"string":""}},
              {"title":"modèle","id":"name","value":{"string":"Base 7"}},
              {"title":"mot de passe admin","id":"password","value":{"concealed":"admin-pw"}},
              {"title":"mot de passe sans fil","id":"wireless_password","value":{"concealed":"wifi-pw"}},
              {"title":"sécurité","id":"wireless_security","value":{"menu":"wpa2p"}},
              {"title":"mot de passe du disque","id":"disk_password","value":{"concealed":"disk"}}]}]}}"#;
        let imp = export(&[("V", router)]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::Router);
        assert_eq!(text(item, "ssid"), "Borne du salon");
        assert_eq!(text(item, "model"), "Base 7");
        assert_eq!(text(item, "admin_password"), "admin-pw");
        assert_eq!(text(item, "wifi_password"), "wifi-pw");
        assert_eq!(text(item, "security"), "WPA2");
        // Only the field OnePass has no slot for goes to `imported`.
        let labels: Vec<_> = imported(item).into_iter().map(|(l, _)| l).collect();
        assert_eq!(labels, ["mot de passe du disque"]);
    }

    #[test]
    fn card_without_holder_stays_a_card() {
        let card = r#"{"categoryUuid":"002","overview":{"title":"Carte perso"},
            "details":{"sections":[{"fields":[
              {"id":"cardholder","value":{"string":""}},
              {"id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
              {"id":"expiry","value":{"monthYear":203001}}]}]}}"#;
        let imp = export(&[("V", card)]);
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::CreditCard);
        assert_eq!(text(item, "cardholder"), "Carte perso");
    }

    #[test]
    fn snippet_text_becomes_the_note() {
        let snippet = r#"{"categoryUuid":"116","overview":{"title":"Signature"},
            "details":{"sections":[{"fields":[{"id":"snippet","value":{"formattedText":{
              "content":"<b>Hi</b>","plain_text_display_value":"Hi there","content_format":"html"}}}]}]}}"#;
        let imp = export(&[("V", snippet)]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::SecureNote);
        assert_eq!(text(item, "content"), "Hi there");
        assert!(imported(item).is_empty());
    }

    #[test]
    fn file_field_keeps_only_the_file_name() {
        let login = r#"{"categoryUuid":"001","overview":{"title":"With file"},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "sections":[{"fields":[{"title":"Scan","id":"f1","value":{"file":{
                "fileName":"scan.pdf","documentId":"doc9","decryptedSize":12}}}]}]}}"#;
        let imp = export(&[("V", login)]);
        let item = &imp.items[0].item;
        assert_eq!(
            imported_text(item, "Scan"),
            Some(("scan.pdf".to_owned(), false))
        );
    }

    #[test]
    fn section_totp_fills_the_login_and_extras_go_to_imported() {
        let login = r#"{"categoryUuid":"001","overview":{"title":"Two codes"},
            "details":{"loginFields":[{"value":"u","designation":"username"}],
              "sections":[{"fields":[
                {"title":"code","id":"t1","value":{"totp":"JBSWY3DPEHPK3PXP"}},
                {"title":"backup code","id":"t2","value":{"totp":"otpauth://totp/X?secret=GEZDGNBVGY3TQOJQ"}}]}]}}"#;
        let imp = export(&[("V", login)]);
        let item = &imp.items[0].item;
        assert!(text(item, "totp").starts_with("otpauth://totp/"));
        assert!(text(item, "totp").contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(imported(item).len(), 1);
    }

    #[test]
    fn credit_card_maps_by_id_whatever_the_labels() {
        // Labels as a French 1Password app writes them: mapping never reads them.
        let card = r#"{"categoryUuid":"002","overview":{"title":"Visa perso"},
            "details":{"sections":[{"name":"details","fields":[
              {"title":"titulaire","id":"cardholder","value":{"string":"Camille Durand"}},
              {"title":"type","id":"type","value":{"creditCardType":"visa"}},
              {"title":"numéro","id":"ccnum","value":{"creditCardNumber":"4111 1111 1111 1111"}},
              {"title":"code de vérification","id":"cvv","value":{"concealed":"123"}},
              {"title":"date d'expiration","id":"expiry","value":{"monthYear":203004}},
              {"title":"valide à partir de","id":"validFrom","value":{"monthYear":202504}},
              {"title":"plafond de crédit","id":"creditLimit","value":{"string":"1000"}}]},
              {"name":"contactInfo","fields":[
              {"title":"banque émettrice","id":"bank","value":{"string":"Banque Exemple"}},
              {"title":"code PIN","id":"pin","value":{"concealed":"0000"}}]}]}}"#;
        let imp = export(&[("V", card)]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::CreditCard);
        assert_eq!(text(item, "cardholder"), "Camille Durand");
        assert_eq!(text(item, "number").replace(' ', ""), "4111111111111111");
        assert_eq!(text(item, "cvv"), "123");
        assert_eq!(text(item, "pin"), "0000");
        assert_eq!(text(item, "issuer"), "Banque Exemple");
        assert!(!text(item, "card_type").is_empty());
        assert_eq!(
            item.field("expiry").map(|f| f.value.clone()),
            Some(FieldValue::MonthYear {
                year: 2030,
                month: 4
            })
        );
        // Only what OnePass has no slot for is in `imported`, under the source label.
        let labels: Vec<_> = imported(item).into_iter().map(|(l, _)| l).collect();
        assert_eq!(labels, ["plafond de crédit"]);
    }

    #[test]
    fn login_without_username_or_password_stays_a_login() {
        // Sign in with Apple (account item not in this export), a TOTP, a website and notes.
        let login = r#"{"uuid":"l1","categoryUuid":"001",
            "overview":{"title":"Studio","url":"https://studio.example.com"},
            "details":{"notesPlain":"Team account","loginFields":[],
              "sections":[{"fields":[
                {"title":"se connecter avec","id":"sso","value":{"ssoLogin":{"provider":"apple"}}},
                {"title":"mot de passe à usage unique","id":"otp","value":{"totp":"JBSWY3DPEHPK3PXP"}}]}]}}"#;
        let imp = export(&[("Personal", login)]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        let item = &imp.items[0].item;
        assert_eq!(item.item_type, ItemType::Login);
        assert_eq!(item.notes, "Team account");
        assert_eq!(item.urls[0].url, "https://studio.example.com");
        assert!(text(item, "totp").contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            providers(item),
            vec![(crate::model::Provider::Apple, Id([0; 16]))]
        );
        assert!(imported(item).is_empty());
        validate(item).unwrap();
    }

    #[test]
    fn login_with_only_a_password_or_nothing_stays_a_login() {
        let bare = r#"{"categoryUuid":"001","overview":{"title":"Bare","url":"https://bare.example.com"},
            "details":{"sections":[{"fields":[{"title":"code client","id":"c","value":{"string":"42"}}]}]}}"#;
        let imp = export(&[("V", &format!("{NO_USER},{bare}"))]);
        assert!(codes(&imp).is_empty(), "{:?}", codes(&imp));
        for it in &imp.items {
            assert_eq!(it.item.item_type, ItemType::Login, "{}", it.item.title);
            validate(&it.item).unwrap();
        }
        assert_eq!(text(&by_title(&imp, "No user").item, "password"), "pw");
    }

    // ---- Sign in with, every provider variant (fixture 1pux-sign-in-with) ----

    const SIGN_IN_WITH: &[u8] =
        include_bytes!("../../tests/fixtures/import/1pux-sign-in-with.data.json");

    fn sign_in_with() -> Import {
        parse_1pux(&zip_of(&[("export.data", SIGN_IN_WITH)])).unwrap()
    }

    fn relay(item: &Item) -> Option<String> {
        item.login_methods.iter().find_map(|m| match m {
            LoginMethod::Provider { relay_email, .. } => relay_email.clone(),
            _ => None,
        })
    }

    #[test]
    fn every_sign_in_with_variant_is_a_login_with_its_provider() {
        use crate::model::Provider as P;
        let imp = sign_in_with();
        for (title, provider) in [
            ("Notion", P::Google),
            ("Figma", P::GitHub),
            ("TestFlight", P::Apple),
            ("Azure DevOps", P::Microsoft),
            ("Instagram", P::Facebook),
            (
                "Internal Wiki",
                P::CustomOidc("login.corp.example.com".into()),
            ),
            ("Gist mirror", P::GitHub),
        ] {
            let item = &by_title(&imp, title).item;
            assert_eq!(item.item_type, ItemType::Login, "{title}");
            let got: Vec<_> = providers(item).into_iter().map(|(p, _)| p).collect();
            assert_eq!(got, vec![provider], "{title}");
            assert!(
                imported(item).is_empty(),
                "{title}: no raw JSON left behind"
            );
            validate(item).unwrap();
        }
        assert!(
            imp.items
                .iter()
                .all(|it| it.item.item_type != ItemType::SecureNote),
            "no sign-in-with item may fall back to a secure note"
        );
        let codes: Vec<_> = imp.warnings.iter().map(|w| w.code).collect();
        assert!(!codes.contains(&"to_secure_note"), "{codes:?}");
        assert!(!codes.contains(&"login_to_password"), "{codes:?}");
    }

    #[test]
    fn sign_in_with_links_account_and_takes_its_email() {
        let imp = sign_in_with();
        let google = by_title(&imp, "Google").item.id;
        let notion = &by_title(&imp, "Notion").item;
        assert_eq!(providers(notion)[0].1, google);
        assert_eq!(text(notion, "username"), "alice.invented@example.com");
        assert!(notion.favorite);
        // The email of the field itself.
        assert_eq!(
            text(&by_title(&imp, "Figma").item, "username"),
            "alice-gh@example.com"
        );
        // Hide My Email: the relay address is the username and the method's relay email.
        let tf = &by_title(&imp, "TestFlight").item;
        assert_eq!(
            text(tf, "username"),
            "x7k2invented@privaterelay.appleid.com"
        );
        assert_eq!(
            relay(tf).as_deref(),
            Some("x7k2invented@privaterelay.appleid.com")
        );
        // Sign in with another 1Password item: linked, provider guessed from that item.
        let corp = by_title(&imp, "Corp account").item.id;
        let wiki = &by_title(&imp, "Internal Wiki").item;
        assert_eq!(providers(wiki)[0].1, corp);
        assert_eq!(text(wiki, "username"), "alice@corp.example.com");
        let dev = by_title(&imp, "Dev account").item.id;
        let gist = &by_title(&imp, "Gist mirror").item;
        assert_eq!(providers(gist)[0].1, dev);
        assert_eq!(text(gist, "username"), "alice-dev");
    }

    #[test]
    fn every_item_carries_its_1password_source() {
        let imp = sign_in_with();
        let notion = &by_title(&imp, "Notion").item;
        assert!(
            notion
                .tags
                .contains(&"onepass:src:1pux:vault-perso/notion-sso".to_owned()),
            "{:?}",
            notion.tags
        );
        assert!(notion.tags.contains(&"work".to_owned()));
        for it in &imp.items {
            let n = it
                .item
                .tags
                .iter()
                .filter(|t| t.starts_with(crate::import::SOURCE_TAG_PREFIX))
                .count();
            assert_eq!(n, 1, "{}", it.item.title);
        }
    }

    #[test]
    fn passkey_metadata_without_key_keeps_the_login_and_says_so() {
        let imp = sign_in_with();
        let (pos, it) = imp
            .items
            .iter()
            .enumerate()
            .find(|(_, i)| i.item.title == "WebAuthn demo")
            .unwrap();
        let item = &it.item;
        assert_eq!(item.item_type, ItemType::Login);
        assert_eq!(text(item, "username"), "alice");
        assert!(
            item.sections
                .iter()
                .flat_map(|s| &s.fields)
                .all(|f| !matches!(f.value, FieldValue::Passkey(_))),
            "no passkey without its private key"
        );
        let entry = u32::try_from(pos).unwrap();
        assert_eq!(
            imp.warnings
                .iter()
                .filter(|w| w.code == "passkey_needs_cxf")
                .map(|w| w.entry)
                .collect::<Vec<_>>(),
            vec![entry]
        );
        assert!(imported(item).is_empty());
    }
}
