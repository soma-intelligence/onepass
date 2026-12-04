//! Temporary share links (OP-40, spec 2026-12-04): seal a few fields of
//! one item under a fresh key, upload them to the mailbox under a random
//! link id, and hand Swift the link (its fragment holds the key) and the
//! owner token. The content key never comes back out after creation.

use onepass_core::link_share::{self, ExpiryPreset, MAX_OPENS};
use onepass_mailbox::{Endpoint, LinkState, MailboxError};

use crate::convert::{id_hex, parse_id};
use crate::error::{OnePassError, invalid};
use crate::session::{Session, find_item, find_vault};
use crate::types::FfiItemType;

/// How long a link lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLinkExpiry {
    OneHour,
    OneDay,
    SevenDays,
    ThirtyDays,
}

impl From<FfiLinkExpiry> for ExpiryPreset {
    fn from(e: FfiLinkExpiry) -> Self {
        match e {
            FfiLinkExpiry::OneHour => ExpiryPreset::OneHour,
            FfiLinkExpiry::OneDay => ExpiryPreset::OneDay,
            FfiLinkExpiry::SevenDays => ExpiryPreset::SevenDays,
            FfiLinkExpiry::ThirtyDays => ExpiryPreset::ThirtyDays,
        }
    }
}

/// Seconds of a preset.
#[uniffi::export]
pub fn link_expiry_secs(expiry: FfiLinkExpiry) -> u32 {
    ExpiryPreset::from(expiry).secs()
}

/// The open limits offered, the default first.
#[uniffi::export]
pub fn link_open_limits() -> Vec<u8> {
    link_share::OPEN_LIMITS.to_vec()
}

/// A link just made. `url` holds the key: show it once, never store it.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLinkShareCreated {
    pub link_id: String,
    pub owner_token: Vec<u8>,
    pub url: String,
    pub expires_at: i64,
    pub max_opens: u8,
}

impl std::fmt::Debug for FfiLinkShareCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiLinkShareCreated")
            .field("link_id", &self.link_id)
            .field("expires_at", &self.expires_at)
            .field("max_opens", &self.max_opens)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiLinkState {
    Active,
    Expired,
    UsedUp,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiLinkStatus {
    pub opens: u8,
    pub max_opens: u8,
    pub expires_at: i64,
    pub state: FfiLinkState,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLinkShareField {
    pub label: String,
    pub value: String,
    pub concealed: bool,
}

impl std::fmt::Debug for FfiLinkShareField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiLinkShareField")
            .field("label", &self.label)
            .field("value", &"**")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiLinkShareContent {
    pub title: String,
    pub item_type: FfiItemType,
    pub fields: Vec<FfiLinkShareField>,
}

fn endpoint(base_url: String, extra_ca_pem: Option<String>) -> Endpoint {
    Endpoint {
        base_url,
        extra_ca_pem,
    }
}

fn link_id(hex: &str) -> Result<[u8; 16], OnePassError> {
    Ok(parse_id(hex).map_err(|_| invalid("link id"))?.0)
}

fn token(t: Vec<u8>) -> Result<[u8; 32], OnePassError> {
    t.try_into().map_err(|_| invalid("owner token"))
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[uniffi::export]
impl Session {
    /// Seal the fields `field_ids` of the item and upload them as a new
    /// link on `base_url` (the mailbox function), alive for `expiry` and
    /// at most `max_opens` opens (1 to 10). `viewer_url` is the https page
    /// that opens links. The vault lock is released before the upload.
    #[uniffi::method(default(extra_ca_pem = None))]
    #[allow(clippy::too_many_arguments)]
    pub fn link_share_create(
        &self,
        vault_id: String,
        item_id: String,
        field_ids: Vec<String>,
        expiry: FfiLinkExpiry,
        max_opens: u8,
        viewer_url: String,
        base_url: String,
        extra_ca_pem: Option<String>,
    ) -> Result<FfiLinkShareCreated, OnePassError> {
        if max_opens == 0 || max_opens > MAX_OPENS {
            return Err(invalid("open limit"));
        }
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let draft = self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item = find_item(repo, &vault, item_id)?;
            Ok(link_share::create(
                &item,
                &field_ids,
                expiry.into(),
                max_opens,
            )?)
        })?;
        let url = link_share::link_url(&viewer_url, &draft.link_id, &draft.key)?;
        match onepass_mailbox::link_put(
            &endpoint(base_url, extra_ca_pem),
            draft.link_id,
            &draft.owner_hash,
            &draft.sealed,
            draft.ttl_secs,
            draft.max_opens,
        ) {
            Err(MailboxError::Conflict) => return Err(OnePassError::Conflict),
            other => other?,
        }
        Ok(FfiLinkShareCreated {
            link_id: id_hex(onepass_core::Id(draft.link_id)),
            owner_token: draft.owner_token.to_vec(),
            url,
            expires_at: now_unix() + i64::from(draft.ttl_secs),
            max_opens: draft.max_opens,
        })
    }
}

/// The owner's view of a link: opens so far, limit, expiry and state.
#[uniffi::export(default(extra_ca_pem = None))]
pub fn link_share_status(
    base_url: String,
    link_id: String,
    owner_token: Vec<u8>,
    extra_ca_pem: Option<String>,
) -> Result<FfiLinkStatus, OnePassError> {
    let s = onepass_mailbox::link_status(
        &endpoint(base_url, extra_ca_pem),
        self::link_id(&link_id)?,
        &token(owner_token)?,
    )?;
    Ok(FfiLinkStatus {
        opens: s.opens,
        max_opens: s.max_opens,
        expires_at: s.expires_at,
        state: match s.state {
            LinkState::Active => FfiLinkState::Active,
            LinkState::Expired => FfiLinkState::Expired,
            LinkState::UsedUp => FfiLinkState::UsedUp,
            LinkState::Revoked => FfiLinkState::Revoked,
        },
    })
}

/// Revoke a link: the server deletes its bytes at once.
#[uniffi::export(default(extra_ca_pem = None))]
pub fn link_share_revoke(
    base_url: String,
    link_id: String,
    owner_token: Vec<u8>,
    extra_ca_pem: Option<String>,
) -> Result<(), OnePassError> {
    Ok(onepass_mailbox::link_revoke(
        &endpoint(base_url, extra_ca_pem),
        self::link_id(&link_id)?,
        &token(owner_token)?,
    )?)
}

/// Open a link (counts one open on the server) and decrypt it with the key
/// of its fragment. For a Cleon user who receives a link.
#[uniffi::export(default(extra_ca_pem = None))]
pub fn link_share_open(
    base_url: String,
    link: String,
    extra_ca_pem: Option<String>,
) -> Result<FfiLinkShareContent, OnePassError> {
    let (id, key) = link_share::parse_fragment(&link)?;
    let sealed = onepass_mailbox::link_open(&endpoint(base_url, extra_ca_pem), id)?;
    let p = link_share::open_link(&id, &key, &sealed)?;
    Ok(FfiLinkShareContent {
        title: p.title,
        item_type: p.item_type.into(),
        fields: p
            .fields
            .into_iter()
            .map(|f| FfiLinkShareField {
                label: f.label,
                value: f.value.to_string(),
                concealed: f.concealed,
            })
            .collect(),
    })
}
