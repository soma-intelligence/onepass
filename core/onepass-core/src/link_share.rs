//! Temporary share links (spec 2026-12-04, OP-40).
//!
//! A snapshot of a few fields of one item, sealed under a fresh random key
//! that travels only in the link's fragment. The mailbox keeps the sealed
//! bytes under a random 16 byte link id with an expiry and an open limit,
//! and a SHA-256 of an owner token that lets the owner read the count and
//! revoke. The server never sees the key, the title or the values.
//!
//! - Plaintext: postcard of `LinkSharePayload`, at most `MAX_PLAINTEXT`.
//! - Blob: the core blob format (`crypto::seal`), `BlobKind::LinkShare`,
//!   AAD `blob_id = link id`, no vault id, schema 1.
//! - Fragment: `1.<base64url(link id)>.<base64url(key)>`, no padding.

use aws_lc_rs::digest::{SHA256, digest};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::companion::CompanionFieldKind;
use crate::crypto::{Aad, BlobKind, SymmetricKey, open, random_array, seal};
use crate::emergency;
use crate::model::{Item, ItemType};
use crate::{Error, Id, Result};

/// Bytes of a link id.
pub const LINK_ID_LEN: usize = 16;
/// Bytes of an owner token.
pub const OWNER_TOKEN_LEN: usize = 32;
/// Largest plaintext: its sealed blob stays under 8.3 KiB, well under the
/// server's 16 KiB cap.
pub const MAX_PLAINTEXT: usize = 8188;
/// Largest sealed blob the server accepts.
pub const MAX_SEALED: usize = 16 * 1024;
/// Largest value of one field in a link.
pub const MAX_FIELD_VALUE: usize = 2048;
/// Most opens a link allows.
pub const MAX_OPENS: u8 = 10;
/// The open limits the app offers (the first is the default).
pub const OPEN_LIMITS: [u8; 4] = [1, 3, 5, 10];
/// Longest life of a link, seconds (30 days).
pub const MAX_TTL_SECS: u32 = 30 * 86_400;

const FRAGMENT_VERSION: &str = "1";
const SCHEMA: u16 = 1;
const PAYLOAD_VERSION: u8 = 1;
const BAD: Error = Error::InvalidFormat("link share");

/// How long a link lives. The default is one day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExpiryPreset {
    OneHour,
    #[default]
    OneDay,
    SevenDays,
    ThirtyDays,
}

impl ExpiryPreset {
    pub const ALL: [ExpiryPreset; 4] = [
        ExpiryPreset::OneHour,
        ExpiryPreset::OneDay,
        ExpiryPreset::SevenDays,
        ExpiryPreset::ThirtyDays,
    ];

    pub fn secs(self) -> u32 {
        match self {
            ExpiryPreset::OneHour => 3600,
            ExpiryPreset::OneDay => 86_400,
            ExpiryPreset::SevenDays => 7 * 86_400,
            ExpiryPreset::ThirtyDays => MAX_TTL_SECS,
        }
    }
}

/// One shared field as the guest sees it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkShareField {
    pub label: String,
    pub value: Zeroizing<String>,
    /// Masked until the guest taps it.
    pub concealed: bool,
}

impl std::fmt::Debug for LinkShareField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkShareField")
            .field("label", &self.label)
            .field("value", &"**")
            .field("concealed", &self.concealed)
            .finish()
    }
}

/// What a link carries: a snapshot, never the item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSharePayload {
    pub v: u8,
    pub title: String,
    pub item_type: ItemType,
    pub fields: Vec<LinkShareField>,
}

/// A link ready to upload: what goes to the server (`link_id`,
/// `owner_hash`, `sealed`, `ttl_secs`, `max_opens`), what stays on the
/// device (`owner_token`) and what goes only into the link (`key`).
pub struct LinkShareDraft {
    pub link_id: [u8; LINK_ID_LEN],
    pub key: SymmetricKey,
    pub owner_token: Zeroizing<[u8; OWNER_TOKEN_LEN]>,
    pub owner_hash: [u8; 32],
    pub sealed: Vec<u8>,
    pub ttl_secs: u32,
    pub max_opens: u8,
}

impl std::fmt::Debug for LinkShareDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkShareDraft")
            .field("sealed", &self.sealed.len())
            .field("ttl_secs", &self.ttl_secs)
            .field("max_opens", &self.max_opens)
            .finish_non_exhaustive()
    }
}

impl LinkShareDraft {
    /// The link's fragment (`1.<id>.<key>`).
    pub fn fragment(&self) -> String {
        fragment(&self.link_id, &self.key)
    }
}

/// SHA-256 of an owner token: what the server keeps.
pub fn owner_hash(token: &[u8; OWNER_TOKEN_LEN]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, token).as_ref());
    out
}

fn aad(link_id: &[u8; LINK_ID_LEN]) -> Aad {
    Aad {
        blob_id: Id(*link_id),
        vault_id: None,
        schema: SCHEMA,
    }
}

/// True when `n` is an open limit the server accepts (1 to `MAX_OPENS`).
pub fn valid_max_opens(n: u8) -> bool {
    (1..=MAX_OPENS).contains(&n)
}

/// The payload of `item` restricted to the fields in `field_ids`
/// (showable and filled only, section order). The title always comes.
pub fn payload(item: &Item, field_ids: &[String]) -> LinkSharePayload {
    let fields = emergency::select_fields(item, field_ids, MAX_FIELD_VALUE)
        .into_iter()
        .map(|f| LinkShareField {
            concealed: f.kind == CompanionFieldKind::Concealed,
            label: f.label,
            value: f.value,
        })
        .collect();
    LinkSharePayload {
        v: PAYLOAD_VERSION,
        title: item.title.clone(),
        item_type: item.item_type,
        fields,
    }
}

/// Seal a new link for `item` with the fields `field_ids`. Refuses a
/// selection with no showable field, an open limit outside 1 to 10 and a
/// payload over `MAX_PLAINTEXT`.
pub fn create(
    item: &Item,
    field_ids: &[String],
    expiry: ExpiryPreset,
    max_opens: u8,
) -> Result<LinkShareDraft> {
    if !valid_max_opens(max_opens) {
        return Err(Error::InvalidFormat("link share open limit"));
    }
    let p = payload(item, field_ids);
    if p.fields.is_empty() {
        return Err(Error::InvalidFormat("link share without field"));
    }
    let plain = Zeroizing::new(postcard::to_allocvec(&p).map_err(|_| BAD)?);
    if plain.len() > MAX_PLAINTEXT {
        return Err(Error::InvalidFormat("link share too large"));
    }
    let link_id: [u8; LINK_ID_LEN] = random_array()?;
    let key = SymmetricKey::generate()?;
    let owner_token = Zeroizing::new(random_array::<OWNER_TOKEN_LEN>()?);
    let sealed = seal(&key, BlobKind::LinkShare, &aad(&link_id), &plain)?;
    debug_assert!(sealed.len() <= MAX_SEALED);
    Ok(LinkShareDraft {
        link_id,
        key,
        owner_hash: owner_hash(&owner_token),
        owner_token,
        sealed,
        ttl_secs: expiry.secs(),
        max_opens,
    })
}

/// Open the sealed bytes of a link with its id and key.
pub fn open_link(
    link_id: &[u8; LINK_ID_LEN],
    key: &SymmetricKey,
    sealed: &[u8],
) -> Result<LinkSharePayload> {
    if sealed.len() > MAX_SEALED {
        return Err(BAD);
    }
    let plain = open(key, BlobKind::LinkShare, &aad(link_id), sealed)?;
    let p: LinkSharePayload = postcard::from_bytes(&plain).map_err(|_| BAD)?;
    if p.v != PAYLOAD_VERSION {
        return Err(BAD);
    }
    Ok(p)
}

/// `1.<base64url(link id)>.<base64url(key)>`.
pub fn fragment(link_id: &[u8; LINK_ID_LEN], key: &SymmetricKey) -> String {
    format!(
        "{FRAGMENT_VERSION}.{}.{}",
        BASE64URL_NOPAD.encode(link_id),
        BASE64URL_NOPAD.encode(key.expose())
    )
}

/// The full link: `<viewer>#<fragment>`. `viewer` must be an `https` URL
/// without a fragment.
pub fn link_url(viewer: &str, link_id: &[u8; LINK_ID_LEN], key: &SymmetricKey) -> Result<String> {
    if !viewer.starts_with("https://") || viewer.contains('#') || viewer.len() > 256 {
        return Err(Error::InvalidFormat("link share viewer"));
    }
    Ok(format!("{viewer}#{}", fragment(link_id, key)))
}

/// Parse a fragment (with or without its leading `#`, or a whole link).
/// Refuses any other version, length or alphabet.
pub fn parse_fragment(text: &str) -> Result<([u8; LINK_ID_LEN], SymmetricKey)> {
    let text = text.trim();
    let frag = text.rsplit_once('#').map_or(text, |(_, f)| f);
    let mut parts = frag.split('.');
    let (Some(v), Some(id), Some(key), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BAD);
    };
    if v != FRAGMENT_VERSION {
        return Err(BAD);
    }
    let id = BASE64URL_NOPAD.decode(id.as_bytes()).map_err(|_| BAD)?;
    let key = Zeroizing::new(BASE64URL_NOPAD.decode(key.as_bytes()).map_err(|_| BAD)?);
    let id: [u8; LINK_ID_LEN] = id.try_into().map_err(|_| BAD)?;
    let key: [u8; 32] = key.as_slice().try_into().map_err(|_| BAD)?;
    Ok((id, SymmetricKey::from_bytes(key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FieldValue, new_item};

    fn router() -> Item {
        let mut it = new_item(ItemType::Router, Id::new(), "Wi-Fi invités");
        it.field_mut("guest_ssid").unwrap().value = FieldValue::Text("Maison-Invites".into());
        it.field_mut("guest_password").unwrap().value =
            FieldValue::Concealed(Zeroizing::new("soleil-42".into()));
        it.field_mut("wifi_password").unwrap().value =
            FieldValue::Concealed(Zeroizing::new("ne-pas-partager".into()));
        it
    }

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn round_trip_carries_only_chosen_fields() {
        let it = router();
        let d = create(
            &it,
            &ids(&["guest_ssid", "guest_password"]),
            ExpiryPreset::OneDay,
            1,
        )
        .unwrap();
        assert_eq!(d.ttl_secs, 86_400);
        assert_eq!(d.owner_hash, owner_hash(&d.owner_token));
        assert!(d.sealed.len() <= MAX_SEALED);
        let p = open_link(&d.link_id, &d.key, &d.sealed).unwrap();
        assert_eq!(p.title, "Wi-Fi invités");
        let got: Vec<_> = p
            .fields
            .iter()
            .map(|f| (f.value.as_str().to_owned(), f.concealed))
            .collect();
        assert_eq!(
            got,
            vec![
                ("Maison-Invites".to_string(), false),
                ("soleil-42".to_string(), true)
            ]
        );
        // The unchosen main password never enters the blob.
        assert!(
            !p.fields
                .iter()
                .any(|f| f.value.as_str() == "ne-pas-partager")
        );
    }

    #[test]
    fn wrong_key_or_link_id_fails() {
        let it = router();
        let d = create(&it, &ids(&["guest_ssid"]), ExpiryPreset::OneHour, 3).unwrap();
        let other = SymmetricKey::generate().unwrap();
        assert!(open_link(&d.link_id, &other, &d.sealed).is_err());
        let mut id = d.link_id;
        id[0] ^= 1;
        assert!(open_link(&id, &d.key, &d.sealed).is_err());
        let mut tampered = d.sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(open_link(&d.link_id, &d.key, &tampered).is_err());
    }

    #[test]
    fn refuses_empty_selection_and_bad_limits() {
        let it = router();
        assert!(create(&it, &[], ExpiryPreset::OneDay, 1).is_err());
        assert!(create(&it, &ids(&["nope"]), ExpiryPreset::OneDay, 1).is_err());
        assert!(create(&it, &ids(&["guest_ssid"]), ExpiryPreset::OneDay, 0).is_err());
        assert!(create(&it, &ids(&["guest_ssid"]), ExpiryPreset::OneDay, 11).is_err());
        for n in OPEN_LIMITS {
            assert!(valid_max_opens(n));
        }
    }

    #[test]
    fn presets_and_limits() {
        let secs: Vec<_> = ExpiryPreset::ALL.iter().map(|p| p.secs()).collect();
        assert_eq!(secs, vec![3600, 86_400, 604_800, 2_592_000]);
        assert_eq!(ExpiryPreset::default(), ExpiryPreset::OneDay);
        assert!(ExpiryPreset::ALL.iter().all(|p| p.secs() <= MAX_TTL_SECS));
    }

    #[test]
    fn large_payload_refused() {
        let mut it = new_item(ItemType::SecureNote, Id::new(), &"t".repeat(9000));
        it.field_mut("content").unwrap().value = FieldValue::Text("x".into());
        assert!(create(&it, &ids(&["content"]), ExpiryPreset::OneDay, 1).is_err());
    }

    #[test]
    fn fragment_round_trip_and_refusals() {
        let id = [7u8; 16];
        let key = SymmetricKey::from_bytes([9u8; 32]);
        let f = fragment(&id, &key);
        assert!(f.starts_with("1."));
        let url = link_url("https://cleon.example/s", &id, &key).unwrap();
        for text in [f.as_str(), &format!("#{f}"), url.as_str()] {
            let (pid, pkey) = parse_fragment(text).unwrap();
            assert_eq!(pid, id);
            assert_eq!(pkey.expose(), key.expose());
        }
        assert!(parse_fragment("2.AAAA.BBBB").is_err());
        assert!(parse_fragment(&f.replace("1.", "1.x")).is_err());
        assert!(parse_fragment(&format!("{f}.extra")).is_err());
        assert!(parse_fragment("1.AAAA").is_err());
        assert!(link_url("http://cleon.example/s", &id, &key).is_err());
        assert!(link_url("https://cleon.example/s#x", &id, &key).is_err());
    }
}
