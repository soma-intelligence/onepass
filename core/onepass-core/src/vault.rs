//! Vaults and encrypted items, one random key per item.
//!
//! A vault owns a symmetric key, delivered to the account as a KEM envelope.
//! Each item has its own random key, wrapped by the vault key. The item
//! plaintext carries the record version and the full item (including its
//! `vault_id`), so a swapped version or a cross-vault replay is caught on open.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::Account;
use crate::crypto::{
    Aad, BlobKind, HybridKemSecret, SymmetricKey, open, seal, unwrap_key, wrap_key,
};
use crate::model::agent_policy::{AgentPolicySlot, AgentPolicyTrailer};
use crate::model::events::{EventKind, ItemTrailer};
use crate::model::key_use::KeyUseTrailer;
use crate::model::usage::UsageTrailer;
use crate::model::{Item, validate};
use crate::store::Zone;
use crate::{Error, Id, IntegrityError, Result};

const SCHEMA: u16 = crate::format::ITEM_SCHEMA;

/// Display settings of a vault, sealed with the vault key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMeta {
    pub name: String,
    pub icon: String,
    pub color: String,
    pub travel_safe: bool,
    pub mcp_access: bool,
}

/// An unlocked vault.
pub struct Vault {
    pub id: Id,
    pub meta: VaultMeta,
    key: SymmetricKey,
    /// Where the vault's records live: `Zone::Private` for a personal
    /// vault, `Zone::Vault(id)` for a shared one (sharing plan 2).
    pub(crate) zone: Zone,
    /// Opened through a hardware-key gate (`crate::hwgate`, OP-17).
    pub(crate) gated: bool,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("id", &self.id)
            .field("key", &"**")
            .finish_non_exhaustive()
    }
}

/// A stored item: opaque blobs plus the cleartext id and version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord {
    pub item_id: Id,
    pub version: u64,
    pub wrapped_key: Vec<u8>,
    pub blob: Vec<u8>,
}

impl ItemRecord {
    /// Decode an item record body, which may come from a hostile store: the
    /// whole buffer, trailing bytes refused (`InvalidFormat("item record")`).
    /// Nothing is verified here: the manifest and `Vault::open_item` do.
    pub fn decode(bytes: &[u8]) -> Result<ItemRecord> {
        match postcard::take_from_bytes(bytes) {
            Ok((rec, [])) => Ok(rec),
            _ => Err(Error::InvalidFormat("item record")),
        }
    }
}

/// KEM context of a vault key envelope: `"vault:" || vault_id` (22 bytes).
pub(crate) fn kem_context(vault_id: Id) -> Vec<u8> {
    let mut c = b"vault:".to_vec();
    c.extend_from_slice(&vault_id.0);
    c
}

fn meta_aad(vault_id: Id) -> Aad {
    Aad {
        blob_id: vault_id,
        vault_id: Some(vault_id),
        schema: SCHEMA,
    }
}

fn item_aad(item_id: Id, vault_id: Id) -> Aad {
    Aad {
        blob_id: item_id,
        vault_id: Some(vault_id),
        schema: SCHEMA,
    }
}

/// Postcard of `(version, item)` in a buffer wiped on drop, sized up front so
/// no reallocation leaves copies of the plaintext behind. An item with
/// events gets them after, as an `ItemTrailer` (see `model::events`), an
/// item with usage gets an `ItemTrailer` (even empty) then a `UsageTrailer`
/// (see `model::usage`), an item with a key-use log gets both of those
/// (even empty) then a `KeyUseTrailer` (see `model::key_use`), and an item
/// with an agent policy gets all three (even empty) then an
/// `AgentPolicyTrailer` (see `model::agent_policy`), or the bytes of one this
/// build could not read, unchanged: an item without any of them is written
/// exactly as before events existed.
fn encode_item(version: u64, item: &Item) -> Result<Zeroizing<Vec<u8>>> {
    const BAD: Error = Error::InvalidFormat("item");
    let value = (version, item);
    let has_policy = !item.agent_policy.is_none();
    let has_key_uses = !item.key_uses.is_empty() || has_policy;
    let has_usage = !item.usage.is_empty() || !item.usage_forgotten.is_empty() || has_key_uses;
    let trailer = (!item.events.is_empty() || has_usage).then(|| ItemTrailer {
        events: item.events.clone(),
    });
    let usage = has_usage.then(|| item.usage_trailer());
    let key_uses = has_key_uses.then(|| item.key_use_trailer());
    let policy: Option<Zeroizing<Vec<u8>>> = match &item.agent_policy {
        AgentPolicySlot::None => None,
        AgentPolicySlot::Set(p) => Some(Zeroizing::new(
            postcard::to_allocvec(&AgentPolicyTrailer::V1(p.clone())).map_err(|_| BAD)?,
        )),
        AgentPolicySlot::Unreadable(bytes) => Some(Zeroizing::new(bytes.clone())),
    };
    let head = postcard::experimental::serialized_size(&value).map_err(|_| BAD)?;
    let mid = match &trailer {
        Some(t) => postcard::experimental::serialized_size(t).map_err(|_| BAD)?,
        None => 0,
    };
    let tail = match &usage {
        Some(u) => postcard::experimental::serialized_size(u).map_err(|_| BAD)?,
        None => 0,
    };
    let last = match &key_uses {
        Some(k) => postcard::experimental::serialized_size(k).map_err(|_| BAD)?,
        None => 0,
    };
    let extra = policy.as_ref().map_or(0, |p| p.len());
    let mut buf = Zeroizing::new(vec![0u8; head + mid + tail + last + extra]);
    let (first, rest) = buf.split_at_mut(head);
    let (second, rest) = rest.split_at_mut(mid);
    let (third, rest) = rest.split_at_mut(tail);
    let (fourth, fifth) = rest.split_at_mut(last);
    postcard::to_slice(&value, first).map_err(|_| BAD)?;
    if let Some(t) = &trailer {
        postcard::to_slice(t, second).map_err(|_| BAD)?;
    }
    if let Some(u) = &usage {
        postcard::to_slice(u, third).map_err(|_| BAD)?;
    }
    if let Some(k) = &key_uses {
        postcard::to_slice(k, fourth).map_err(|_| BAD)?;
    }
    if let Some(p) = &policy {
        fifth.copy_from_slice(p);
    }
    Ok(buf)
}

/// `(version, item)` then, when bytes remain, an `ItemTrailer`, a
/// `UsageTrailer`, a `KeyUseTrailer` and an `AgentPolicyTrailer`. The item itself is strict. The
/// trailers are history, fill memory and the key-use log only: one this
/// build cannot read (a variant added later, a further trailer, damage, more
/// than `MAX_EVENTS` events, `MAX_SITES` sites or tombstones, or
/// `MAX_KEY_USES` key uses)
/// leaves the item without it instead of locking it, and with it the whole
/// vault listing, out. An unreadable `ItemTrailer` hides the later ones too,
/// an unreadable `UsageTrailer` hides the key uses and an unreadable
/// `KeyUseTrailer` the agent policy: their end is unknown. Bytes past the key
/// uses that are no policy this build reads are kept as
/// `AgentPolicySlot::Unreadable` (agents refused, written back unchanged). The bytes stay inside the sealed blob, so nobody without
/// the item key can put anything there.
fn decode_item(plain: &[u8]) -> Result<(u64, Item)> {
    const BAD: Error = Error::InvalidFormat("item");
    let ((version, mut item), rest): ((u64, Item), &[u8]) =
        postcard::take_from_bytes(plain).map_err(|_| BAD)?;
    if !rest.is_empty()
        && let Ok((trailer, later)) = postcard::take_from_bytes::<ItemTrailer>(rest)
    {
        if (1..=crate::model::events::MAX_EVENTS).contains(&trailer.events.len()) {
            item.events = trailer.events;
        }
        if !later.is_empty()
            && let Ok((usage, beyond)) = postcard::take_from_bytes::<UsageTrailer>(later)
            && usage.sites.len() <= crate::model::usage::MAX_SITES
            && usage.forgotten.len() <= crate::model::usage::MAX_SITES
        {
            item.set_usage_trailer(usage);
            if !beyond.is_empty()
                && let Ok((keys, after)) = postcard::take_from_bytes::<KeyUseTrailer>(beyond)
            {
                if keys.entries.len() <= crate::model::key_use::MAX_KEY_USES {
                    item.set_key_use_trailer(keys);
                }
                if !after.is_empty() {
                    // Bytes past the key uses this build cannot read are a
                    // newer policy: kept, and agents refused on the item.
                    item.agent_policy = match postcard::take_from_bytes(after) {
                        Ok((AgentPolicyTrailer::V1(p), _)) => AgentPolicySlot::Set(p),
                        Err(_) => AgentPolicySlot::Unreadable(after.to_vec()),
                    };
                }
            }
        }
    }
    Ok((version, item))
}

impl Vault {
    /// Create a vault. Returns the vault, the key envelope for the account
    /// (KEM context `"vault:" || vault_id`) and the sealed meta blob.
    pub fn create(account: &Account, meta: VaultMeta) -> Result<(Vault, Vec<u8>, Vec<u8>)> {
        Self::create_with_id(account, Id::new(), meta)
    }

    /// `create` under an existing vault id: a fresh vault key for the vault
    /// `id` (key rotation, spec 7.1 step 3), enveloped for `account` and
    /// sealing `meta`.
    pub(crate) fn create_with_id(
        account: &Account,
        id: Id,
        meta: VaultMeta,
    ) -> Result<(Vault, Vec<u8>, Vec<u8>)> {
        Self::create_with_key(account, id, SymmetricKey::generate()?, meta)
    }

    /// `create_with_id` with the vault key `key` (a vault re-created under
    /// a new identity, whose key every device of that identity derives the
    /// same way: `crate::repo::replay`).
    pub(crate) fn create_with_key(
        account: &Account,
        id: Id,
        key: SymmetricKey,
        meta: VaultMeta,
    ) -> Result<(Vault, Vec<u8>, Vec<u8>)> {
        let envelope = wrap_key(&account.params.kem_pub, &key, &kem_context(id))?;
        let meta_blob = seal_meta(&key, id, &meta)?;
        Ok((
            Vault {
                id,
                meta,
                key,
                zone: Zone::Private,
                gated: false,
            },
            envelope,
            meta_blob,
        ))
    }

    /// A vault with a fresh key and no account, for unit tests of the
    /// modules that only seal under the vault key.
    #[cfg(test)]
    pub(crate) fn create_for_tests(meta: VaultMeta) -> Vault {
        Vault {
            id: Id::new(),
            meta,
            key: SymmetricKey::generate().unwrap(),
            zone: Zone::Private,
            gated: false,
        }
    }

    /// Whether this vault's key is `key`.
    pub(crate) fn has_key(&self, key: &SymmetricKey) -> bool {
        aws_lc_rs::constant_time::verify_slices_are_equal(self.key.expose(), key.expose()).is_ok()
    }

    /// Whether two vaults share one vault key.
    pub(crate) fn has_same_key(&self, other: &Vault) -> bool {
        self.has_key(&other.key)
    }

    /// Open a vault from its stored envelope and meta blob.
    pub fn open(account: &Account, id: Id, key_envelope: &[u8], meta_blob: &[u8]) -> Result<Vault> {
        Vault::open_with_kem(&account.keyset().kem, id, key_envelope, meta_blob)
    }

    /// `open` with the KEM secret `kem` (a retired one, to read what a left
    /// identity sealed: key rotation v2, spec 10.4).
    pub(crate) fn open_with_kem(
        kem: &HybridKemSecret,
        id: Id,
        key_envelope: &[u8],
        meta_blob: &[u8],
    ) -> Result<Vault> {
        let key = unwrap_key(kem, key_envelope, &kem_context(id))?;
        let plain = open(&key, BlobKind::VaultMeta, &meta_aad(id), meta_blob)?;
        let meta: VaultMeta = match postcard::take_from_bytes(&plain) {
            Ok((meta, [])) => meta,
            _ => return Err(Error::InvalidFormat("vault meta")),
        };
        Ok(Vault {
            id,
            meta,
            key,
            zone: Zone::Private,
            gated: false,
        })
    }

    /// A shared vault with a fresh key (generation 1 of `id`, sharing spec
    /// 6.2): the vault, its key (to wrap per member) and the sealed meta.
    pub fn new_shared(id: Id, meta: VaultMeta) -> Result<(Vault, SymmetricKey, Vec<u8>)> {
        let key = SymmetricKey::generate()?;
        let meta_blob = seal_meta(&key, id, &meta)?;
        Ok((
            Vault {
                id,
                meta,
                key: key.duplicate(),
                zone: Zone::Vault(id),
                gated: false,
            },
            key,
            meta_blob,
        ))
    }

    /// A shared vault from the key of its current generation (opened from
    /// the member's `MemberKey`) and its sealed meta.
    pub fn from_shared(id: Id, key: SymmetricKey, meta_blob: &[u8]) -> Result<Vault> {
        let plain = open(&key, BlobKind::VaultMeta, &meta_aad(id), meta_blob)?;
        let meta: VaultMeta = match postcard::take_from_bytes(&plain) {
            Ok((meta, [])) => meta,
            _ => return Err(Error::InvalidFormat("vault meta")),
        };
        Ok(Vault {
            id,
            meta,
            key,
            zone: Zone::Vault(id),
            gated: false,
        })
    }

    /// The zone the vault's records live in.
    /// A shared vault under an older key generation (a rebase reads its
    /// own writes back with it), carrying `meta` as it is.
    pub(crate) fn with_key(id: Id, key: SymmetricKey, meta: VaultMeta, zone: Zone) -> Vault {
        Vault {
            id,
            meta,
            key,
            zone,
            gated: false,
        }
    }

    pub fn zone(&self) -> Zone {
        self.zone
    }

    /// Whether the vault opens only through a hardware key (OP-17).
    pub fn is_gated(&self) -> bool {
        self.gated
    }

    /// The sealed meta blob of this vault under its key.
    /// The same vault with another meta (same key and zone).
    pub(crate) fn with_meta(&self, meta: VaultMeta) -> Result<Vault> {
        Ok(Vault {
            id: self.id,
            meta,
            key: self.key.duplicate(),
            zone: self.zone,
            gated: self.gated,
        })
    }

    pub fn seal_meta_blob(&self) -> Result<Vec<u8>> {
        seal_meta(&self.key, self.id, &self.meta)
    }

    /// The vault key. The manifest of the vault is sealed with it.
    pub(crate) fn key(&self) -> &SymmetricKey {
        &self.key
    }

    /// Validate and encrypt an item under a fresh random item key. The
    /// version is part of the sealed plaintext and checked again on open.
    pub fn seal_item(&self, item: &Item, version: u64) -> Result<ItemRecord> {
        validate(item)?;
        if item.vault_id != self.id {
            return Err(IntegrityError::WrongContext.into());
        }
        let item_key = SymmetricKey::generate()?;
        self.seal_with(&item_key, item, version)
    }

    /// Seal an item that was already stored (key rotation) under a fresh
    /// item key, without validating it again: an item written under older
    /// rules must not block the rotation. Its vault must be this one.
    pub(crate) fn reseal_item(&self, item: &Item, version: u64) -> Result<ItemRecord> {
        if item.vault_id != self.id {
            return Err(IntegrityError::WrongContext.into());
        }
        let item_key = SymmetricKey::generate()?;
        self.seal_with(&item_key, item, version)
    }

    fn seal_with(&self, item_key: &SymmetricKey, item: &Item, version: u64) -> Result<ItemRecord> {
        let aad = item_aad(item.id, self.id);
        let wrapped_key = seal(self.key(), BlobKind::ItemKey, &aad, item_key.expose())?;
        let plain = encode_item(version, item)?;
        let blob = seal(item_key, BlobKind::Item, &aad, &plain)?;
        Ok(ItemRecord {
            item_id: item.id,
            version,
            wrapped_key,
            blob,
        })
    }

    fn unwrap_item_key(&self, rec: &ItemRecord) -> Result<SymmetricKey> {
        let plain = open(
            self.key(),
            BlobKind::ItemKey,
            &item_aad(rec.item_id, self.id),
            &rec.wrapped_key,
        )?;
        if plain.len() != 32 {
            return Err(Error::InvalidFormat("item key length"));
        }
        // Straight into the key buffer: no [u8; 32] temporary.
        let mut key = SymmetricKey::zeroed();
        key.bytes_mut().copy_from_slice(&plain);
        Ok(key)
    }

    fn open_with(&self, item_key: &SymmetricKey, rec: &ItemRecord) -> Result<Item> {
        let plain = open(
            item_key,
            BlobKind::Item,
            &item_aad(rec.item_id, self.id),
            &rec.blob,
        )?;
        let (version, item) = decode_item(&plain)?;
        if version != rec.version || item.vault_id != self.id || item.id != rec.item_id {
            return Err(IntegrityError::WrongContext.into());
        }
        Ok(item)
    }

    /// The item key of `rec`, for tests that compare keys across moves.
    #[cfg(test)]
    pub(crate) fn item_key_for_tests(&self, rec: &ItemRecord) -> [u8; 32] {
        *self.unwrap_item_key(rec).unwrap().expose()
    }

    /// Decrypt an item. Refuses a record whose inner version, item id or
    /// vault id differ from the record and this vault.
    pub fn open_item(&self, rec: &ItemRecord) -> Result<Item> {
        let item_key = self.unwrap_item_key(rec)?;
        self.open_with(&item_key, rec)
    }

    /// Move an item to another vault. The item key is unchanged and is only
    /// re-wrapped under the target vault key. The item blob is re-sealed too,
    /// because `vault_id` is part of both the AAD and the plaintext.
    pub fn move_item(&self, to: &Vault, rec: &ItemRecord, new_version: u64) -> Result<ItemRecord> {
        let item_key = self.unwrap_item_key(rec)?;
        let mut item = self.open_with(&item_key, rec)?;
        item.vault_id = to.id;
        item.record(
            time::OffsetDateTime::now_utc(),
            // The source vault's name stays out: members of the target vault
            // read this item, and "Santé" or "Perso" is not theirs to see.
            EventKind::Moved {
                from: String::new(),
                to: to.meta.name.clone(),
            },
        );
        // Into a gated vault the item takes a fresh key: the old one may
        // sit in older copies of the source vault (OP-17, ruling R1).
        if to.gated {
            return to.seal_with(&SymmetricKey::generate()?, &item, new_version);
        }
        to.seal_with(&item_key, &item, new_version)
    }
}

fn seal_meta(key: &SymmetricKey, id: Id, meta: &VaultMeta) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(
        postcard::to_allocvec(meta).map_err(|_| Error::InvalidFormat("vault meta"))?,
    );
    seal(key, BlobKind::VaultMeta, &meta_aad(id), &plain)
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::account::NewAccount;
    use crate::crypto::{KdfParams, random_array};
    use crate::model::{FieldValue, ItemType, new_item};

    fn shared() -> &'static NewAccount {
        static N: OnceLock<NewAccount> = OnceLock::new();
        N.get_or_init(|| {
            let kdf = KdfParams {
                m_kib: 8192,
                t: 1,
                p: 1,
                salt: random_array().unwrap(),
            };
            Account::create_with_params("pw", kdf).unwrap()
        })
    }

    fn meta(name: &str) -> VaultMeta {
        VaultMeta {
            name: name.into(),
            icon: "key".into(),
            color: "blue".into(),
            travel_safe: true,
            mcp_access: false,
        }
    }

    fn vault(name: &str) -> (Vault, Vec<u8>, Vec<u8>) {
        Vault::create(&shared().account, meta(name)).unwrap()
    }

    fn login(v: &Vault) -> Item {
        let mut item = new_item(ItemType::Login, v.id, "Example");
        item.field_mut("username").unwrap().value = FieldValue::Text("alice".into());
        item
    }

    #[test]
    fn vault_create_open_roundtrip() {
        let (v, env, mb) = vault("Perso");
        let o = Vault::open(&shared().account, v.id, &env, &mb).unwrap();
        assert_eq!(o.id, v.id);
        assert_eq!(o.meta, v.meta);
        // The envelope is bound to the vault id.
        assert!(Vault::open(&shared().account, Id::new(), &env, &mb).is_err());
    }

    #[test]
    fn seal_open_item() {
        let (v, _, _) = vault("A");
        let item = login(&v);
        let rec = v.seal_item(&item, 1).unwrap();
        assert_eq!(rec.item_id, item.id);
        assert_eq!(rec.version, 1);
        assert_eq!(v.open_item(&rec).unwrap(), item);
        // A fresh item key per seal.
        let rec2 = v.seal_item(&item, 1).unwrap();
        assert_ne!(rec.wrapped_key, rec2.wrapped_key);
    }

    #[test]
    fn events_ride_in_a_trailer_and_old_records_still_open() {
        let (v, _, _) = vault("A");
        let mut item = login(&v);
        // Without events the plaintext is exactly the pre-events encoding.
        let plain = encode_item(3, &item).unwrap();
        assert_eq!(
            &plain[..],
            &postcard::to_allocvec(&(3u64, &item)).unwrap()[..]
        );
        assert_eq!(decode_item(&plain).unwrap(), (3, item.clone()));
        item.record(item.created_at, EventKind::Created);
        item.record(item.created_at, EventKind::Archived);
        let rec = v.seal_item(&item, 1).unwrap();
        let opened = v.open_item(&rec).unwrap();
        assert_eq!(opened.events, item.events);
        assert_eq!(opened, item);
        // A trailer this build cannot read (empty, an unknown event kind)
        // opens the item without its history; a later trailer after a
        // readable one is skipped.
        let mut bare = item.clone();
        bare.events.clear();
        let mut odd = postcard::to_allocvec(&(1u64, &item)).unwrap();
        odd.push(0);
        assert_eq!(decode_item(&odd).unwrap(), (1, bare.clone()));
        odd.pop();
        odd.extend([1, 0xff]);
        assert_eq!(decode_item(&odd).unwrap(), (1, bare));
        let mut later = encode_item(4, &item).unwrap().to_vec();
        later.extend([7, 7, 7]);
        assert_eq!(decode_item(&later).unwrap(), (4, item.clone()));
        // A damaged item itself is still refused.
        let whole = postcard::to_allocvec(&(1u64, &item)).unwrap();
        assert!(decode_item(&whole[..whole.len() / 2]).is_err());
    }

    fn with_usage(mut item: Item) -> Item {
        use crate::fill_plan::context::FieldRole;
        use crate::model::usage::{SiteUsage, StepKind, form_shape_hash};
        item.usage = vec![SiteUsage {
            site: "example.com".into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username, FieldRole::CurrentPassword]),
            intent: crate::fill_plan::intent::Intent::Login,
            step_seq: vec![StepKind::Fill, StepKind::Otp],
            count: 2,
            last_at: item.created_at,
        }];
        item
    }

    #[test]
    fn item_without_usage_encodes_as_before() {
        let (v, _, _) = vault("A");
        let mut item = login(&v);
        assert_eq!(
            &encode_item(3, &item).unwrap()[..],
            &postcard::to_allocvec(&(3u64, &item)).unwrap()[..]
        );
        item.record(item.created_at, EventKind::Created);
        let mut expected = postcard::to_allocvec(&(3u64, &item)).unwrap();
        expected.extend(
            postcard::to_allocvec(&ItemTrailer {
                events: item.events.clone(),
            })
            .unwrap(),
        );
        assert_eq!(&encode_item(3, &item).unwrap()[..], &expected[..]);
    }

    #[test]
    fn usage_roundtrips_without_events() {
        let (v, _, _) = vault("A");
        let item = with_usage(login(&v));
        let plain = encode_item(1, &item).unwrap();
        // An empty `ItemTrailer` holds the first place.
        let (_, rest): ((u64, Item), &[u8]) = postcard::take_from_bytes(&plain).unwrap();
        let (events, rest): (ItemTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert!(events.events.is_empty());
        let (usage, rest): (UsageTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert_eq!((usage.sites, rest), (item.usage.clone(), &[][..]));
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert_eq!(opened, item);
        assert!(opened.events.is_empty());
    }

    #[test]
    fn usage_tombstones_roundtrip_alone() {
        let (v, _, _) = vault("A");
        let mut item = login(&v);
        item.usage_forgotten = vec![("example.com".into(), item.created_at)];
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert_eq!(opened.usage_forgotten, item.usage_forgotten);
        assert_eq!(opened, item);
    }

    #[test]
    fn usage_roundtrips_with_events() {
        let (v, _, _) = vault("A");
        let mut item = with_usage(login(&v));
        item.usage_forgotten = vec![("old.example".into(), item.created_at)];
        item.record(item.created_at, EventKind::Created);
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert_eq!(opened.events, item.events);
        assert_eq!(opened.usage, item.usage);
        assert_eq!(opened, item);
    }

    #[test]
    fn unreadable_usage_trailer_opens_item_without_usage() {
        let (v, _, _) = vault("A");
        let mut item = login(&v);
        item.record(item.created_at, EventKind::Created);
        let mut head = encode_item(1, &item).unwrap().to_vec();
        // Damaged: one site whose name length runs past the end.
        let mut bad = head.clone();
        bad.extend([1, 0xff]);
        assert_eq!(decode_item(&bad).unwrap(), (1, item.clone()));
        // Too many sites for this build.
        let site = with_usage(item.clone()).usage.remove(0);
        let many = UsageTrailer {
            sites: vec![site; crate::model::usage::MAX_SITES + 1],
            forgotten: vec![],
        };
        let mut over = head.clone();
        over.extend(postcard::to_allocvec(&many).unwrap());
        assert_eq!(decode_item(&over).unwrap(), (1, item.clone()));
        // Too many tombstones too.
        let gone = UsageTrailer {
            sites: vec![],
            forgotten: vec![("a.com".into(), item.created_at); crate::model::usage::MAX_SITES + 1],
        };
        head.extend(postcard::to_allocvec(&gone).unwrap());
        assert_eq!(decode_item(&head).unwrap(), (1, item));
    }

    fn key_use(field: &str, count: u32, item: &Item) -> crate::model::KeyUse {
        use crate::model::{KeyUse, KeyUseAction, KeyUseChannel};
        KeyUse {
            channel: KeyUseChannel::Mcp,
            action: KeyUseAction::Revealed,
            device_id: Id([1; 16]),
            device_name: "Mac".into(),
            client: "Claude Code".into(),
            field: field.into(),
            first_at: item.created_at,
            last_at: item.created_at,
            count,
        }
    }

    fn with_key_uses(mut item: Item) -> Item {
        item.key_uses = crate::model::KeyUseTrailer {
            entries: vec![
                key_use("a", 1, &item),
                key_use("b", 2, &item),
                key_use("c", 3, &item),
            ],
            cleared_at: Some(item.created_at),
        };
        item
    }

    #[test]
    fn item_without_key_uses_encodes_as_before() {
        let (v, _, _) = vault("A");
        let mut item = with_usage(login(&v));
        item.record(item.created_at, EventKind::Created);
        let mut expected = postcard::to_allocvec(&(3u64, &item)).unwrap();
        expected.extend(
            postcard::to_allocvec(&ItemTrailer {
                events: item.events.clone(),
            })
            .unwrap(),
        );
        expected.extend(postcard::to_allocvec(&item.usage_trailer()).unwrap());
        assert_eq!(&encode_item(3, &item).unwrap()[..], &expected[..]);
    }

    #[test]
    fn key_uses_round_trip() {
        let (v, _, _) = vault("A");
        let mut item = with_key_uses(with_usage(login(&v)));
        item.record(item.created_at, EventKind::Created);
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert_eq!(opened.key_uses.entries.len(), 3);
        assert_eq!(opened.key_uses.cleared_at, Some(item.created_at));
        assert_eq!(opened, item);
    }

    #[test]
    fn key_uses_force_earlier_trailers() {
        let (v, _, _) = vault("A");
        let item = with_key_uses(login(&v));
        let plain = encode_item(1, &item).unwrap();
        let (_, rest): ((u64, Item), &[u8]) = postcard::take_from_bytes(&plain).unwrap();
        let (events, rest): (ItemTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert!(events.events.is_empty());
        let (usage, rest): (UsageTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert!(usage.sites.is_empty() && usage.forgotten.is_empty());
        let (keys, rest): (crate::model::KeyUseTrailer, &[u8]) =
            postcard::take_from_bytes(rest).unwrap();
        assert_eq!((keys, rest), (item.key_uses.clone(), &[][..]));
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert!(opened.events.is_empty());
        assert!(opened.usage.is_empty() && opened.usage_forgotten.is_empty());
        assert_eq!(opened, item);
    }

    #[test]
    fn unreadable_key_use_trailer_opens_item() {
        let (v, _, _) = vault("A");
        let mut item = with_usage(login(&v));
        item.record(item.created_at, EventKind::Created);
        let head = encode_item(1, &item).unwrap().to_vec();
        // Damaged: one entry whose device name runs past the end.
        let mut bad = head.clone();
        bad.extend([1, 0xff]);
        assert_eq!(decode_item(&bad).unwrap(), (1, item.clone()));
        // Plain garbage.
        let mut junk = head;
        junk.extend([0xff, 0xff, 0xff]);
        let (_, opened) = decode_item(&junk).unwrap();
        assert!(opened.key_uses.is_empty());
        assert_eq!(opened.events, item.events);
        assert_eq!(opened.usage, item.usage);
    }

    #[test]
    fn oversized_key_use_trailer_is_dropped() {
        let (v, _, _) = vault("A");
        let mut item = with_usage(login(&v));
        item.record(item.created_at, EventKind::Created);
        let mut over = encode_item(1, &item).unwrap().to_vec();
        let many = crate::model::KeyUseTrailer {
            entries: vec![key_use("a", 1, &item); crate::model::MAX_KEY_USES + 1],
            cleared_at: None,
        };
        over.extend(postcard::to_allocvec(&many).unwrap());
        assert_eq!(decode_item(&over).unwrap(), (1, item));
    }

    fn with_policy(mut item: Item) -> Item {
        use crate::model::{AgentPolicy, AgentPolicySlot, AgentTool};
        item.agent_policy = AgentPolicySlot::Set(AgentPolicy {
            every_use: true,
            tools: vec![AgentTool::RunWithSecrets],
            programs: vec!["stripe".into()],
            revoked_at: Some(item.created_at),
            updated_at: item.created_at,
            ..AgentPolicy::default()
        });
        item
    }

    #[test]
    fn agent_policy_round_trips_and_forces_earlier_trailers() {
        use crate::model::AgentPolicyTrailer;
        let (v, _, _) = vault("A");
        let item = with_policy(login(&v));
        let plain = encode_item(1, &item).unwrap();
        let (_, rest): ((u64, Item), &[u8]) = postcard::take_from_bytes(&plain).unwrap();
        let (_, rest): (ItemTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        let (_, rest): (UsageTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        let (keys, rest): (KeyUseTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert!(keys.is_empty());
        let (policy, rest): (AgentPolicyTrailer, &[u8]) = postcard::take_from_bytes(rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(
            policy,
            AgentPolicyTrailer::V1(item.agent_policy.policy().unwrap().clone())
        );
        let opened = v.open_item(&v.seal_item(&item, 1).unwrap()).unwrap();
        assert_eq!(opened, item);
        // With every other trailer too.
        let mut full = with_policy(with_key_uses(with_usage(login(&v))));
        full.record(full.created_at, EventKind::Created);
        let opened = v.open_item(&v.seal_item(&full, 2).unwrap()).unwrap();
        assert_eq!(opened, full);
    }

    #[test]
    fn item_without_agent_policy_encodes_as_before() {
        let (v, _, _) = vault("A");
        let item = with_key_uses(with_usage(login(&v)));
        let mut expected = postcard::to_allocvec(&(3u64, &item)).unwrap();
        expected.extend(postcard::to_allocvec(&ItemTrailer { events: vec![] }).unwrap());
        expected.extend(postcard::to_allocvec(&item.usage_trailer()).unwrap());
        expected.extend(postcard::to_allocvec(&item.key_use_trailer()).unwrap());
        assert_eq!(&encode_item(3, &item).unwrap()[..], &expected[..]);
        let bare = login(&v);
        assert_eq!(
            &encode_item(3, &bare).unwrap()[..],
            &postcard::to_allocvec(&(3u64, &bare)).unwrap()[..]
        );
    }

    #[test]
    fn unreadable_agent_policy_is_kept_and_written_back() {
        use crate::model::AgentPolicySlot;
        let (v, _, _) = vault("A");
        let item = with_usage(login(&v));
        let mut plain = encode_item(1, &with_key_uses(item.clone()))
            .unwrap()
            .to_vec();
        // A later variant (index 1) this build cannot read.
        let newer = [1u8, 4, 2, 0, 0, 9];
        plain.extend(newer);
        let (_, opened) = decode_item(&plain).unwrap();
        assert_eq!(
            opened.agent_policy,
            AgentPolicySlot::Unreadable(newer.to_vec())
        );
        assert_eq!(opened.key_uses.entries.len(), 3);
        // Saved again by this build: the bytes come back unchanged.
        let again = encode_item(1, &opened).unwrap();
        assert_eq!(&again[..], &plain[..]);
        // Damage after the key uses is unreadable too, never "no policy".
        let mut cut = encode_item(1, &with_policy(item.clone())).unwrap().to_vec();
        cut.truncate(cut.len() - 1);
        let (_, opened) = decode_item(&cut).unwrap();
        assert!(matches!(
            opened.agent_policy,
            AgentPolicySlot::Unreadable(_)
        ));
    }

    #[test]
    fn agent_policy_not_in_item_serde_json() {
        let (v, _, _) = vault("A");
        let item = with_policy(login(&v));
        let json = serde_json::to_string(&item).unwrap();
        assert!(!json.contains("stripe"));
        assert!(!json.contains("agent_policy"));
    }

    #[test]
    fn usage_not_in_item_serde_json() {
        let (v, _, _) = vault("A");
        let item = with_usage(login(&v));
        let json = serde_json::to_string(&item).unwrap();
        assert!(!json.contains("form_shape_hash"));
        assert!(!json.contains("example.com"));
    }

    #[test]
    fn move_records_only_the_target_vault_name() {
        let (a, _, _) = vault("Perso");
        let (b, _, _) = vault("Projet Atlas");
        let rec = a.seal_item(&login(&a), 1).unwrap();
        let moved = b.open_item(&a.move_item(&b, &rec, 1).unwrap()).unwrap();
        assert_eq!(
            moved.events.last().unwrap().kind,
            EventKind::Moved {
                from: String::new(),
                to: "Projet Atlas".into()
            }
        );
    }

    #[test]
    fn item_from_another_vault_is_refused() {
        let (a, _, _) = vault("A");
        let (b, _, _) = vault("B");
        let rec = a.seal_item(&login(&a), 1).unwrap();
        assert!(matches!(b.open_item(&rec), Err(Error::Integrity(_))));
        // An item that names another vault is not sealed either.
        assert!(matches!(
            b.seal_item(&login(&a), 1),
            Err(Error::Integrity(IntegrityError::WrongContext))
        ));
    }

    #[test]
    fn version_swap_is_refused() {
        let (v, _, _) = vault("A");
        let mut rec = v.seal_item(&login(&v), 1).unwrap();
        rec.version = 2;
        assert!(matches!(
            v.open_item(&rec),
            Err(Error::Integrity(IntegrityError::WrongContext))
        ));
    }

    #[test]
    fn swapped_item_id_is_refused() {
        let (v, _, _) = vault("A");
        let mut rec = v.seal_item(&login(&v), 1).unwrap();
        rec.item_id = Id::new();
        assert!(matches!(v.open_item(&rec), Err(Error::Integrity(_))));
    }

    #[test]
    fn move_item_keeps_content_and_changes_vault() {
        let (a, _, _) = vault("A");
        let (b, _, _) = vault("B");
        let item = login(&a);
        let rec = a.seal_item(&item, 1).unwrap();
        let moved = a.move_item(&b, &rec, 2).unwrap();
        assert_eq!(moved.version, 2);
        let out = b.open_item(&moved).unwrap();
        assert_eq!(out.vault_id, b.id);
        let mut expected = item;
        expected.vault_id = b.id;
        expected.events.clone_from(&out.events);
        assert_eq!(out, expected);
        assert!(a.open_item(&moved).is_err());
    }

    #[test]
    fn invalid_item_is_not_sealed() {
        let (v, _, _) = vault("A");
        let item = new_item(ItemType::CreditCard, v.id, "Visa");
        assert!(matches!(v.seal_item(&item, 1), Err(Error::Validation(_))));
    }

    #[test]
    fn unreadable_item_history_opens_but_trailing_meta_bytes_are_refused() {
        let (v, env, _) = vault("A");
        let item = login(&v);
        let rec = v.seal_item(&item, 1).unwrap();
        let item_key = v.unwrap_item_key(&rec).unwrap();
        let mut plain = encode_item(1, &item).unwrap().to_vec();
        plain.push(0);
        let bad = ItemRecord {
            blob: seal(&item_key, BlobKind::Item, &item_aad(item.id, v.id), &plain).unwrap(),
            ..rec
        };
        // Item history is best effort: the item opens, without events.
        assert_eq!(v.open_item(&bad).unwrap(), item);

        let mut meta = postcard::to_allocvec(&v.meta).unwrap();
        meta.push(0);
        let blob = seal(v.key(), BlobKind::VaultMeta, &meta_aad(v.id), &meta).unwrap();
        assert_eq!(
            Vault::open(&shared().account, v.id, &env, &blob).err(),
            Some(Error::InvalidFormat("vault meta"))
        );
    }

    #[test]
    fn debug_hides_the_key() {
        let (v, _, _) = vault("A");
        assert!(format!("{v:?}").contains("**"));
    }
}
