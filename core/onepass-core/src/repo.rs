//! Repository: ties the account, its vaults, items and manifests to a
//! record store, and verifies everything it reads back from it.
//!
//! Layout in the store:
//! - account params (`AccountParams`) and keyset (`Keyset`), id = account id;
//! - vault key envelope (`VaultKey`) and sealed meta (`VaultMeta`), id = vault id;
//! - signed manifest (`Manifest`), id = vault id, version = seq,
//!   data = `postcard(SignedManifest)`;
//! - item records (`Item`), id = a fresh blob id per written version,
//!   version = item version, data = `vault_id (16 bytes) || postcard(ItemRecord)`;
//! - signed device list (`DeviceList`), vault list (`VaultList`) and
//!   contact book (`ContactBook`), id = account id, version = seq (see
//!   `lists`, `devices`, `vaultlist`, `contact`).
//!
//! - restore epoch (`RestoreEpoch`), id = account id, version = epoch,
//!   data = `postcard(SignedRestoreEpoch)` (see `crate::epoch`).
//!
//! Item versions get their own blob ids so that writing a new version never
//! overwrites the one the current manifest lists. Writes go record first,
//! manifest second, cleanup last: nothing is deleted before the manifest
//! write succeeds. The manifest write is conditional on the stored manifest
//! still being the one loaded (`put_if_version` on the seq): two writers
//! racing on one vault, on different items or on the same one, cannot both
//! win; the loser gets `Error::Conflict`, deletes the record it just wrote
//! (only that one), and the winner's state stays readable. This holds in
//! the core alone, without the CLI lock.
//!
//! A crash before the manifest leaves an interrupted write, which loading
//! ignores: a record that opens under the vault key and carries exactly the
//! next version of a listed item, or version 1 of an item the manifest does
//! not list. Any other record that does not match the manifest is reported,
//! as `check_records` does, except the leftovers below.
//!
//! Beside the exact current record (same version and hash) of a listed
//! item, two leftovers are ignored: an older version (a crash after the
//! manifest but before the old record is deleted) and the same version with
//! another hash (a race loser stopped before deleting its record). Served
//! instead of the current record, both stay errors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::account::{Account, AccountParams, Auk, NewAccount, PinnedAccount, Rekeyed};
use crate::chain::ChainState;
use crate::device_keys::DeviceKeys;
use crate::devices::{
    DeviceEntry, DeviceKind, DeviceMode, Registration, check_mode, check_name, now, self_entry,
};
use crate::guarded_kit::{GuardAccess, GuardSecret};
use crate::lists::{ListBody, list_record};
use crate::vaultlist::VaultListEntry;
use zeroize::Zeroizing;

use crate::crypto::{Aad, BlobKind, KdfParams, SecretKey, seal};
use crate::epoch::{EpochReason, RestoreEpoch, SignedRestoreEpoch};
use crate::lineage::{
    GENESIS_FORMAT_MANAGED, GenesisBody, LINEAGE_FORMAT, LineageRecord, RosterEntry, identity_id,
    sign_genesis,
};
use crate::manifest::{
    Manifest, ManifestEntry, SeenManifest, SignedManifest, check_records, manifest_hash,
    record_hash, sign_manifest, verify_manifest,
};
use crate::model::Item;
use crate::model::events::EventKind;
use crate::model::key_use::{KeyUseAction, KeyUseChannel};
use crate::model::usage::{SiteUsage, associated_pick_host};
use crate::org::OrgId;
use crate::store::{Record, RecordKind, RecordStore, VaultEvent, account_record_id};
use crate::trust::{DeviceLineageState, LineageHead, TrustLevel, TrustState};
use crate::vault::{ItemRecord, Vault, VaultMeta};
use crate::{Error, Id, IntegrityError, Result};

/// The client a key use inside the app names (`record_app_use`).
const APP_CLIENT: &str = "OnePass";

mod agent_policy;
mod attachments;
mod autofill_history;
pub mod custom_icon;
pub mod duplicates;
pub mod family;
pub mod follow;
pub mod guard;
pub mod hwgate;
mod key_use;
pub mod kit;
mod local;
pub mod members;
pub mod migrate;
mod oversharing;
pub mod pairing;
pub mod privacy;
pub mod profile;
pub mod recovery;
pub mod rekey;
pub mod replay;
mod reseal;
pub mod rotate;
pub mod send;
pub mod share;
pub mod stolen;
pub mod transfer;
mod transport;
pub mod travel;

pub use follow::{LineageLock, PromptChoice, RotationPrompt};
pub use rotate::{RecoverRequest, RotateRequest, RotationOutcome, recover_rotate};

/// What a device keeps between sessions: the account pinned at first
/// unlock, the last manifest accepted for each vault, and the restore epoch
/// it last accepted (0 before any).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceState {
    pub pinned: Option<PinnedAccount>,
    pub last_seen: BTreeMap<Id, SeenManifest>,
    pub epoch: u64,
}

/// Header of the versioned `DeviceState` encoding, followed by the version.
const DEVICE_STATE_MAGIC: &[u8; 3] = b"ODS";

/// The version 1 layout (headerless postcard), still read and migrated.
///
/// Its first byte is the postcard tag of `pinned: Option<_>`, always 0 or 1,
/// never `b'O'` (0x4F): a version 1 encoding cannot be taken for the header.
#[derive(Deserialize)]
struct DeviceStateV1 {
    pinned: Option<PinnedAccount>,
    last_seen: BTreeMap<Id, SeenManifest>,
}

/// The version 2 body, borrowed for encoding.
#[derive(Serialize)]
struct DeviceStateV2Ref<'a> {
    pinned: &'a Option<PinnedAccount>,
    last_seen: &'a BTreeMap<Id, SeenManifest>,
    epoch: u64,
}

#[derive(Deserialize)]
struct DeviceStateV2 {
    pinned: Option<PinnedAccount>,
    last_seen: BTreeMap<Id, SeenManifest>,
    epoch: u64,
}

fn decode_whole<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    match postcard::take_from_bytes::<T>(bytes) {
        Ok((value, [])) => Ok(value),
        _ => Err(Error::InvalidFormat("device state")),
    }
}

impl DeviceState {
    /// Versioned encoding, for the device to persist between sessions:
    /// `b"ODS" || DEVICE_STATE_VERSION || postcard { pinned, last_seen, epoch }`.
    pub fn encode(&self) -> Vec<u8> {
        let body = DeviceStateV2Ref {
            pinned: &self.pinned,
            last_seen: &self.last_seen,
            epoch: self.epoch,
        };
        let mut out = DEVICE_STATE_MAGIC.to_vec();
        out.push(crate::format::DEVICE_STATE_VERSION);
        // Plain data (options, maps of ids and hashes): encoding cannot fail.
        postcard::to_extend(&body, out).expect("device state encodes")
    }

    /// Decode what `encode` wrote, or the headerless version 1 encoding
    /// (migrated with `epoch = 0`): the whole buffer, trailing bytes refused
    /// (`InvalidFormat("device state")`). A version newer than this build's
    /// is `InvalidFormat("device state from a newer version")`.
    pub fn decode(bytes: &[u8]) -> Result<DeviceState> {
        let Some(rest) = bytes.strip_prefix(DEVICE_STATE_MAGIC) else {
            let v1: DeviceStateV1 = decode_whole(bytes)?;
            return Ok(DeviceState {
                pinned: v1.pinned,
                last_seen: v1.last_seen,
                epoch: 0,
            });
        };
        match rest.split_first() {
            Some((&crate::format::DEVICE_STATE_VERSION, body)) => {
                let v2: DeviceStateV2 = decode_whole(body)?;
                Ok(DeviceState {
                    pinned: v2.pinned,
                    last_seen: v2.last_seen,
                    epoch: v2.epoch,
                })
            }
            Some((&v, _)) if v > crate::format::DEVICE_STATE_VERSION => {
                Err(Error::InvalidFormat("device state from a newer version"))
            }
            _ => Err(Error::InvalidFormat("device state")),
        }
    }
}

/// An unlocked account over a record store it does not trust.
pub struct Repository<S: RecordStore> {
    pub(crate) store: S,
    pub(crate) account: Account,
    pub(crate) device: DeviceState,
    /// Vaults whose `last_seen` entry was removed or replaced on purpose
    /// (Travel Mode parks them, a restore epoch replaces the map with its
    /// heads) since the device state was last persisted: a merging
    /// persist (`Repository<SyncStore>::persist_device_state`) must not take
    /// the stored entry back for them.
    pub(crate) dropped: BTreeSet<Id>,
    /// The accepted restore epoch was taken back on purpose (a pending
    /// epoch that could not ship was dropped) since the device state was
    /// last persisted: a merging persist keeps the in-memory epoch instead
    /// of the larger of it and the stored one.
    pub(crate) epoch_rewound: bool,
    /// The last restore epoch record verified, keyed by its version and
    /// data, so that a read does not verify the same signature again.
    epoch_cache: Mutex<Option<(u64, Vec<u8>, StoredEpoch)>>,
    /// The pinned chain state (`chain`): read from the store at unlock,
    /// persisted with the device state by a `SyncStore`.
    pub(crate) chain: ChainState,
    /// Vaults parked by the Travel Mode (`enter_travel`, `resume_travel`):
    /// absent on purpose, so `vaults()` does not expect them although the
    /// vault list does. In memory only.
    pub(crate) travel_parked: BTreeSet<Id>,
    /// Items parked by the Travel Mode in vaults that stay (spec
    /// 2026-11-02): vault id to item ids. Their records are absent on
    /// purpose; their manifest entries stay and every write keeps them. In
    /// memory only.
    pub(crate) travel_parked_items: BTreeMap<Id, BTreeSet<Id>>,
    /// The Travel Mode is on in this session (`enter_travel`,
    /// `resume_travel`), even when nothing is parked (guarded items only).
    pub(crate) travelling: bool,
    /// The lists seen in `chain` were set back on purpose since the state
    /// was last persisted (a list rebase renumbered them, or the owner took
    /// the server's lists): a merging persist keeps the in-memory ones
    /// instead of refusing a fork with the stored ones.
    pub(crate) lists_forced: bool,
    /// The id of the account records of the session's identity (spec
    /// 6.6): params, keyset, restore epoch and lists. The account id for
    /// generation 0, the identity id from generation 1 on.
    pub(crate) records_id: Id,
    /// A key rotation waits for the user's answer (spec 7.2, R10): the
    /// session reads, every write is `Error::ReadOnly`. Found at unlock or
    /// by `refresh_pending_rotation`.
    pub(crate) pending: Option<RotationPrompt>,
    /// What `pending` was computed from (`follow::lineage_mark`); `None`
    /// before the first look.
    pub(crate) lineage_mark: Option<[u8; 32]>,
    /// A valid lineage record revokes or drops this device (spec 8.1,
    /// Task 12), found with `pending`: nothing is written or pushed, and a
    /// quarantined device reads nothing either.
    pub(crate) lineage_lock: Option<LineageLock>,
    /// The contact book's alerts of this session (`contact_alerts`). In
    /// memory only.
    pub(crate) contact_alerts: Vec<crate::contact::ContactAlert>,
    /// Gate keys of the hardware-key vaults unlocked in this session
    /// (`hwgate`, OP-17). In memory only, never persisted.
    pub(crate) gate_keys: BTreeMap<Id, crate::hwgate::GateKey>,
    /// The choices of the browser profiles read last (`autofill_choices`).
    /// In memory only.
    pub(crate) choices: autofill_history::ChoicesCache,
}

/// A restore epoch record, verified, and the SHA-256 of its data.
#[derive(Clone)]
struct StoredEpoch {
    epoch: RestoreEpoch,
    hash: [u8; 32],
}

/// What a vault is loaded for (`Repository::served`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Use {
    Read,
    /// A write follows: the copy served must also be the visible one.
    Write,
    /// The owner keeps this device's copy (`KeepThisDevice`), even over a
    /// server manifest that forks from it.
    Keep,
}

/// A vault's verified copy rebuilt from the visible rows and the rows the
/// store kept (`RecordStore::kept_rows`).
pub(crate) struct LocalCopy {
    /// The manifest record.
    record: Record,
    loaded: Loaded,
    /// Listed records that only the kept rows still hold.
    restore: Vec<Record>,
    /// Visible item records of the vault the manifest does not list (each
    /// opens under the vault key).
    unlisted: Vec<Id>,
}

/// The verified content of a vault.
pub(crate) struct Loaded {
    pub(crate) manifest: Manifest,
    /// Records matching the manifest, sorted by item id, with their blob ids.
    pub(crate) records: Vec<(Id, ItemRecord)>,
    /// Records ignored on load, interrupted writes and stale leftovers:
    /// `(blob id, item id)`. Deleted when that item is written next.
    ignored: Vec<(Id, Id)>,
}

impl Loaded {
    pub(crate) fn listed(&self, item_id: Id) -> Option<&(Id, ItemRecord)> {
        self.records.iter().find(|(_, r)| r.item_id == item_id)
    }

    fn next_version(&self, item_id: Id) -> Result<u64> {
        match self.listed(item_id) {
            Some((_, r)) => r
                .version
                .checked_add(1)
                .ok_or(Error::InvalidFormat("item version")),
            None => Ok(1),
        }
    }

    fn ignored_of(&self, item_id: Id) -> impl Iterator<Item = Id> + '_ {
        self.ignored
            .iter()
            .filter(move |(_, i)| *i == item_id)
            .map(|(blob, _)| *blob)
    }

    /// The manifest entries without `item_id`.
    fn entries_without(&self, item_id: Id) -> Vec<ManifestEntry> {
        self.manifest
            .entries
            .iter()
            .filter(|e| e.item_id != item_id)
            .cloned()
            .collect()
    }
}

fn pin(account: &Account) -> PinnedAccount {
    PinnedAccount {
        account_id: account.params.account_id,
        identity_pub: account.params.identity_pub.clone(),
        kdf_floor: account.params.kdf.clone(),
    }
}

pub(crate) fn seen(m: &Manifest) -> SeenManifest {
    SeenManifest {
        seq: m.seq,
        hash: manifest_hash(m),
    }
}

fn entry(rec: &ItemRecord) -> ManifestEntry {
    ManifestEntry {
        item_id: rec.item_id,
        version: rec.version,
        record_hash: record_hash(rec),
    }
}

/// Split a stored item record into its vault id prefix and its
/// `ItemRecord` body (see the layout above). Shorter than the 16-byte
/// prefix is `InvalidFormat("item record")`. The body is not decoded.
pub fn split_item_record(data: &[u8]) -> Result<(Id, &[u8])> {
    let (prefix, body) = data
        .split_at_checked(16)
        .ok_or(Error::InvalidFormat("item record"))?;
    let mut id = [0u8; 16];
    id.copy_from_slice(prefix);
    Ok((Id(id), body))
}

/// The device's trust state, `None` on a store that keeps none (the store
/// errors of one that does are errors).
pub(crate) fn trust_of<S: RecordStore + ?Sized>(store: &S) -> Result<Option<TrustState>> {
    match store.trust_state() {
        Ok(t) => Ok(t),
        Err(_) if !store.persists_chain() => Ok(None),
        Err(e) => Err(e),
    }
}

/// The account's params and keyset records. With a trust state, those of
/// its identity (spec 6.6: under the account id for generation 0, the
/// identity id from generation 1 on; `NotFound` if either is missing).
/// Without one (a legacy device), the single generation 0 params record of
/// the store, the one whose id is the account id it names (`NotFound` if
/// there is none, `InvalidFormat("account params")` if there are several).
fn account_records<S: RecordStore>(store: &S) -> Result<(Record, Record)> {
    let params = match trust_of(store)? {
        Some(t) => {
            let id = account_record_id(
                t.account_id,
                (t.head.generation > 0).then_some(&t.identity_pub),
            );
            store
                .get(RecordKind::AccountParams, id)?
                .ok_or(Error::NotFound)?
        }
        None => {
            // Task 8, carried to Task 14: a legacy device that fetched a
            // rotation before it migrated holds the new identity's params
            // too (under its identity id); its own are generation 0's,
            // under the account id the record names.
            let mut found: Vec<Record> = store
                .list(RecordKind::AccountParams)?
                .into_iter()
                .filter(|r| AccountParams::decode(&r.data).is_ok_and(|p| p.account_id == r.id))
                .collect();
            match found.len() {
                0 => return Err(Error::NotFound),
                1 => found.remove(0),
                _ => return Err(Error::InvalidFormat("account params")),
            }
        }
    };
    let keyset = store
        .get(RecordKind::Keyset, params.id)?
        .ok_or(Error::NotFound)?;
    Ok((params, keyset))
}

/// A device state saved before a rotation committed (the session crashed
/// in between) still pins the identity the trust state retired: the trust
/// state is authoritative, so the pin moves to its identity (the KDF floor
/// is kept) and the restore epoch of the left identity is forgotten
/// (epochs are per identity, spec 10.2). The vaults the head rotation
/// record names start again from its `from_heads` (R12), as after the
/// rotation or the follow that moved the head. A pin of an identity the
/// trust state never held is left alone: the unlock refuses it. Returns
/// the vaults whose `last_seen` was replaced when the pin moved, `None`
/// when it did not.
fn reconcile_pin<S: RecordStore>(store: &S, device: &mut DeviceState) -> Result<Option<Vec<Id>>> {
    let Some(trust) = trust_of(store)? else {
        return Ok(None);
    };
    let Some(pin) = device.pinned.as_mut() else {
        return Ok(None);
    };
    if pin.account_id != trust.account_id
        || pin.identity_pub == trust.identity_pub
        || !trust
            .retired
            .iter()
            .any(|r| r.identity_pub == pin.identity_pub)
    {
        return Ok(None);
    }
    pin.identity_pub = trust.identity_pub.clone();
    device.epoch = 0;
    let mut replaced = Vec::new();
    if let Some(rec) = store.get(
        RecordKind::Lineage,
        crate::lineage::record_id_of(&trust.head.hash),
    )? && let Ok(r @ crate::lineage::LineageRecord::Rotation(_)) =
        crate::lineage::LineageRecord::decode(&rec.data)
        && r.hash() == trust.head.hash
        && let crate::lineage::LineageRecord::Rotation(s) = r
    {
        for (v, head) in s.body.from_heads {
            device.last_seen.insert(v, head);
            replaced.push(v);
        }
    }
    Ok(Some(replaced))
}

/// Manifests re-signed by epoch `e` start at seq `e * 2^32`, above every
/// seq written before it (fewer than 2^32 writes per vault and epoch): a
/// manifest from before the epoch can never pass for a later one, even
/// across a gap that `verify_manifest` cannot chain.
const EPOCH_SEQ_STRIDE: u64 = 1 << 32;

fn epoch_floor(epoch: u64) -> Result<u64> {
    epoch
        .checked_mul(EPOCH_SEQ_STRIDE)
        .ok_or(Error::InvalidFormat("restore epoch"))
}

/// The epoch rules against the epoch this device accepted
/// (`device_epoch`, 0 for none): whether `stored` is newer and must be
/// applied. No record while the device accepted one, or an older one, is
/// `EpochRollback`.
fn newer_epoch(device_epoch: u64, stored: Option<&RestoreEpoch>) -> Result<bool> {
    match stored {
        None if device_epoch == 0 => Ok(false),
        None => Err(IntegrityError::EpochRollback.into()),
        Some(e) if e.epoch > device_epoch => Ok(true),
        Some(e) if e.epoch == device_epoch => Ok(false),
        Some(_) => Err(IntegrityError::EpochRollback.into()),
    }
}

/// The genesis of a new account (spec 6.2) for `writes`, and the trust
/// state of its creator: this device (`entry`, keys `keys`), alone in the
/// roster, `Verified`, `Current`.
fn genesis_trust(
    account: &Account,
    keys: &DeviceKeys,
    entry: &DeviceEntry,
    org: Option<OrgId>,
    writes: &mut Vec<(Record, Option<u64>)>,
) -> Result<TrustState> {
    let me = keys.public(entry.device_id)?;
    let creator = RosterEntry {
        device_id: me.device_id,
        sign_pub: me.sign_pub.clone(),
        kem_pub: me.kem_pub.clone(),
        name: entry.name.clone(),
        kind: entry.kind,
        mode: entry.mode,
        introduced_by: None,
    };
    // A personal account's genesis stays format 1 without org, byte for
    // byte; a managed account's is format 2 and names its organisation.
    let body = GenesisBody {
        format: if org.is_some() {
            GENESIS_FORMAT_MANAGED
        } else {
            LINEAGE_FORMAT
        },
        account_id: account.params.account_id,
        identity_pub: account.params.identity_pub.clone(),
        creator: creator.clone(),
        created_at: entry.added_at,
        org: org.map(|o| o.0),
    };
    let genesis = LineageRecord::Genesis(sign_genesis(body, keys, &account.keyset().identity)?);
    let head = LineageHead {
        generation: 0,
        hash: genesis.hash(),
    };
    writes.push((
        Record {
            id: genesis.record_id(),
            kind: RecordKind::Lineage,
            version: 0,
            data: genesis.encode(),
        },
        None,
    ));
    let mut trust = TrustState::new(
        account.params.account_id,
        me,
        head,
        account.params.identity_pub.clone(),
        vec![creator],
        DeviceLineageState::Current,
    );
    trust.levels.insert(entry.device_id, TrustLevel::Verified);
    trust.migration_listed.insert(entry.device_id);
    Ok(trust)
}

/// What a managed account (OnePass Business) is created with: its
/// organisation, written in the genesis (format 2), and the account id the
/// inviter chose and the org roster lists (plan B, D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagedGenesis {
    pub org_id: OrgId,
    pub account_id: Id,
}

fn personal() -> VaultMeta {
    VaultMeta {
        name: "Personnel".into(),
        icon: "person".into(),
        color: "blue".into(),
        travel_safe: false,
        mcp_access: false,
    }
}

impl<S: RecordStore> Repository<S> {
    /// Create an account in an empty store, in one write
    /// (`RecordStore::put_all_if_version_with_chain`, with the chain state
    /// where the store keeps one): params, keyset, the device list with this
    /// device (named `devices::DEFAULT_DEVICE_NAME` until
    /// `register_this_device`; empty on a store that does not persist the
    /// chain state, see `devices`), the vault list, and the "Personnel"
    /// vault.
    /// The device pins the new account.
    ///
    /// Pre-v2 constructor (key rotation v2, Task 18): no device keys, no
    /// genesis, so the device is a legacy one that must `migrate_to_v2` at
    /// its first unlock. New accounts use `create_account_v2`; the CLI
    /// does. This stays `pub` on purpose, for the callers that cannot make
    /// device keys: `onepass-native-host` (its `MemoryStore` keeps no chain
    /// state, so `create_account_v2` refuses there), the pre-v2 FFI entry
    /// points the shipped Swift app still calls until its own plan, and the
    /// integration tests of this crate.
    pub fn create_account(
        store: S,
        password: &str,
        kdf: KdfParams,
    ) -> Result<(Repository<S>, SecretKey)> {
        Self::create_with(store, password, kdf, None, None)
    }

    /// Key rotation v2 (spec 6.2, 15 step 6): `create_account`, and in the
    /// same write the genesis of the account (`LineageRecord::Genesis`,
    /// signed by `device_keys` and the new identity, this device its
    /// creator with `name`, `kind` and `mode`, which also go in the device
    /// list) and this device's first trust state: head the genesis, roster
    /// this device alone, `Verified`, `Current`. Needs a store that keeps
    /// the chain state (`InvalidFormat`, as `register_this_device`); the
    /// name and mode are checked as there (`Validation`).
    pub fn create_account_v2(
        store: S,
        password: &str,
        kdf: KdfParams,
        device_keys: &DeviceKeys,
        name: &str,
        kind: DeviceKind,
        mode: DeviceMode,
    ) -> Result<(Repository<S>, SecretKey)> {
        Self::create_account_v2_with_org(store, password, kdf, device_keys, name, kind, mode, None)
    }

    /// `create_account_v2` when `org` is `None` (the same bytes, a format 1
    /// genesis); otherwise a managed account (OnePass Business): its
    /// account id is `org.account_id`, the one the org roster invited, and
    /// its genesis is format 2 naming `org.org_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_account_v2_with_org(
        store: S,
        password: &str,
        kdf: KdfParams,
        device_keys: &DeviceKeys,
        name: &str,
        kind: DeviceKind,
        mode: DeviceMode,
        org: Option<ManagedGenesis>,
    ) -> Result<(Repository<S>, SecretKey)> {
        check_name(name)?;
        check_mode(mode)?;
        if !store.persists_chain() {
            return Err(Error::InvalidFormat(
                "device registration needs a sync store",
            ));
        }
        let me = Registration { name, kind, mode };
        Self::create_with(store, password, kdf, Some((device_keys, &me)), org)
    }

    fn create_with(
        store: S,
        password: &str,
        kdf: KdfParams,
        v2: Option<(&DeviceKeys, &Registration<'_>)>,
        managed: Option<ManagedGenesis>,
    ) -> Result<(Repository<S>, SecretKey)> {
        // A managed account's genesis is written only with a device
        // (format 2 needs `v2`): never take the managed id without it.
        if managed.is_some() && v2.is_none() {
            return Err(Error::Validation(crate::ValidationError {
                field: "managed".into(),
                reason: "a managed account needs a device registration",
            }));
        }
        if !store.list(RecordKind::AccountParams)?.is_empty() {
            return Err(Error::InvalidFormat("store already holds an account"));
        }
        let NewAccount {
            account,
            secret_key,
            params_record,
            keyset_record,
        } = match managed {
            Some(m) => Account::create_with_params_and_id(password, kdf, m.account_id)?,
            None => Account::create_with_params(password, kdf)?,
        };
        let id = account.params.account_id;
        // Only a store that keeps the chain state can hold this device's id
        // (see `devices`): elsewhere the device list starts empty.
        let device_id = store.persists_chain().then(Id::new);
        let at = now();
        let (vault, envelope, meta_blob) = Vault::create(&account, personal())?;
        let device = DeviceState {
            pinned: Some(pin(&account)),
            last_seen: BTreeMap::new(),
            epoch: 0,
        };
        let chain = ChainState {
            params_epoch: account.params.epoch,
            device_id,
            ..ChainState::default()
        };
        let mut repo = Repository {
            store,
            account,
            device,
            dropped: BTreeSet::new(),
            epoch_rewound: false,
            epoch_cache: Mutex::new(None),
            chain,
            travel_parked: BTreeSet::new(),
            travel_parked_items: BTreeMap::new(),
            travelling: false,
            lists_forced: false,
            records_id: id,
            pending: None,
            lineage_mark: None,
            lineage_lock: None,
            contact_alerts: Vec::new(),
            gate_keys: BTreeMap::new(),
            choices: Default::default(),
        };
        let (manifest, seen) = repo.manifest_record(&vault, None, vec![])?;
        let me = device_id.map(|d| self_entry(d, v2.map(|(_, r)| r), at));
        let devices = ListBody::next(None, id, me.iter().cloned().collect())?;
        let vaults = ListBody::next(
            None,
            id,
            vec![VaultListEntry {
                vault_id: vault.id,
                created_at: at,
                deleted_at: None,
            }],
        )?;
        repo.chain.device_list = Some(devices.seen());
        repo.chain.vault_list = Some(vaults.seen());
        let record = |kind, id, data| Record {
            id,
            kind,
            version: 1,
            data,
        };
        let writes = vec![
            record(RecordKind::AccountParams, id, params_record),
            record(RecordKind::Keyset, id, keyset_record),
            list_record::<DeviceEntry>(&repo.account, id, devices)?,
            list_record::<VaultListEntry>(&repo.account, id, vaults)?,
            manifest,
            record(RecordKind::VaultMeta, vault.id, meta_blob),
            record(RecordKind::VaultKey, vault.id, envelope),
        ];
        let mut writes: Vec<(Record, Option<u64>)> =
            writes.into_iter().map(|r| (r, None)).collect();
        match (v2, &me) {
            (Some((keys, _)), Some(entry)) => {
                let org = managed.map(|m| m.org_id);
                let trust = genesis_trust(&repo.account, keys, entry, org, &mut writes)?;
                repo.store
                    .put_first_trust(writes, Some(repo.chain.clone()), &trust)?;
            }
            _ => repo
                .store
                .put_all_if_version_with_chain(writes, &repo.chain)?,
        }
        repo.device.last_seen.insert(vault.id, seen);
        Ok((repo, secret_key))
    }

    /// Unlock the single account of the store (`NotFound` if there is none,
    /// `InvalidFormat("account params")` if there are several). On a device
    /// that pinned nothing yet, the account is pinned now (trust on first
    /// use); otherwise `Account::unlock` checks it against the pin, and the
    /// pinned KDF floor is raised to the parameters just accepted.
    ///
    /// The params epoch is checked against the store's chain state
    /// (`RecordStore::chain_state`): an older epoch is
    /// `IntegrityError::ParamsRollback`, before any derivation. The epoch
    /// accepted is pinned (it only goes up).
    pub fn unlock(
        store: S,
        password: &str,
        secret_key: &SecretKey,
        device: DeviceState,
    ) -> Result<Repository<S>> {
        Ok(Self::unlock_exporting_auk(store, password, secret_key, device)?.0)
    }

    /// Like `unlock`, and also hand back the Account Unlock Key.
    pub fn unlock_exporting_auk(
        store: S,
        password: &str,
        secret_key: &SecretKey,
        device: DeviceState,
    ) -> Result<(Repository<S>, Auk)> {
        let (repo, auk, _) =
            Self::unlock_guarded(store, password, secret_key, device, GuardAccess::None)?;
        Ok((repo, auk))
    }

    /// `unlock_exporting_auk` on an account that may be guarded (Guarded
    /// Kit): `G` from `guard` (kept by the device, or from the realms), and
    /// handed back for the device to keep. See `Account::unlock_guarded_at`.
    pub fn unlock_guarded(
        store: S,
        password: &str,
        secret_key: &SecretKey,
        mut device: DeviceState,
        guard: GuardAccess<'_>,
    ) -> Result<(Repository<S>, Auk, Option<GuardSecret>)> {
        let (params, keyset) = account_records(&store)?;
        let chain = store.chain_state()?;
        let moved = reconcile_pin(&store, &mut device)?;
        let (account, auk, g) = Account::unlock_guarded_at(
            password,
            secret_key,
            &params.data,
            &keyset.data,
            device.pinned.as_ref(),
            chain.params_epoch,
            guard,
        )?;
        Ok((
            Self::finish_unlock(store, account, &params, device, chain, moved)?,
            auk,
            g,
        ))
    }

    /// Like `unlock`, from an Account Unlock Key kept from an earlier one.
    pub fn unlock_with_auk(store: S, auk: &Auk, mut device: DeviceState) -> Result<Repository<S>> {
        let (params, keyset) = account_records(&store)?;
        let chain = store.chain_state()?;
        let moved = reconcile_pin(&store, &mut device)?;
        let account = Account::unlock_with_auk_at(
            auk,
            &params.data,
            &keyset.data,
            device.pinned.as_ref(),
            chain.params_epoch,
        )?;
        Self::finish_unlock(store, account, &params, device, chain, moved)
    }

    fn finish_unlock(
        store: S,
        account: Account,
        params: &Record,
        mut device: DeviceState,
        mut chain: ChainState,
        pin_moved: Option<Vec<Id>>,
    ) -> Result<Repository<S>> {
        // Spec 6.6: the account id (generation 0) or the identity id of the
        // records' own identity.
        if params.id != account.params.account_id
            && params.id != identity_id(&account.params.identity_pub)
        {
            return Err(IntegrityError::WrongContext.into());
        }
        match &mut device.pinned {
            None => device.pinned = Some(pin(&account)),
            Some(p) => p.raise_floor(&account.params.kdf),
        }
        chain.accept_params_epoch(account.params.epoch);
        let mut repo = Repository {
            store,
            account,
            device,
            // A pin moved to the trust state's identity replaced the
            // `last_seen` of the vaults the rotation names and dropped the
            // left identity's epoch: the next persist keeps both.
            dropped: pin_moved.iter().flatten().copied().collect(),
            epoch_rewound: pin_moved.is_some(),
            epoch_cache: Mutex::new(None),
            chain,
            travel_parked: BTreeSet::new(),
            travel_parked_items: BTreeMap::new(),
            travelling: false,
            lists_forced: false,
            records_id: params.id,
            pending: None,
            lineage_mark: None,
            lineage_lock: None,
            contact_alerts: Vec::new(),
            gate_keys: BTreeMap::new(),
            choices: Default::default(),
        };
        // K9: an unlock never follows a rotation; it reports a pending one,
        // and the session is read-only until the user answers.
        repo.refresh_pending_rotation()?;
        // Spec 8.1, 8.4: a quarantined device stays locked (its answer is
        // `follow::quarantine_resolve`); an orphaned one opens, read-only.
        repo.readable()?;
        // Spec 10.4: own writes of an identity left wait for a replay under
        // the keys followed; each unlock tries again (best effort: the
        // session opens whatever it finds).
        let _ = repo.replay_own_writes();
        Ok(repo)
    }

    /// Change the master password (spec 2b, 3.3). The current password and
    /// the Secret Key are checked by opening the stored params and keyset
    /// with every unlock check (pin, pinned epoch, floors): a wrong one is
    /// `Error::WrongPassword` and nothing is written. Then the same keys get
    /// v2 params at the stored epoch plus one (fresh salt, costs at least the
    /// current ones and the floor) and a keyset resealed at that epoch under
    /// the new Account Unlock Key, which is returned (to enroll biometrics
    /// again).
    ///
    /// The keyset and the params are written together
    /// (`RecordStore::put_all_if_version`, one transaction in a persistent
    /// store), each conditional on the version just read: a lost race is
    /// `Error::Conflict`, and on any error the previous pair stays as it
    /// was. Then the new epoch is pinned and the session goes on with the
    /// new params (same keys: vault keys, manifests and pending writes of
    /// other devices stay valid). With a `SyncStore` the chain state is
    /// saved by the next `persist_device_state`, which the caller runs right
    /// after.
    pub fn change_password(
        &mut self,
        current: &str,
        secret_key: &SecretKey,
        new: &str,
    ) -> Result<Auk> {
        self.writable()?;
        // The records of the session's identity (spec 7.3).
        let params = self
            .store
            .get(RecordKind::AccountParams, self.records_id)?
            .ok_or(Error::NotFound)?;
        let keyset = self
            .store
            .get(RecordKind::Keyset, self.records_id)?
            .ok_or(Error::NotFound)?;
        let (stored, _) = Account::unlock_exporting_auk_at(
            current,
            secret_key,
            &params.data,
            &keyset.data,
            self.device.pinned.as_ref(),
            self.chain.params_epoch,
        )?;
        let rekeyed = stored.rekey(secret_key, new)?;
        self.commit_rekeyed(&params, &keyset, rekeyed)
    }

    /// Write the params and keyset of `rekeyed` over `params` and `keyset`
    /// (the records just read and opened) in one conditional write, then go
    /// on with the new account and pin its epoch. Returns the new Account
    /// Unlock Key.
    pub(crate) fn commit_rekeyed(
        &mut self,
        params: &Record,
        keyset: &Record,
        rekeyed: Rekeyed,
    ) -> Result<Auk> {
        let Rekeyed {
            account,
            auk,
            params_record,
            keyset_record,
        } = rekeyed;
        let id = params.id;
        let next = |r: &Record| r.version.checked_add(1).ok_or(Error::Conflict);
        // Both records in one atomic write: a conflict, a store failure or
        // a crash leaves the previous pair as it was.
        self.store.put_all_if_version(vec![
            (
                Record {
                    id,
                    kind: RecordKind::Keyset,
                    version: next(keyset)?,
                    data: keyset_record,
                },
                Some(keyset.version),
            ),
            (
                Record {
                    id,
                    kind: RecordKind::AccountParams,
                    version: next(params)?,
                    data: params_record,
                },
                Some(params.version),
            ),
        ])?;
        if let Some(p) = &mut self.device.pinned {
            p.raise_floor(&account.params.kdf);
        }
        self.chain.accept_params_epoch(account.params.epoch);
        self.account = account;
        Ok(auk)
    }

    /// The pinned chain state, to persist with the device state.
    pub fn chain(&self) -> &ChainState {
        &self.chain
    }

    /// The underlying record store, for the sync layer.
    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// The state to persist on the device after each session.
    pub fn device_state(&self) -> &DeviceState {
        &self.device
    }

    /// The unlocked account keys, to sign and wrap backups.
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// The organisation of this account's genesis (OnePass Business), read
    /// from the stored lineage: the genesis at the root of this device's
    /// trusted head. `None` for a personal account and for a pre-v2 one
    /// (no trust state); `NotFound` when a record of the chain is missing.
    pub fn genesis_org(&self) -> Result<Option<OrgId>> {
        let Some(trust) = self.store.trust_state()? else {
            return Ok(None);
        };
        let account_id = self.account.params.account_id;
        let records: Vec<LineageRecord> = self
            .store
            .list(RecordKind::Lineage)?
            .iter()
            .filter_map(|r| LineageRecord::decode(&r.data).ok())
            .filter(|l| l.account_id() == account_id)
            .collect();
        migrate::root_of(&records, trust.head.hash)
            .map(|(g, _)| g.body.org())
            .ok_or(Error::NotFound)
    }

    /// Every vault of the account, sorted by id. A vault is returned only
    /// when its key envelope opens, its meta opens under that key, and its
    /// signed manifest verifies under the account signing key and opens
    /// with that key: the envelope itself is not authenticated (anyone can
    /// wrap a key to the account's public KEM key), the manifest signature
    /// is what authenticates the vault key. History against the last
    /// manifest seen is checked by `items` and the writes, not here.
    ///
    /// Errors: a key envelope without its meta record is
    /// `InvalidFormat("vault meta")`; a vault without a manifest is
    /// `ManifestMissingItem`; a vault this device already read
    /// (`DeviceState::last_seen`) whose key record is gone is
    /// `VaultMissing`.
    ///
    /// The signed vault list (`vaultlist`), when there is one, is verified
    /// against the one last accepted (`VaultListRollback`), and every live
    /// vault it lists must be present, even one this device never read
    /// (`VaultMissing`). A vault it marks deleted is neither expected nor
    /// returned. A valid vault it does not list is returned (adopted into
    /// the list later). No list yet (an account from before the list) means
    /// no list check. A vault parked by the Travel Mode (`enter_travel`, or
    /// `resume_travel` in a later session) is not expected either: a
    /// session that forgets `resume_travel` gets `VaultMissing`.
    ///
    /// The restore epoch is checked first (`sync_epoch`), without being
    /// applied (this takes `&self`): a newer epoch's heads stand for the
    /// vaults already read; its errors come before any vault's. A head of a
    /// vault the vault list marks deleted is not expected either: the
    /// deletion wins over an epoch that still named the vault (issued
    /// before it reached the issuing device).
    ///
    /// A quarantined device reads nothing: `Validation("device")` (key
    /// rotation v2, spec 8.4); `items` too.
    pub fn vaults(&self) -> Result<Vec<Vault>> {
        let mut out = self.personal_vaults()?;
        out.extend(self.open_shared_vaults()?);
        Ok(out)
    }

    /// The account's own vaults (`vaults` without the shared ones), with
    /// the epoch and `VaultMissing` checks.
    pub fn personal_vaults(&self) -> Result<Vec<Vault>> {
        self.readable()?;
        let stored = self.stored_epoch()?;
        let newer = self.epoch_rule(stored.as_ref())?;
        let known = match &stored {
            Some(s) if newer => &s.epoch.heads,
            _ => &self.device.last_seen,
        };
        let list = self.read_list::<VaultListEntry>()?;
        let entries: &[VaultListEntry] = list.as_ref().map_or(&[], |l| &l.body.entries);
        let out = self.open_listed_vaults(entries)?;
        let locked_gates = self.locked_gates()?;
        let expected = known.keys().copied().chain(
            entries
                .iter()
                .filter(|e| e.deleted_at.is_none())
                .map(|e| e.vault_id),
        );
        for id in expected {
            let parked = self.travel_parked.contains(&id) || locked_gates.contains(&id);
            if !listed_deleted(entries, id) && !parked && !out.iter().any(|v| v.id == id) {
                return Err(IntegrityError::VaultMissing.into());
            }
        }
        Ok(out)
    }

    /// Every vault whose key, meta and manifest open (see `vaults`), sorted
    /// by id, without the epoch and `VaultMissing` checks. The vault list is
    /// still verified, and the vaults it marks deleted are left out.
    pub(crate) fn open_vaults(&self) -> Result<Vec<Vault>> {
        let list = self.read_list::<VaultListEntry>()?;
        self.open_listed_vaults(list.as_ref().map_or(&[], |l| &l.body.entries))
    }

    /// `open_vaults` over the vault list `entries`, already verified.
    fn open_listed_vaults(&self, entries: &[VaultListEntry]) -> Result<Vec<Vault>> {
        let mut out = Vec::new();
        for key in self.store.list(RecordKind::VaultKey)? {
            if listed_deleted(entries, key.id) {
                continue;
            }
            let meta = self
                .store
                .get(RecordKind::VaultMeta, key.id)?
                .ok_or(Error::InvalidFormat("vault meta"))?;
            // OP-17: a gated vault opens only with its gate key in memory;
            // without it the vault is left out, like a parked one.
            let gated = crate::hwgate::is_gated(&key.data);
            let inner;
            let envelope: &[u8] = if gated {
                match self.gated_inner(key.id, &key.data)? {
                    Some(e) => {
                        inner = e;
                        &inner
                    }
                    None => continue,
                }
            } else {
                &key.data
            };
            let opened = Vault::open(&self.account, key.id, envelope, &meta.data).map(|mut v| {
                v.gated = gated;
                v
            });
            let vault = match opened {
                Ok(vault) => match self.read_manifest(&vault, None) {
                    Ok(_) => vault,
                    Err(Error::Integrity(e)) => {
                        self.retained_vault(key.id)?.ok_or(Error::Integrity(e))?
                    }
                    Err(e) => return Err(e),
                },
                // Key rotation v2 (spec 9): a vault a known rotation
                // re-sealed under keys this device has not followed yet is
                // read from its own copy (`RecordStore::retained_rows`).
                Err(Error::Integrity(e)) => match self.retained_vault(key.id)? {
                    Some(v) => v,
                    // Review I1 (R21): from generation 1 on, a vault key of
                    // a foreign generation that the verified vault list does
                    // not list live (a vault created under the identity
                    // left, after `from_heads`) is not this identity's
                    // vault: left alone, not opened. Its re-creation under
                    // the new identity is Task 11.
                    None if self.records_id != self.account.params.account_id
                        && !entries
                            .iter()
                            .any(|l| l.vault_id == key.id && l.deleted_at.is_none()) =>
                    {
                        continue;
                    }
                    None => return Err(Error::Integrity(e)),
                },
                Err(e) => return Err(e),
            };
            out.push(vault);
        }
        out.sort_by_key(|v| v.id);
        Ok(out)
    }

    /// The epoch this device accepted last, `None` before any.
    pub fn restore_epoch(&self) -> Option<u64> {
        (self.device.epoch > 0).then_some(self.device.epoch)
    }

    /// The account's restore epoch record, decoded and verified under the
    /// pinned account's signing key, or `None` if there is none. A record
    /// whose version is not its epoch is `EpochRollback`. The verification
    /// of the same record (version and data) is cached.
    fn stored_epoch(&self) -> Result<Option<StoredEpoch>> {
        let id = self.account.params.account_id;
        // Epochs are per identity (spec 10.2): only the record of the
        // session's identity counts.
        let Some(rec) = self.store.get(RecordKind::RestoreEpoch, self.records_id)? else {
            return Ok(None);
        };
        let mut cache = self
            .epoch_cache
            .lock()
            .map_err(|_| Error::Store("epoch cache".into()))?;
        if let Some((version, data, stored)) = cache.as_ref()
            && *version == rec.version
            && *data == rec.data
        {
            return Ok(Some(stored.clone()));
        }
        let signed = SignedRestoreEpoch::decode(&rec.data)?;
        let epoch = signed.verify(id, &self.account.params.signing_pub)?;
        if rec.version != epoch.epoch {
            return Err(IntegrityError::EpochRollback.into());
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest(&SHA256, &rec.data).as_ref());
        let stored = StoredEpoch {
            epoch: signed.epoch,
            hash,
        };
        *cache = Some((rec.version, rec.data, stored.clone()));
        Ok(Some(stored))
    }

    /// `newer_epoch`, plus the fork check: a record with the very epoch
    /// this device accepted, but not the record it accepted (its hash,
    /// kept by the store as `restore_epoch_mark`), is `EpochRollback`.
    /// Stores that keep no mark skip that check.
    fn epoch_rule(&self, stored: Option<&StoredEpoch>) -> Result<bool> {
        let newer = newer_epoch(self.device.epoch, stored.map(|s| &s.epoch))?;
        if let Some(s) = stored
            && !newer
            && let Some((epoch, hash)) = self.store.restore_epoch_mark()?
            && epoch == s.epoch.epoch
            && hash != s.hash
        {
            return Err(IntegrityError::EpochRollback.into());
        }
        Ok(newer)
    }

    /// The restore epoch rules, the one place they are applied (before
    /// `items`, every write and the rebase; `vaults` checks them without
    /// applying):
    /// 1. no record and no epoch accepted: nothing changes;
    /// 2. a valid record newer than the epoch accepted: `last_seen` is
    ///    replaced by its heads (vaults outside them are forgotten) and its
    ///    epoch is accepted; the usual checks follow;
    /// 3. the same epoch: nothing changes, unless it is another record
    ///    than the one accepted (a fork, see `epoch_rule`);
    /// 4. an older epoch, or none while one was accepted, is
    ///    `EpochRollback`; a bad signature `Signature`; another account
    ///    `EpochRollback`; an undecodable record `InvalidFormat`.
    ///
    /// The record accepted is remembered by the store
    /// (`set_restore_epoch_mark`). Returns the stored epoch, verified.
    pub(crate) fn sync_epoch(&mut self) -> Result<Option<RestoreEpoch>> {
        let stored = self.stored_epoch()?;
        let newer = self.epoch_rule(stored.as_ref())?;
        let Some(s) = stored else {
            return Ok(None);
        };
        if newer {
            self.replace_last_seen(s.epoch.heads.clone());
            // A head of a vault the vault list marks deleted is not
            // remembered: the deletion wins (see `vaults`).
            self.forget_deleted_vaults();
            self.device.epoch = s.epoch.epoch;
            for vault in s.epoch.heads.keys() {
                self.store.vault_event(*vault, VaultEvent::EpochAccepted)?;
            }
        }
        if self.store.restore_epoch_mark()? != Some((s.epoch.epoch, s.hash)) {
            self.store.set_restore_epoch_mark(s.epoch.epoch, s.hash)?;
        }
        Ok(Some(s.epoch))
    }

    /// Mark that the account was deliberately set back (a restore, or a
    /// choice after an alert), so that the other devices accept its current
    /// state instead of reporting a rollback.
    ///
    /// The epoch is `max(epoch accepted, epoch stored) + 1`. Every vault is
    /// loaded and checked like `items`, then its manifest is signed again,
    /// same entries, at `seq = max(seq + 1, epoch * 2^32)`: no manifest
    /// from before the epoch can follow it. Those manifests are the heads.
    /// The signed epoch record is written last, conditionally on the stored
    /// one (`put_if_version`): another device's epoch written meanwhile is
    /// `Error::Conflict` (sync, then retry). The device then accepts the
    /// epoch and its heads.
    ///
    /// Strict: the stored epoch and every vault must pass the usual checks.
    /// Over a sync store, an epoch whose heads cannot all reach the server
    /// (a vault held for rebase) is dropped by the rebase with
    /// `Error::Conflict`, to be issued again; see also
    /// `issue_restore_epoch_from_local`.
    ///
    /// Errors: those of `sync_epoch`, `vaults`, the loads and the writes.
    /// The manifests already re-signed when a later step fails are valid
    /// successors and stay.
    pub fn issue_restore_epoch(&mut self, reason: EpochReason) -> Result<RestoreEpoch> {
        self.writable()?;
        // OP-17 ruling R11: the epoch names every vault's head.
        self.refuse_locked_gates()?;
        let stored = self.sync_epoch()?.map(|e| e.epoch);
        let vaults = self.personal_vaults()?;
        self.issue_epoch(reason, stored, vaults, false)
    }

    /// The epoch number stored, its signature verified, without the epoch
    /// rules (`sync_epoch`): for the owner's explicit choice of the
    /// server's state (`issue_restore_epoch_take_server`).
    pub(crate) fn stored_epoch_number(&self) -> Result<Option<u64>> {
        Ok(self.stored_epoch()?.map(|s| s.epoch.epoch))
    }

    /// `issue_restore_epoch` over `vaults`, `stored` being the epoch the
    /// record holds now. `local`: each head is the copy this device serves
    /// (`served` with `Use::Keep`) instead of the strictly loaded one.
    pub(crate) fn issue_epoch(
        &mut self,
        reason: EpochReason,
        stored: Option<u64>,
        vaults: Vec<Vault>,
        local: bool,
    ) -> Result<RestoreEpoch> {
        self.writable()?;
        let epoch = self
            .device
            .epoch
            .max(stored.unwrap_or(0))
            .checked_add(1)
            .ok_or(Error::InvalidFormat("restore epoch"))?;
        let floor = epoch_floor(epoch)?;
        let mut heads = BTreeMap::new();
        for vault in vaults {
            let loaded = if local {
                self.served(&vault, Use::Keep)?
            } else {
                self.load(&vault)?
            };
            for (_, r) in &loaded.records {
                vault.open_item(r)?;
            }
            let prev = &loaded.manifest;
            let mut m =
                Manifest::next(Some(prev), vault.id, prev.entries.clone())?.with_meta(&vault.meta);
            m.seq = m.seq.max(floor);
            let head = self.store_manifest(&vault, &m, Some(prev.seq))?;
            self.device.last_seen.insert(vault.id, head.clone());
            heads.insert(vault.id, head);
        }
        let account_id = self.account.params.account_id;
        let issued = RestoreEpoch {
            account_id,
            epoch,
            issued_at: OffsetDateTime::now_utc().unix_timestamp(),
            heads,
            reason,
        };
        let data =
            SignedRestoreEpoch::sign(issued.clone(), &self.account.keyset().signing)?.encode();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest(&SHA256, &data).as_ref());
        self.store.put_if_version(
            Record {
                id: self.records_id,
                kind: RecordKind::RestoreEpoch,
                version: epoch,
                data,
            },
            stored,
        )?;
        self.device.epoch = epoch;
        self.replace_last_seen(issued.heads.clone());
        self.store.set_restore_epoch_mark(epoch, hash)?;
        Ok(issued)
    }

    /// Replace `last_seen` wholesale (an epoch's heads). Every vault of the
    /// old or the new map joins `dropped`, so that a merging persist takes
    /// the new map as is: a vault outside the heads stays forgotten, and no
    /// stored entry from before the epoch comes back.
    pub(crate) fn replace_last_seen(&mut self, heads: BTreeMap<Id, SeenManifest>) {
        self.dropped.extend(self.device.last_seen.keys().copied());
        self.dropped.extend(heads.keys().copied());
        self.device.last_seen = heads;
    }

    /// Create a vault with an empty signed manifest (seq 1), so that a
    /// vault without a manifest is always a storage fault. Manifest, meta,
    /// key envelope and, when the account has a vault list, the next list
    /// with the new vault go in one write
    /// (`RecordStore::put_all_if_version`, the key after the manifest and
    /// meta); the device remembers the manifest once it is written. On an
    /// account without a vault list (from before it), the lists are first
    /// brought up to date (`devices`, migration), so the new vault is
    /// listed too; if the vaults do not verify, no list is created and the
    /// vault waits for adoption. A list changed by
    /// another writer meanwhile is `Error::Conflict`, and nothing is written.
    /// A kit-restored device no device pinned yet signs no vault list:
    /// `Validation("device")` (Task 15).
    pub fn create_vault(&mut self, meta: VaultMeta) -> Result<Vault> {
        self.create_vault_with_id(Id::new(), None, meta)
    }

    /// `create_vault` under the vault id `id` (a vault re-created under a
    /// new identity, `crate::repo::replay`). An id the store already holds
    /// a vault key for is `Conflict`.
    /// `key`: the vault key to use, a fresh one when `None`.
    pub(crate) fn create_vault_with_id(
        &mut self,
        id: Id,
        key: Option<crate::crypto::SymmetricKey>,
        meta: VaultMeta,
    ) -> Result<Vault> {
        self.create_vault_gated(id, key, meta, None)
            .map(|(vault, _)| vault)
    }

    /// `create_vault_with_id`, gated behind the hardware key `gate` when
    /// given (OP-17): the vault key record holds the gated envelope from
    /// its first write, and the gate stays unlocked for the session.
    pub(crate) fn create_vault_gated(
        &mut self,
        id: Id,
        key: Option<crate::crypto::SymmetricKey>,
        meta: VaultMeta,
        gate: Option<crate::hwgate::NewSlot<'_>>,
    ) -> Result<(Vault, Option<crate::hwgate::RecoveryCode>)> {
        self.writable()?;
        self.signs_lists()?;
        self.sync_epoch()?;
        if self.read_list::<VaultListEntry>()?.is_none() {
            // An account from before the lists: migrate on this first write.
            self.maintain_lists(None)?;
        }
        let list = self.read_list::<VaultListEntry>()?;
        if self.store.get(RecordKind::VaultKey, id)?.is_some() {
            return Err(Error::Conflict);
        }
        let (mut vault, mut envelope, meta_blob) = match key {
            Some(key) => Vault::create_with_key(&self.account, id, key, meta)?,
            None => Vault::create_with_id(&self.account, id, meta)?,
        };
        let mut gated = None;
        if let Some(slot) = gate {
            let (env, code, g) = crate::hwgate::gate(vault.id, &envelope, slot)?;
            envelope = env.encode()?;
            vault.gated = true;
            gated = Some((code, g));
        }
        let (manifest, seen) = self.manifest_record(&vault, None, vec![])?;
        // Spec 10.4: the creation is this device's own meta write (a
        // re-creation after a rotation takes it, never another device's).
        self.log_own_write_seen(
            vault.id,
            vault.id,
            seen.clone(),
            Some(replay::meta_hash(&meta_blob)),
        )?;
        let mut writes = vec![(manifest, None)];
        for (kind, data) in [
            (RecordKind::VaultMeta, meta_blob),
            (RecordKind::VaultKey, envelope),
        ] {
            let r = Record {
                id: vault.id,
                kind,
                version: 1,
                data,
            };
            writes.push((r, None));
        }
        let mut list_body = None;
        if let Some(list) = &list {
            let mut entries = list.body.entries.clone();
            entries.push(VaultListEntry {
                vault_id: vault.id,
                created_at: now(),
                deleted_at: None,
            });
            let (rec, expected, body) = self.list_write(Some(list), entries)?;
            writes.push((rec, expected));
            list_body = Some(body);
        }
        self.store.put_all_if_version(writes)?;
        if let Some(body) = list_body {
            self.chain.vault_list = Some(body.seen());
        }
        self.device.last_seen.insert(vault.id, seen);
        let code = gated.map(|(code, g)| {
            self.gate_keys.insert(vault.id, g);
            code
        });
        Ok((vault, code))
    }

    /// Delete a vault (spec 4.5, ruling B8). Refused while it holds a live
    /// or archived item (`InvalidFormat("vault not empty")`: the user
    /// empties it first), and for the last live vault of the account
    /// (`InvalidFormat("last vault")`). The hidden account profile
    /// (`profile`) does not count: it moves to another live vault first. A
    /// vault that is not among `vaults()`
    /// (already deleted, or never there) is `NotFound`; `vaults()` and the
    /// verified load of the vault report their own faults first.
    ///
    /// Otherwise, in one write (`RecordStore::put_all_if_version_and_delete`):
    /// the next vault list with the vault marked deleted, then the deletion
    /// of its key, meta and manifest and of every item record of the vault
    /// (the trashed items are purged with it, ignored leftovers too). The
    /// list goes first: on a store where the write is not atomic, a cut
    /// leaves rows of a vault the list marks deleted, which `vaults()` no
    /// longer returns or expects. The vault leaves `last_seen`. A list
    /// changed by another writer meanwhile is `Error::Conflict`, and nothing
    /// is written. On an account without a vault list (from before it), the
    /// lists are first brought up to date. Refused on a kit-restored
    /// device no device pinned yet, as `create_vault`.
    pub fn delete_vault(&mut self, vault: &Vault) -> Result<()> {
        self.writable()?;
        self.signs_lists()?;
        if self.read_list::<VaultListEntry>()?.is_none() {
            self.maintain_lists(None)?;
        }
        if !self.personal_vaults()?.iter().any(|v| v.id == vault.id) {
            return Err(Error::NotFound);
        }
        let list = self.read_list::<VaultListEntry>()?.ok_or(Error::NotFound)?;
        let others_live = list
            .body
            .entries
            .iter()
            .any(|e| e.vault_id != vault.id && e.deleted_at.is_none());
        if !others_live {
            return Err(Error::InvalidFormat("last vault"));
        }
        let loaded = self.load(vault)?;
        let mut hidden = Vec::new();
        for (_, rec) in &loaded.records {
            let item = vault.open_item(rec)?;
            if item.is_hidden_system() {
                hidden.push(item.id);
            } else if item.trashed_at.is_none() {
                return Err(Error::InvalidFormat("vault not empty"));
            }
        }
        // The hidden system items (account profile, privacy tracker) do
        // not count, and move to another live vault before this one goes.
        if !hidden.is_empty() {
            let to = self
                .personal_vaults()?
                .into_iter()
                .find(|v| v.id != vault.id);
            if let Some(to) = to {
                for id in hidden {
                    self.move_item(id, vault, &to)?;
                }
            }
        }

        let at = now();
        let mut entries = list.body.entries.clone();
        match entries.iter_mut().find(|e| e.vault_id == vault.id) {
            Some(e) => e.deleted_at = Some(at),
            None => entries.push(VaultListEntry {
                vault_id: vault.id,
                created_at: at,
                deleted_at: Some(at),
            }),
        }
        let (rec, expected, body) = self.list_write(Some(&list), entries)?;
        let mut deletes: Vec<(RecordKind, Id)> = [
            RecordKind::VaultKey,
            RecordKind::VaultMeta,
            RecordKind::Manifest,
        ]
        .into_iter()
        .map(|kind| (kind, vault.id))
        .collect();
        for kind in [RecordKind::Item, RecordKind::Attachment] {
            for r in self.store.list(kind)? {
                if split_item_record(&r.data).is_ok_and(|(prefix, _)| prefix == vault.id) {
                    deletes.push((kind, r.id));
                }
            }
        }
        self.store
            .put_all_if_version_and_delete(vec![(rec, expected)], deletes)?;
        self.chain.vault_list = Some(body.seen());
        self.forget_vault(vault.id);
        Ok(())
    }

    /// Forget the last manifest seen of every vault the signed vault list
    /// marks deleted: a vault deleted (here or elsewhere) is no longer
    /// remembered. Best effort: a list that does not verify changes nothing
    /// here, `vaults()` reports it.
    pub(crate) fn forget_deleted_vaults(&mut self) {
        if let Ok(Some(list)) = self.read_list::<VaultListEntry>() {
            for e in list.body.entries.iter().filter(|e| e.deleted_at.is_some()) {
                self.forget_vault(e.vault_id);
            }
        }
    }

    /// Remove `vault` from `last_seen` on purpose: it joins `dropped`, so
    /// that a merging persist does not take the stored entry back (a
    /// deleted vault stays forgotten, even if another process on the file
    /// still remembers it).
    pub(crate) fn forget_vault(&mut self, vault: Id) {
        self.device.last_seen.remove(&vault);
        self.dropped.insert(vault);
    }

    /// Replace the display settings of a vault (name, icon, color, flags).
    /// `vault` is the state the caller read: if the stored meta is no longer
    /// the same, another writer got there first and the result is
    /// `Error::Conflict`. The meta is written with the next manifest, bound
    /// to it (`Manifest::with_meta`), in one write conditional on both
    /// records' versions: two racing updates cannot both win, and a store
    /// cannot serve an older meta (its flags) under the newer manifest.
    pub fn update_vault_meta(&mut self, vault: &Vault, meta: VaultMeta) -> Result<Vault> {
        if vault.zone().is_shared() {
            return self.shared_update_meta(vault, meta);
        }
        self.writable()?;
        self.sync_epoch()?;
        let key = self
            .store
            .get(RecordKind::VaultKey, vault.id)?
            .ok_or(Error::NotFound)?;
        let current = self
            .store
            .get(RecordKind::VaultMeta, vault.id)?
            .ok_or(Error::InvalidFormat("vault meta"))?;
        let envelope = self.vault_envelope(vault.id, &key.data)?;
        let stored = Vault::open(&self.account, vault.id, &envelope, &current.data)?;
        if stored.meta != vault.meta {
            return Err(Error::Conflict);
        }
        let plain = Zeroizing::new(
            postcard::to_allocvec(&meta).map_err(|_| Error::InvalidFormat("vault meta"))?,
        );
        // Same context as `Vault::create`: blob id and vault id are the
        // vault id, schema 1. Reopening below proves they agree.
        let aad = Aad {
            blob_id: vault.id,
            vault_id: Some(vault.id),
            schema: 1,
        };
        let blob = seal(vault.key(), BlobKind::VaultMeta, &aad, &plain)?;
        let mut updated = Vault::open(&self.account, vault.id, &envelope, &blob)?;
        updated.gated = vault.gated;
        let version = current.version.checked_add(1).ok_or(Error::Conflict)?;
        let prev = self.served(&stored, Use::Write)?.manifest;
        let m =
            Manifest::next(Some(&prev), vault.id, prev.entries.clone())?.with_meta(&updated.meta);
        let manifest = self.signed_manifest(&updated, &m)?;
        // Spec 10.4: a meta intent is keyed by the vault id itself.
        let sealed = replay::meta_hash(&blob);
        self.log_own_write(vault.id, vault.id, &prev, Some(sealed))?;
        let meta_record = Record {
            id: vault.id,
            kind: RecordKind::VaultMeta,
            version,
            data: blob,
        };
        self.store.put_all_if_version(vec![
            (meta_record, Some(current.version)),
            (manifest, Some(prev.seq)),
        ])?;
        self.device.last_seen.insert(vault.id, seen(&m));
        Ok(updated)
    }

    /// The items of a vault, sorted by id, after verifying the manifest
    /// against the last one seen and the records against the manifest. The
    /// manifest is then remembered as the last one seen.
    ///
    /// The account profile (`profile::Profile`), a hidden item, is never
    /// listed.
    pub fn items(&mut self, vault: &Vault) -> Result<Vec<Item>> {
        let mut items = self.all_items(vault)?;
        items.retain(|i| !i.is_hidden_system());
        Ok(items)
    }

    /// Store a new version of the item (or its first one), then the
    /// manifest that lists it, then delete the previous record and the
    /// ignored leftovers of this item. Nothing is deleted before the
    /// manifest write succeeds: an ignored record may be another writer's
    /// write in flight. A lost race (`Conflict`) deletes only the record
    /// this call wrote.
    pub fn save_item(&mut self, vault: &Vault, item: Item) -> Result<()> {
        if vault.zone().is_shared() {
            return self.shared_save_item(vault, item);
        }
        // A parked item is off this device: writing it would replace the
        // version the server keeps for it (spec 2026-11-02).
        if self.is_parked_item(vault.id, item.id) {
            return Err(Error::NotFound);
        }
        self.sync_epoch()?;
        let loaded = self.served(vault, Use::Write)?;
        let rec = vault.seal_item(&item, loaded.next_version(item.id)?)?;
        self.log_own_write(vault.id, item.id, &loaded.manifest, Some(record_hash(&rec)))?;
        let old = loaded.listed(item.id).map(|(blob, _)| *blob);
        let written = self.put_item(vault.id, &rec)?;
        let mut entries = loaded.entries_without(item.id);
        entries.push(entry(&rec));
        self.commit_manifest(vault, &loaded.manifest, entries, Some(written))?;
        self.delete_ignored(&loaded, item.id)?;
        if let Some(blob) = old {
            self.store.delete(RecordKind::Item, blob)?;
        }
        Ok(())
    }

    /// Remember a fill of `u.site` by this item (`Item::note_usage`). The
    /// item is saved only when the memory changed enough to be worth a
    /// write (`true`), with its `updated_at` unchanged: a usage write never
    /// beats a real edit from another device. The write is forced when
    /// `force` (the caller saw another item, maybe in another vault, use
    /// the site later) or when another live item of this vault used the
    /// site after this item's entry, so this item becomes the last used
    /// there again (A, B, then A within the hour). Archived, trashed and
    /// unreadable items are skipped for that check.
    ///
    /// The fill is also a key use (AutoFill, `Filled`, no field, `client`
    /// the browser or app filled, empty when unknown): carried by the same
    /// save when the memory is written, else through `record_key_use`
    /// (hourly coalescing, the queue), so one call saves the item at most
    /// once, and returns `true` when the key use alone wrote it. A pick
    /// remembered under `associated_pick_key` is no fill of its own (its
    /// caller notes the fill right after) and records none. The key use is
    /// best effort: its failure never fails the call.
    pub fn record_usage(
        &mut self,
        vault: &Vault,
        item_id: Id,
        u: SiteUsage,
        now: OffsetDateTime,
        force: bool,
        client: &str,
    ) -> Result<bool> {
        self.sync_epoch()?;
        let loaded = self.served(vault, Use::Write)?;
        let (_, rec) = loaded.listed(item_id).ok_or(Error::NotFound)?;
        let mut item = vault.open_item(rec)?;
        let force = force
            || item.site_last_at(&u.site).is_some_and(|own| {
                loaded
                    .records
                    .iter()
                    .filter(|(_, r)| r.item_id != item_id)
                    .filter_map(|(_, r)| vault.open_item(r).ok())
                    .filter(|other| !other.archived && other.trashed_at.is_none())
                    .filter_map(|other| other.site_last_at(&u.site))
                    .any(|at| at > own)
            });
        let key_use = associated_pick_host(&u.site).is_none().then(|| {
            self.this_device_key_use(KeyUseChannel::AutoFill, KeyUseAction::Filled, client, "")
        });
        if !item.note_usage_with(u, now, force) {
            return Ok(match key_use {
                Some(k) => self.record_key_use(vault, item_id, k, now).unwrap_or(false),
                None => false,
            });
        }
        let seqs = match key_use {
            Some(k) => self
                .apply_key_use(vault, &mut item, k, now)
                .unwrap_or_default(),
            None => Vec::new(),
        };
        self.save_item(vault, item)?;
        let _ = self.drop_queued_key_uses(&seqs);
        Ok(true)
    }

    /// Remember a use of the item inside the app at `now`
    /// (`Item::note_app_use`): saved every time, with its `updated_at`
    /// unchanged, so it never beats a real edit from another device.
    /// `key_use`, the action and the label of the field touched, when the
    /// use handed out a secret (a copy, a reveal, a one-time code): noted
    /// in the same save as a key use (App, client "OnePass"). None for a
    /// use that touches no secret (its website opened). Returns the item
    /// as saved.
    pub fn record_app_use(
        &mut self,
        vault: &Vault,
        item_id: Id,
        now: OffsetDateTime,
        key_use: Option<(KeyUseAction, &str)>,
    ) -> Result<Item> {
        self.sync_epoch()?;
        let loaded = self.served(vault, Use::Write)?;
        let (_, rec) = loaded.listed(item_id).ok_or(Error::NotFound)?;
        let mut item = vault.open_item(rec)?;
        // The account profile is no item of the lists.
        if item.is_hidden_system() {
            return Err(Error::NotFound);
        }
        item.note_app_use(now);
        let seqs = match key_use {
            Some((action, field)) => {
                let k = self.this_device_key_use(KeyUseChannel::App, action, APP_CLIENT, field);
                // Best effort: a failing queue read never fails the use.
                self.apply_key_use(vault, &mut item, k, now)
                    .unwrap_or_default()
            }
            None => Vec::new(),
        };
        self.save_item(vault, item.clone())?;
        // Saved: a failed drop leaves the rows queued, folded again later.
        let _ = self.drop_queued_key_uses(&seqs);
        Ok(item)
    }

    /// Record a key use inside the app (App, `action`, the `field` label,
    /// client "OnePass") that is no use of the item for its counter: a
    /// reveal, or a copy the counter never counted. Through
    /// `record_key_use` (hourly coalescing, the queue); the item's use
    /// count and last use stay as they are. Returns `true` when the item
    /// was written.
    pub fn record_app_key_use(
        &mut self,
        vault: &Vault,
        item_id: Id,
        action: KeyUseAction,
        field: &str,
        now: OffsetDateTime,
    ) -> Result<bool> {
        let u = self.this_device_key_use(KeyUseChannel::App, action, APP_CLIENT, field);
        self.record_key_use(vault, item_id, u, now)
    }

    /// Forget `site` in every item of every vault this device opens (spec
    /// 7, erase by site), leaving a tombstone in each so other devices'
    /// copies do not bring it back. The vaults come from `vaults` (epoch and
    /// `VaultMissing` checks: an alert there fails the whole call, nothing
    /// written). Then best effort, vault by vault and item by item: a vault
    /// that cannot be read or an item that cannot be written (an alert, a
    /// lost race) does not stop the others, but the call still returns the
    /// first such error once every vault was tried, so a caller never shows
    /// a partial forget as done. Returns how many items were rewritten, each
    /// with its `updated_at` unchanged.
    pub fn forget_site_usage(&mut self, site: &str) -> Result<usize> {
        self.forget_site_usage_in(site, |_| true)
    }

    /// `forget_site_usage` over the vaults `keep` accepts only (an app
    /// leaves out the vaults it hides from the extension).
    pub fn forget_site_usage_in(
        &mut self,
        site: &str,
        keep: impl Fn(&Vault) -> bool,
    ) -> Result<usize> {
        let now = OffsetDateTime::now_utc();
        let mut rewritten = 0;
        let mut first_err: Option<Error> = None;
        // The device's autofill history of the site goes too.
        if let Err(e) = self.forget_autofill_site(site) {
            first_err.get_or_insert(e);
        }
        for vault in self.vaults()?.into_iter().filter(|v| keep(v)) {
            let items = match self.items(&vault) {
                Ok(items) => items,
                Err(e) => {
                    first_err.get_or_insert(e);
                    continue;
                }
            };
            for mut item in items {
                if item.forget_site_usage(site, now) {
                    match self.save_item(&vault, item) {
                        Ok(()) => rewritten += 1,
                        Err(e) => {
                            first_err.get_or_insert(e);
                        }
                    }
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(rewritten),
        }
    }

    /// Remove an item for good: manifest without it first, then its record
    /// and its ignored leftovers, then its attachments' chunks.
    pub fn delete_item(&mut self, vault: &Vault, item_id: Id) -> Result<()> {
        if vault.zone().is_shared() {
            return self.shared_delete_item(vault, item_id);
        }
        self.sync_epoch()?;
        let loaded = self.served(vault, Use::Write)?;
        let (blob, rec) = loaded.listed(item_id).ok_or(Error::NotFound)?;
        let blob = *blob;
        let attachments: Vec<crate::model::AttachmentRef> = vault
            .open_item(rec)
            .map(|item| crate::attachment::files_of(&item).cloned().collect())
            .unwrap_or_default();
        self.log_own_write(vault.id, item_id, &loaded.manifest, None)?;
        let entries = loaded.entries_without(item_id);
        self.commit_manifest(vault, &loaded.manifest, entries, None)?;
        self.delete_ignored(&loaded, item_id)?;
        self.store.delete(RecordKind::Item, blob)?;
        self.delete_attachment_chunks(&attachments);
        Ok(())
    }

    /// Put the item in the trash: a new version with `trashed_at` set.
    pub fn trash_item(&mut self, vault: &Vault, item_id: Id) -> Result<()> {
        self.update(vault, item_id, |item, now| {
            item.trashed_at = Some(now);
            item.record(now, EventKind::Trashed);
        })
    }

    /// Archive the item: a new version with `archived` set.
    pub fn archive_item(&mut self, vault: &Vault, item_id: Id) -> Result<()> {
        self.update(vault, item_id, |item, now| {
            if !item.archived {
                item.record(now, EventKind::Archived);
            }
            item.archived = true;
        })
    }

    /// Move an item to another vault: the record re-sealed for `to`
    /// (version 1 there, or the next one if `to` already lists it), the
    /// manifest of `to`, the manifest of `from`, then the old records. A
    /// crash or a lost race (`Conflict`) between the two manifests leaves
    /// the item in both vaults, both loadable; moving it again replaces the
    /// copy in `to` and heals it. A lost race on the manifest of `to`
    /// deletes the moved record and changes nothing.
    pub fn move_item(&mut self, item_id: Id, from: &Vault, to: &Vault) -> Result<()> {
        if from.id == to.id {
            return Err(Error::InvalidFormat("move to the same vault"));
        }
        if from.zone().is_shared() || to.zone().is_shared() {
            return self.shared_move_item(item_id, from, to);
        }
        self.sync_epoch()?;
        let src = self.served(from, Use::Write)?;
        let (blob, rec) = src.listed(item_id).ok_or(Error::NotFound)?.clone();
        let dst = self.served(to, Use::Write)?;
        let moved = from.move_item(to, &rec, dst.next_version(item_id)?)?;
        self.log_own_write(to.id, item_id, &dst.manifest, Some(record_hash(&moved)))?;
        self.log_own_write(from.id, item_id, &src.manifest, None)?;
        let replaced = dst.listed(item_id).map(|(b, _)| *b);
        let written = self.put_item(to.id, &moved)?;
        let mut entries = dst.entries_without(item_id);
        entries.push(entry(&moved));
        self.commit_manifest(to, &dst.manifest, entries, Some(written))?;
        self.delete_ignored(&dst, item_id)?;
        let entries = src.entries_without(item_id);
        self.commit_manifest(from, &src.manifest, entries, None)?;
        self.delete_ignored(&src, item_id)?;
        self.store.delete(RecordKind::Item, blob)?;
        if let Some(b) = replaced {
            self.store.delete(RecordKind::Item, b)?;
        }
        // The attachments follow, once the item is listed in `to` only.
        if let Ok(item) = to.open_item(&moved) {
            let files: Vec<_> = crate::attachment::files_of(&item).cloned().collect();
            self.move_attachment_chunks(from, to, &files);
        }
        Ok(())
    }

    /// Open the listed item, apply `change` with the current time, bump
    /// `updated_at` and save it as a new version.
    fn update(
        &mut self,
        vault: &Vault,
        item_id: Id,
        change: impl FnOnce(&mut Item, OffsetDateTime),
    ) -> Result<()> {
        self.sync_epoch()?;
        let loaded = self.served(vault, Use::Write)?;
        let (_, rec) = loaded.listed(item_id).ok_or(Error::NotFound)?;
        let mut item = vault.open_item(rec)?;
        let now = OffsetDateTime::now_utc();
        change(&mut item, now);
        item.updated_at = now;
        self.save_item(vault, item)
    }

    /// The vault as this device serves it (`items` and the writes).
    ///
    /// The visible state (`load`) first. If it fails a check and the store
    /// keeps the device's copy (`RecordStore::kept_rows`), the copy last
    /// verified is served instead, when it still verifies against the last
    /// manifest seen (`verify_manifest`) and every record it lists is
    /// there: the server went back to an older state or serves an
    /// incomplete one (`VaultEvent::Behind`, see
    /// `crate::sync::VaultSyncHealth`). The store then makes that copy the
    /// visible one again for a write, or when the server is behind it (so
    /// that the next push restores the server's copy).
    ///
    /// A visible manifest that forks from the copy (same seq, other hash,
    /// or the next seq not built on it) is an alert: the copy is still
    /// served for reading (the owner can export it), never written over the
    /// fork (`ManifestRollback`), except to keep it (`Use::Keep`). No
    /// verified copy (a vault this device never read, or a copy that fails
    /// too) is an alert and the visible state's error.
    pub(crate) fn served(&mut self, vault: &Vault, use_: Use) -> Result<Loaded> {
        if vault.zone().is_shared() {
            return self.shared_served(vault, use_);
        }
        if use_ != Use::Read {
            self.writable()?;
        }
        // Key rotation v2 (spec 9): a vault re-sealed by a rotation this
        // device has not followed is read from its own copy, as it was
        // before, without touching the server state or the sync health.
        if use_ == Use::Read && self.reads_own_copy(vault.id)? {
            let kept = self.store.kept_rows(vault.id)?.unwrap_or_default();
            let last = self.device.last_seen.get(&vault.id).cloned();
            return Ok(self.local_copy_from(vault, &kept, last.as_ref())?.loaded);
        }
        let cause = match self.load(vault) {
            Ok(loaded) => {
                self.store.vault_event(vault.id, VaultEvent::Clean)?;
                return Ok(loaded);
            }
            Err(Error::Integrity(e)) => e,
            Err(e) => return Err(e),
        };
        let Some(kept) = self.store.kept_rows(vault.id)? else {
            return Err(cause.into());
        };
        let copy = match self.local_copy(vault, &kept) {
            Ok(copy) => copy,
            Err(Error::Integrity(_)) => {
                let alert = VaultEvent::Alert { seq: 0, cause };
                self.store.vault_event(vault.id, alert)?;
                return Err(cause.into());
            }
            Err(e) => return Err(e),
        };
        let seq = copy.loaded.manifest.seq;
        if self.forks_from(vault, &copy)? {
            let cause = IntegrityError::ManifestRollback;
            self.store
                .vault_event(vault.id, VaultEvent::Alert { seq, cause })?;
            match use_ {
                Use::Read => return Ok(copy.loaded),
                Use::Write => return Err(cause.into()),
                Use::Keep => {}
            }
        } else {
            self.store
                .vault_event(vault.id, VaultEvent::Behind { seq, cause })?;
        }
        self.store.keep_local_copy(
            vault.id,
            &copy.record,
            &copy.restore,
            &copy.unlisted,
            use_ != Use::Read,
        )?;
        Ok(copy.loaded)
    }

    /// The device's verified copy of the vault: the newest manifest among
    /// the visible one and the kept one that verifies against the last
    /// manifest seen and finds every record it lists (visible rows first,
    /// then kept ones). Another visible record of the vault must open under
    /// the vault key (`ManifestUnexpectedItem` otherwise). No last manifest
    /// seen: no copy (`ManifestRollback`).
    pub(crate) fn local_copy(&self, vault: &Vault, kept: &[Record]) -> Result<LocalCopy> {
        let last = self
            .device
            .last_seen
            .get(&vault.id)
            .cloned()
            .ok_or(IntegrityError::ManifestRollback)?;
        self.local_copy_from(vault, kept, Some(&last))
    }

    /// `local_copy` checked against `last` (`None`: a vault this device
    /// never read, its copy accepted without history).
    fn local_copy_from(
        &self,
        vault: &Vault,
        kept: &[Record],
        last: Option<&SeenManifest>,
    ) -> Result<LocalCopy> {
        let of_vault = |r: &Record| {
            split_item_record(&r.data)
                .ok()
                .filter(|(prefix, _)| *prefix == vault.id)
                .map(|(_, body)| ItemRecord::decode(body).ok())
        };
        let mut visible = Vec::new();
        for r in self.store.list(RecordKind::Item)? {
            if let Some(item) = of_vault(&r) {
                visible.push((r, item));
            }
        }
        let held: Vec<(Record, ItemRecord)> = kept
            .iter()
            .filter(|r| r.kind == RecordKind::Item && !visible.iter().any(|(v, _)| v.id == r.id))
            .filter_map(|r| Some((r.clone(), of_vault(r)??)))
            .collect();
        let mut candidates: Vec<Record> = Vec::new();
        let manifests = self
            .store
            .get(RecordKind::Manifest, vault.id)?
            .into_iter()
            .chain(
                kept.iter()
                    .filter(|r| r.kind == RecordKind::Manifest && r.id == vault.id)
                    .cloned(),
            );
        for r in manifests {
            if !candidates.contains(&r) {
                candidates.push(r);
            }
        }
        candidates.sort_by_key(|r| std::cmp::Reverse(r.version));
        let mut first = None;
        for record in candidates {
            match self.copy_from(vault, record, last, &visible, &held) {
                Ok(copy) => return Ok(copy),
                Err(Error::Integrity(e)) => {
                    first.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first.unwrap_or(IntegrityError::ManifestMissingItem).into())
    }

    fn copy_from(
        &self,
        vault: &Vault,
        record: Record,
        last: Option<&SeenManifest>,
        visible: &[(Record, Option<ItemRecord>)],
        held: &[(Record, ItemRecord)],
    ) -> Result<LocalCopy> {
        let sm = SignedManifest::decode(&record.data)?;
        let manifest = verify_manifest(vault, &self.account.params.signing_pub, &sm, last)?;
        let foreign = self.tolerates_foreign(vault.id)?;
        let exact = |e: &ManifestEntry, i: &ItemRecord| {
            i.item_id == e.item_id && i.version == e.version && record_hash(i) == e.record_hash
        };
        let mut records = Vec::new();
        let mut restore = Vec::new();
        let mut used = BTreeSet::new();
        for e in &manifest.entries {
            let found = visible
                .iter()
                .find(|(r, i)| !used.contains(&r.id) && i.as_ref().is_some_and(|i| exact(e, i)));
            if let Some((r, Some(i))) = found {
                used.insert(r.id);
                records.push((r.id, i.clone()));
            } else if let Some((r, i)) = held.iter().find(|(_, i)| exact(e, i)) {
                restore.push(r.clone());
                records.push((r.id, i.clone()));
            } else if !self.is_parked_item(vault.id, e.item_id) {
                return Err(IntegrityError::ManifestMissingItem.into());
            }
        }
        let mut unlisted = Vec::new();
        for (r, i) in visible.iter().filter(|(r, _)| !used.contains(&r.id)) {
            let opens = i.as_ref().is_some_and(|i| vault.open_item(i).is_ok());
            if !opens {
                // R21: a record of a foreign key generation is left alone
                // (never deleted by this copy).
                if foreign && i.is_some() {
                    continue;
                }
                return Err(IntegrityError::ManifestUnexpectedItem.into());
            }
            unlisted.push(r.id);
        }
        records.sort_by_key(|(_, r)| r.item_id);
        Ok(LocalCopy {
            record,
            loaded: Loaded {
                manifest,
                records,
                ignored: Vec::new(),
            },
            restore,
            unlisted,
        })
    }

    /// Whether the visible manifest forks from the copy: the same seq with
    /// another hash, or the next seq not built on it. An older one is the
    /// server behind, a later one cannot be told apart (no chain).
    fn forks_from(&self, vault: &Vault, copy: &LocalCopy) -> Result<bool> {
        let Some(visible) = self.store.get(RecordKind::Manifest, vault.id)? else {
            return Ok(false);
        };
        if visible.data == copy.record.data {
            return Ok(false);
        }
        let Ok(sm) = SignedManifest::decode(&visible.data) else {
            return Ok(false);
        };
        let Ok(m) = verify_manifest(vault, &self.account.params.signing_pub, &sm, None) else {
            return Ok(false);
        };
        let ours = &copy.loaded.manifest;
        let hash = manifest_hash(ours);
        Ok((m.seq == ours.seq && manifest_hash(&m) != hash)
            || (Some(m.seq) == ours.seq.checked_add(1) && m.prev_hash != hash))
    }

    /// Load and verify the manifest and item records of a vault.
    ///
    /// Errors: no manifest record is `ManifestMissingItem` (the vault was
    /// created with one, so the store dropped it); an undecodable manifest
    /// record is `InvalidFormat("manifest")`; an item record shorter than
    /// the 16 byte vault prefix is `InvalidFormat("item record")`; a record
    /// with this vault's prefix that does not decode is
    /// `ManifestUnexpectedItem`. Then `verify_manifest` and `check_records`.
    pub(crate) fn load(&self, vault: &Vault) -> Result<Loaded> {
        let manifest = self.read_manifest(vault, self.device.last_seen.get(&vault.id))?;

        let mut records = Vec::new();
        let mut ignored = Vec::new();
        for r in self.store.list(RecordKind::Item)? {
            let (prefix, body) = split_item_record(&r.data)?;
            if prefix != vault.id {
                continue;
            }
            let item =
                ItemRecord::decode(body).map_err(|_| IntegrityError::ManifestUnexpectedItem)?;
            if interrupted_write(vault, &manifest, &item) {
                ignored.push((r.id, item.item_id));
            } else {
                records.push((r.id, item));
            }
        }
        // Leftovers ignored only beside the exact current record of a listed
        // item: an older version (cleanup cut short) or the same version
        // with other content (the record of a writer that lost a race on
        // this item and stopped before deleting it).
        let current: Vec<Id> = manifest
            .entries
            .iter()
            .filter(|e| {
                records.iter().any(|(_, r)| {
                    r.item_id == e.item_id
                        && r.version == e.version
                        && record_hash(r) == e.record_hash
                })
            })
            .map(|e| e.item_id)
            .collect();
        let (stale, mut records): (Vec<_>, Vec<_>) = records
            .into_iter()
            .partition(|(_, r)| current.contains(&r.item_id) && is_leftover(&manifest, r));
        ignored.extend(stale.iter().map(|(blob, r)| (*blob, r.item_id)));
        // R21: from generation 1 on (or for a vault re-sealed by a rotation
        // this device reads from its own copy), a record that matches no
        // entry and does not open under the vault key belongs to a foreign
        // key generation (the identity left, a sibling): left alone.
        if self.tolerates_foreign(vault.id)? {
            records.retain(|(_, r)| {
                manifest.entries.iter().any(|e| {
                    e.item_id == r.item_id
                        && e.version == r.version
                        && record_hash(r) == e.record_hash
                }) || vault.open_item(r).is_ok()
            });
        }
        records.sort_by_key(|(_, r)| r.item_id);
        let plain: Vec<ItemRecord> = records.iter().map(|(_, r)| r.clone()).collect();
        match self.travel_parked_items.get(&vault.id) {
            // Travel Mode (spec 2026-11-02): a parked item's entry needs no
            // record; one that is there is checked like any other.
            Some(parked) if !parked.is_empty() => {
                let present: BTreeSet<Id> = plain.iter().map(|r| r.item_id).collect();
                let mut expected = manifest.clone();
                expected
                    .entries
                    .retain(|e| !parked.contains(&e.item_id) || present.contains(&e.item_id));
                check_records(&expected, &plain)?;
            }
            _ => check_records(&manifest, &plain)?,
        }
        Ok(Loaded {
            manifest,
            records,
            ignored,
        })
    }

    /// The vault's manifest record, decoded and verified (`verify_manifest`).
    /// No record is `ManifestMissingItem`, an undecodable one
    /// `InvalidFormat("manifest")`.
    fn read_manifest(&self, vault: &Vault, last_seen: Option<&SeenManifest>) -> Result<Manifest> {
        let rec = self
            .store
            .get(RecordKind::Manifest, vault.id)?
            .ok_or(IntegrityError::ManifestMissingItem)?;
        let sm = SignedManifest::decode(&rec.data)?;
        verify_manifest(vault, &self.account.params.signing_pub, &sm, last_seen)
    }

    fn delete_ignored(&mut self, loaded: &Loaded, item_id: Id) -> Result<()> {
        for blob in loaded.ignored_of(item_id) {
            self.store.delete(RecordKind::Item, blob)?;
        }
        Ok(())
    }

    /// Store an item record under a fresh blob id, returned.
    fn put_item(&mut self, vault_id: Id, rec: &ItemRecord) -> Result<Id> {
        let mut data = vault_id.0.to_vec();
        data.extend(postcard::to_allocvec(rec).map_err(|_| Error::InvalidFormat("item record"))?);
        let id = Id::new();
        self.store.put(Record {
            id,
            kind: RecordKind::Item,
            version: rec.version,
            data,
        })?;
        Ok(id)
    }

    /// `write_manifest`; on a lost race, delete `written` (the record this
    /// write put just before, if any) and return `Conflict`. Other errors
    /// keep the record: the manifest may have been written after all.
    fn commit_manifest(
        &mut self,
        vault: &Vault,
        prev: &Manifest,
        entries: Vec<ManifestEntry>,
        written: Option<Id>,
    ) -> Result<()> {
        match self.write_manifest(vault, prev, entries) {
            Err(Error::Conflict) => {
                if let Some(blob) = written {
                    // Best effort: if this fails too, the record is a
                    // leftover that loading ignores beside the winner's.
                    let _ = self.store.delete(RecordKind::Item, blob);
                }
                Err(Error::Conflict)
            }
            other => other,
        }
    }

    /// Sign and store the manifest following `prev` with `entries`, and
    /// remember it as the last one seen.
    fn write_manifest(
        &mut self,
        vault: &Vault,
        prev: &Manifest,
        entries: Vec<ManifestEntry>,
    ) -> Result<()> {
        let seen = self.put_manifest(vault, Some(prev), entries)?;
        self.device.last_seen.insert(vault.id, seen);
        Ok(())
    }

    /// Sign and store the manifest following `prev` (or the first one),
    /// only if the stored manifest is still `prev` (or there is none): the
    /// record version is the seq. A lost race is `Error::Conflict`, and the
    /// item record already written stays an ignored interrupted write.
    fn put_manifest(
        &mut self,
        vault: &Vault,
        prev: Option<&Manifest>,
        entries: Vec<ManifestEntry>,
    ) -> Result<SeenManifest> {
        let (rec, seen) = self.manifest_record(vault, prev, entries)?;
        self.store.put_if_version(rec, prev.map(|p| p.seq))?;
        Ok(seen)
    }

    /// The signed record of the manifest following `prev` (or the first
    /// one), not written.
    fn manifest_record(
        &self,
        vault: &Vault,
        prev: Option<&Manifest>,
        entries: Vec<ManifestEntry>,
    ) -> Result<(Record, SeenManifest)> {
        let m = Manifest::next(prev, vault.id, entries)?.with_meta(&vault.meta);
        Ok((self.signed_manifest(vault, &m)?, seen(&m)))
    }

    /// The signed record of `m` (record version = its seq), not written.
    fn signed_manifest(&self, vault: &Vault, m: &Manifest) -> Result<Record> {
        let sm = sign_manifest(vault, &self.account.keyset().signing, m)?;
        let data = postcard::to_allocvec(&sm).map_err(|_| Error::InvalidFormat("manifest"))?;
        Ok(Record {
            id: vault.id,
            kind: RecordKind::Manifest,
            version: m.seq,
            data,
        })
    }

    /// Sign and store `m` (record version = its seq), only if the stored
    /// manifest has seq `expected` (`None`: there is none). A lost race is
    /// `Error::Conflict`.
    fn store_manifest(
        &mut self,
        vault: &Vault,
        m: &Manifest,
        expected: Option<u64>,
    ) -> Result<SeenManifest> {
        let rec = self.signed_manifest(vault, m)?;
        self.store.put_if_version(rec, expected)?;
        Ok(seen(m))
    }
}

/// Whether the vault list `entries` marks `vault` deleted.
fn listed_deleted(entries: &[VaultListEntry], vault: Id) -> bool {
    entries
        .iter()
        .any(|e| e.vault_id == vault && e.deleted_at.is_some())
}

/// Beside the exact current record of its item: an older version, or the
/// same version with another hash. The exact current record served twice is
/// not a leftover (`check_records` refuses it).
fn is_leftover(m: &Manifest, rec: &ItemRecord) -> bool {
    match m.entries.binary_search_by_key(&rec.item_id, |e| e.item_id) {
        Ok(i) => {
            let e = &m.entries[i];
            e.version > rec.version
                || (e.version == rec.version && e.record_hash != record_hash(rec))
        }
        Err(_) => false,
    }
}

/// The version the manifest lists for this item, if any.
fn entry_version(m: &Manifest, item_id: Id) -> Option<u64> {
    m.entries
        .binary_search_by_key(&item_id, |e| e.item_id)
        .ok()
        .map(|i| m.entries[i].version)
}

/// A record left by a write that stopped before its manifest: exactly the
/// next version of a listed item, or version 1 of an unlisted one, and it
/// opens under this vault's key (so the store cannot fake one).
fn interrupted_write(vault: &Vault, m: &Manifest, rec: &ItemRecord) -> bool {
    let expected = match entry_version(m, rec.item_id) {
        Some(v) => v.checked_add(1),
        None => Some(1),
    };
    expected == Some(rec.version) && vault.open_item(rec).is_ok()
}

impl<S: RecordStore> Repository<S> {
    /// The public signing keys of the identities this device left, from its
    /// trust state (empty without one): the keys an archive or a Travel
    /// state made before a rotation was signed with (R18).
    pub(crate) fn retired_signers(&self) -> Result<Vec<crate::crypto::HybridVerifyingKey>> {
        Ok(trust_of(&self.store)?
            .map(|t| t.retired.into_iter().map(|r| r.sign_pub).collect())
            .unwrap_or_default())
    }

    /// The manifests the head rotation of the trust state was made from
    /// (`from_heads`, R12); empty without a trust state or when the head is
    /// a genesis or not in the store.
    pub(crate) fn head_from_heads(&self) -> Result<BTreeMap<Id, SeenManifest>> {
        let Some(trust) = trust_of(&self.store)? else {
            return Ok(BTreeMap::new());
        };
        let Some(rec) = self.store.get(
            RecordKind::Lineage,
            crate::lineage::record_id_of(&trust.head.hash),
        )?
        else {
            return Ok(BTreeMap::new());
        };
        match crate::lineage::LineageRecord::decode(&rec.data) {
            Ok(r) if r.hash() == trust.head.hash => match r {
                crate::lineage::LineageRecord::Rotation(s) => Ok(s.body.from_heads),
                crate::lineage::LineageRecord::Genesis(_) => Ok(BTreeMap::new()),
            },
            _ => Ok(BTreeMap::new()),
        }
    }

    /// Open an account backup made by this account, also one made before a
    /// key rotation (spec 10.7, R18): its KEM key opens through
    /// `retired_kem` and its signature verifies under a retired signing key
    /// of the trust state; `made_before_rotation` then tells the restore
    /// screen to warn ("Sauvegarde faite avant le changement de clés"), as
    /// the revoked device can forge such a file. A signature by no key this
    /// device knows is refused as before.
    pub fn open_archive(&self, bytes: &[u8]) -> Result<crate::archive::Contents> {
        let retired = self.retired_signers()?;
        crate::archive::open_retired(
            bytes,
            crate::archive::Unlock::Account(&self.account),
            &retired,
        )
    }

    /// Restore `contents` into the account: the missing vaults are created
    /// with the archive's meta, every item absent from the account is
    /// written as a new write under the current keys (so an archive of an
    /// older identity brings no record of that identity back), the others
    /// are skipped (`restore_plan`). Every item is validated before the
    /// first write. Only vault content is written: never the account
    /// records, the lists, the lineage, the intros, the deliveries or the
    /// trust state (spec 10.7). While a rotation waits for the user it is
    /// `Error::ReadOnly`. The caller issues the restore epoch afterwards.
    pub fn restore_archive(
        &mut self,
        contents: &crate::archive::Contents,
    ) -> Result<crate::archive::RestoreReport> {
        let mut progress = crate::archive::RestoreProgress::default();
        self.restore_archive_with(contents, &mut progress, &Ok)
    }

    /// `restore_archive` for a caller that retries after a conflict or
    /// reports partial counts: `progress` remembers the vaults created
    /// (archive id to account id, reused by a retry) and, on an error, how
    /// many items were written, how many were planned, and which item
    /// (1-based, in plan order) `prepare` refused, if any. `prepare` checks
    /// or adjusts each item before the first write.
    pub fn restore_archive_with(
        &mut self,
        contents: &crate::archive::Contents,
        progress: &mut crate::archive::RestoreProgress,
        prepare: &dyn Fn(Item) -> Result<Item>,
    ) -> Result<crate::archive::RestoreReport> {
        self.writable()?;
        progress.restored = 0;
        progress.total = 0;
        progress.invalid = None;
        let mut targets: std::collections::HashMap<Id, Vault> = std::collections::HashMap::new();
        let mut existing = Vec::new();
        for v in self.vaults()? {
            let ids = self.items(&v)?.iter().map(|i| i.id).collect();
            existing.push((v.id, ids));
            targets.insert(v.id, v);
        }
        // A vault created by an earlier attempt stands for its archive id.
        for (archive_id, id) in &progress.created {
            if let Some(vault) = targets.remove(id) {
                targets.insert(*archive_id, vault);
            }
        }
        let plan = crate::archive::restore_plan(contents, &existing);
        progress.total = u32::try_from(plan.writes.len()).unwrap_or(u32::MAX);
        let mut writes = Vec::with_capacity(plan.writes.len());
        for (i, (vault, item)) in plan.writes.into_iter().enumerate() {
            match prepare(item) {
                Ok(item) => writes.push((vault, item)),
                Err(e) => {
                    progress.invalid = u32::try_from(i + 1).ok();
                    return Err(e);
                }
            }
        }
        for (archive_id, meta) in plan.new_vaults {
            if progress.created.contains_key(&archive_id) {
                continue;
            }
            let vault = self.create_vault(meta)?;
            progress.created.insert(archive_id, vault.id);
            targets.insert(archive_id, vault);
        }
        for (archive_id, mut item) in writes {
            let target = targets.get(&archive_id).ok_or(Error::NotFound)?;
            item.vault_id = target.id;
            self.save_item(target, item)?;
            progress.restored = progress.restored.saturating_add(1);
        }
        Ok(crate::archive::RestoreReport {
            vaults_created: u32::try_from(progress.created.len()).unwrap_or(u32::MAX),
            restored: progress.restored,
            skipped: plan.skipped,
            made_before_rotation: contents.made_before_rotation,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::account::NewAccount;
    use crate::crypto::random_array;
    use crate::model::{FieldValue, ItemType, new_item};
    use crate::store::{MemoryStore, Record, RecordKind, SqliteStore};
    use crate::vault::ItemRecord;
    use crate::{Error, IntegrityError};

    fn kdf() -> KdfParams {
        KdfParams {
            m_kib: 8192,
            t: 1,
            p: 1,
            salt: random_array().unwrap(),
        }
    }

    /// One account shared by the tests that do not test creation itself.
    fn shared() -> &'static NewAccount {
        static N: OnceLock<NewAccount> = OnceLock::new();
        N.get_or_init(|| Account::create_with_params("pw", kdf()).unwrap())
    }

    /// Write the shared account into `store`, unlock it on a new device and
    /// give it one vault.
    fn fresh<S: RecordStore>(mut store: S) -> (Repository<S>, Vault) {
        let n = shared();
        let id = n.account.params.account_id;
        for (kind, data) in [
            (RecordKind::AccountParams, &n.params_record),
            (RecordKind::Keyset, &n.keyset_record),
        ] {
            store
                .put(Record {
                    id,
                    kind,
                    version: 1,
                    data: data.clone(),
                })
                .unwrap();
        }
        let mut repo =
            Repository::unlock(store, "pw", &n.secret_key, DeviceState::default()).unwrap();
        let v = repo.create_vault(meta("A")).unwrap();
        (repo, v)
    }

    fn meta(name: &str) -> VaultMeta {
        VaultMeta {
            name: name.into(),
            icon: "key".into(),
            color: "blue".into(),
            travel_safe: false,
            mcp_access: false,
        }
    }

    fn login(v: &Vault, user: &str) -> Item {
        let mut item = new_item(ItemType::Login, v.id, "Example");
        item.field_mut("username").unwrap().value = FieldValue::Text(user.into());
        item
    }

    fn user(item: &Item) -> String {
        item.subtitle()
    }

    #[test]
    fn usage_a_b_a_within_the_hour_rewrites_a() {
        use crate::fill_plan::context::FieldRole;
        use crate::fill_plan::intent::Intent;
        use crate::model::usage::{StepKind, form_shape_hash};
        let (mut repo, v) = fresh(MemoryStore::new());
        let (a, b) = (login(&v, "alice"), login(&v, "bob"));
        repo.save_item(&v, a.clone()).unwrap();
        repo.save_item(&v, b.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        let u = |at: OffsetDateTime| SiteUsage {
            site: "a.com".into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username]),
            intent: Intent::Login,
            step_seq: vec![StepKind::Fill],
            count: 1,
            last_at: at,
        };
        let min = time::Duration::minutes;
        let (t10, t20) = (t0 + min(10), t0 + min(20));
        assert!(repo.record_usage(&v, a.id, u(t0), t0, false, "").unwrap());
        assert!(repo.record_usage(&v, b.id, u(t10), t10, false, "").unwrap());
        // B used the site after A's entry: A is rewritten within the hour.
        assert!(repo.record_usage(&v, a.id, u(t20), t20, false, "").unwrap());
        let items = repo.items(&v).unwrap();
        let last = |id: Id| items.iter().find(|i| i.id == id).unwrap().usage[0].last_at;
        assert_eq!(last(a.id), t20);
        assert_eq!(last(b.id), t10);
        // A is now the newest: a repeat within the hour writes nothing.
        let t25 = t0 + min(25);
        assert!(!repo.record_usage(&v, a.id, u(t25), t25, false, "").unwrap());
        // Unless the caller saw a newer use elsewhere (another vault).
        let t30 = t0 + min(30);
        assert!(repo.record_usage(&v, a.id, u(t30), t30, true, "").unwrap());
    }

    #[test]
    fn agent_policy_set_clear_and_revoke() {
        use crate::model::{AgentPolicy, AgentPolicySlot, AgentTool};
        let (mut repo, v) = fresh(MemoryStore::new());
        let a = login(&v, "stripe");
        repo.save_item(&v, a.clone()).unwrap();
        let t1 = a.updated_at + time::Duration::minutes(1);
        let p = AgentPolicy {
            every_use: true,
            tools: vec![AgentTool::RunWithSecrets],
            ..AgentPolicy::default()
        };
        repo.set_agent_policy(&v, a.id, Some(p.clone()), t1)
            .unwrap();
        let stored = repo.items(&v).unwrap().remove(0);
        let got = stored.agent_policy.policy().unwrap();
        assert!(got.every_use);
        assert_eq!(got.updated_at, t1);
        assert_eq!(stored.updated_at, t1);
        // A policy that would need fixing is refused.
        let bad = AgentPolicy {
            grant_ttl_secs: Some(5),
            ..AgentPolicy::default()
        };
        assert!(matches!(
            repo.set_agent_policy(&v, a.id, Some(bad), t1),
            Err(Error::InvalidFormat(_))
        ));
        let messy = AgentPolicy {
            hosts: vec!["GitHub.com".into()],
            ..AgentPolicy::default()
        };
        assert!(repo.set_agent_policy(&v, a.id, Some(messy), t1).is_err());
        // Revoke, then clear: the revocation stays on record.
        let t2 = t1 + time::Duration::minutes(1);
        repo.revoke_agent_access(&v, a.id, t2).unwrap();
        let t3 = t2 + time::Duration::minutes(1);
        repo.set_agent_policy(&v, a.id, Some(p), t3).unwrap();
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!(stored.agent_policy.policy().unwrap().revoked_at, Some(t2));
        repo.set_agent_policy(&v, a.id, None, t3).unwrap();
        let stored = repo.items(&v).unwrap().remove(0);
        let left = stored.agent_policy.policy().unwrap();
        assert!(!left.every_use && left.tools.is_empty());
        assert_eq!(left.revoked_at, Some(t2));
        // Never revoked: clearing leaves no policy at all.
        let b = login(&v, "other");
        repo.save_item(&v, b.clone()).unwrap();
        repo.set_agent_policy(&v, b.id, None, t3).unwrap();
        let b = repo
            .items(&v)
            .unwrap()
            .into_iter()
            .find(|i| i.id == b.id)
            .unwrap();
        assert_eq!(b.agent_policy, AgentPolicySlot::None);
        // An unreadable policy cannot be revoked by this build.
        let mut c = login(&v, "newer");
        c.agent_policy = AgentPolicySlot::Unreadable(vec![1, 2]);
        repo.save_item(&v, c.clone()).unwrap();
        assert!(repo.revoke_agent_access(&v, c.id, t3).is_err());
        assert!(matches!(
            repo.revoke_agent_access(&v, Id::new(), t3),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn app_use_is_saved_every_time_without_moving_updated_at() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let a = login(&v, "alice");
        repo.save_item(&v, a.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        let t1 = t0 + time::Duration::seconds(5);
        repo.record_app_use(&v, a.id, t0, None).unwrap();
        let saved = repo.record_app_use(&v, a.id, t1, None).unwrap();
        assert_eq!((saved.use_count(), saved.last_used_at()), (2, Some(t1)));
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!((stored.use_count(), stored.last_used_at()), (2, Some(t1)));
        assert_eq!(stored.updated_at, a.updated_at);
        assert!(matches!(
            repo.record_app_use(&v, Id::new(), t1, None),
            Err(Error::NotFound)
        ));
        // No key use without an action: an opened website hands out none.
        assert!(stored.key_use_trailer().entries.is_empty());
    }

    #[test]
    fn key_use_of_an_app_use_rides_its_save() {
        use crate::model::key_use::{KeyUseAction, KeyUseChannel};
        let (mut repo, v) = fresh(MemoryStore::new());
        let a = login(&v, "alice");
        repo.save_item(&v, a.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        let t1 = t0 + time::Duration::seconds(5);
        let copied = Some((KeyUseAction::Copied, "password"));
        repo.record_app_use(&v, a.id, t0, copied).unwrap();
        let saved = repo.record_app_use(&v, a.id, t1, copied).unwrap();
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!(stored.key_use_trailer(), saved.key_use_trailer());
        let log = stored.key_use_trailer().entries;
        assert_eq!(log.len(), 1, "{log:?}");
        let e = &log[0];
        assert_eq!(
            (e.channel, e.action, e.client.as_str(), e.field.as_str()),
            (
                KeyUseChannel::App,
                KeyUseAction::Copied,
                "OnePass",
                "password"
            )
        );
        // Each app use is saved anyway: both counted, inside the hour.
        assert_eq!((e.count, e.first_at, e.last_at), (2, t0, t1));
        assert_eq!(stored.updated_at, a.updated_at);
    }

    #[test]
    fn key_use_of_a_reveal_leaves_the_use_counter() {
        use crate::model::key_use::{KeyUseAction, KeyUseChannel};
        let (mut repo, v) = fresh(MemoryStore::new());
        let a = login(&v, "alice");
        repo.save_item(&v, a.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        repo.record_app_use(&v, a.id, t0, None).unwrap();
        let t1 = t0 + time::Duration::seconds(5);
        assert!(
            repo.record_app_key_use(&v, a.id, KeyUseAction::Revealed, "password", t1)
                .unwrap()
        );
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!((stored.use_count(), stored.last_used_at()), (1, Some(t0)));
        let log = stored.key_use_trailer().entries;
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(
            (
                log[0].channel,
                log[0].action,
                log[0].client.as_str(),
                log[0].field.as_str()
            ),
            (
                KeyUseChannel::App,
                KeyUseAction::Revealed,
                "OnePass",
                "password"
            )
        );
        assert_eq!(stored.updated_at, a.updated_at);
    }

    #[test]
    fn key_use_of_a_fill_rides_the_usage_write() {
        use crate::fill_plan::context::FieldRole;
        use crate::fill_plan::intent::Intent;
        use crate::model::key_use::{KeyUseAction, KeyUseChannel};
        use crate::model::usage::{StepKind, associated_pick_key, form_shape_hash};
        let (mut repo, v) = fresh(MemoryStore::new());
        let a = login(&v, "alice");
        repo.save_item(&v, a.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        let u = |site: &str, at: OffsetDateTime| SiteUsage {
            site: site.into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username]),
            intent: Intent::Login,
            step_seq: vec![StepKind::Fill],
            count: 1,
            last_at: at,
        };
        let log = |repo: &mut Repository<MemoryStore>| {
            repo.items(&v).unwrap().remove(0).key_use_trailer().entries
        };
        // A pick kept for an associated host is no fill: no key use.
        let pick = associated_pick_key("app.a.com");
        assert!(
            repo.record_usage(&v, a.id, u(&pick, t0), t0, true, "Chrome")
                .unwrap()
        );
        assert!(log(&mut repo).is_empty());
        // The fill: one save carries the memory and the key use.
        assert!(
            repo.record_usage(&v, a.id, u("a.com", t0), t0, false, "Chrome")
                .unwrap()
        );
        let entries = log(&mut repo);
        assert_eq!(entries.len(), 1, "{entries:?}");
        let e = &entries[0];
        assert_eq!(
            (
                e.channel,
                e.action,
                e.client.as_str(),
                e.field.as_str(),
                e.count
            ),
            (
                KeyUseChannel::AutoFill,
                KeyUseAction::Filled,
                "Chrome",
                "",
                1
            )
        );
        // Within the hour, same browser: no memory write, the key use is not
        // due either (queued where the store keeps a queue), nothing written.
        let t5 = t0 + time::Duration::minutes(5);
        assert!(
            !repo
                .record_usage(&v, a.id, u("a.com", t5), t5, false, "Chrome")
                .unwrap()
        );
        assert_eq!(log(&mut repo)[0].count, 1);
        // Within the hour, another browser: the memory is unchanged, but the
        // key use has a new coalescing key, so it is due and written alone
        // (the `record_key_use` fallback): the call reports the write.
        assert!(
            repo.record_usage(&v, a.id, u("a.com", t5), t5, false, "Safari")
                .unwrap()
        );
        let entries = log(&mut repo);
        assert_eq!(entries.len(), 2, "{entries:?}");
        let safari = entries.iter().find(|e| e.client == "Safari").unwrap();
        assert_eq!(
            (safari.action, safari.count, safari.last_at),
            (KeyUseAction::Filled, 1, t5)
        );
        // An hour on, the memory entry is stale and rewritten: the key use
        // rides that same save (`apply_key_use`).
        let t61 = t0 + time::Duration::minutes(61);
        assert!(
            repo.record_usage(&v, a.id, u("a.com", t61), t61, false, "Chrome")
                .unwrap()
        );
        let entries = log(&mut repo);
        let chrome = entries.iter().find(|e| e.client == "Chrome").unwrap();
        assert_eq!(chrome.last_at, t61, "{entries:?}");
        assert_eq!(repo.items(&v).unwrap()[0].updated_at, a.updated_at);
    }

    #[test]
    fn usage_force_scan_skips_archived_and_trashed() {
        use crate::fill_plan::context::FieldRole;
        use crate::fill_plan::intent::Intent;
        use crate::model::usage::{StepKind, form_shape_hash};
        let (mut repo, v) = fresh(MemoryStore::new());
        let (a, b) = (login(&v, "alice"), login(&v, "bob"));
        repo.save_item(&v, a.clone()).unwrap();
        repo.save_item(&v, b.clone()).unwrap();
        let t0 = OffsetDateTime::now_utc();
        let min = time::Duration::minutes;
        let u = |at: OffsetDateTime| SiteUsage {
            site: "a.com".into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username]),
            intent: Intent::Login,
            step_seq: vec![StepKind::Fill],
            count: 1,
            last_at: at,
        };
        assert!(repo.record_usage(&v, a.id, u(t0), t0, false, "").unwrap());
        assert!(
            repo.record_usage(&v, b.id, u(t0 + min(10)), t0 + min(10), false, "")
                .unwrap()
        );
        repo.archive_item(&v, b.id).unwrap();
        assert!(
            !repo
                .record_usage(&v, a.id, u(t0 + min(20)), t0 + min(20), false, "")
                .unwrap()
        );
        repo.trash_item(&v, b.id).unwrap();
        assert!(
            !repo
                .record_usage(&v, a.id, u(t0 + min(21)), t0 + min(21), false, "")
                .unwrap()
        );
    }

    #[test]
    fn usage_writes_only_when_worth_it_and_forgets_by_site() {
        use crate::fill_plan::context::FieldRole;
        use crate::fill_plan::intent::Intent;
        use crate::model::usage::{StepKind, form_shape_hash};
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "alice");
        repo.save_item(&v, item.clone()).unwrap();
        let now = OffsetDateTime::now_utc();
        let u = |site: &str| SiteUsage {
            site: site.into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username]),
            intent: Intent::Login,
            step_seq: vec![StepKind::Fill],
            count: 1,
            last_at: now,
        };
        let version = |repo: &mut Repository<MemoryStore>| {
            repo.load(&v).unwrap().listed(item.id).unwrap().1.version
        };
        assert!(
            repo.record_usage(&v, item.id, u("a.com"), now, false, "")
                .unwrap()
        );
        assert!(
            repo.record_usage(&v, item.id, u("b.com"), now, false, "")
                .unwrap()
        );
        let written = version(&mut repo);
        // Same site, same shape, within the hour: no write.
        assert!(
            !repo
                .record_usage(&v, item.id, u("a.com"), now, false, "")
                .unwrap()
        );
        assert_eq!(version(&mut repo), written);
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!(stored.updated_at, item.updated_at);
        assert_eq!(stored.usage.len(), 2);

        // A vault left out keeps its memory.
        assert_eq!(repo.forget_site_usage_in("a.com", |_| false).unwrap(), 0);
        assert_eq!(repo.items(&v).unwrap()[0].usage.len(), 2);
        assert_eq!(repo.forget_site_usage("a.com").unwrap(), 1);
        assert_eq!(repo.forget_site_usage("a.com").unwrap(), 0);
        let stored = repo.items(&v).unwrap().remove(0);
        assert_eq!(stored.usage.len(), 1);
        assert_eq!(stored.usage[0].site, "b.com");
        assert_eq!(stored.updated_at, item.updated_at);
    }

    #[test]
    fn forget_by_site_skips_a_failing_vault_and_reports_it() {
        use crate::fill_plan::context::FieldRole;
        use crate::fill_plan::intent::Intent;
        use crate::model::usage::{StepKind, form_shape_hash};
        let (mut repo, v) = fresh(MemoryStore::new());
        let w = repo.create_vault(meta("B")).unwrap();
        let now = OffsetDateTime::now_utc();
        let u = SiteUsage {
            site: "a.com".into(),
            form_shape_hash: form_shape_hash(&[FieldRole::Username]),
            intent: Intent::Login,
            step_seq: vec![StepKind::Fill],
            count: 1,
            last_at: now,
        };
        for vault in [&v, &w] {
            let item = login(vault, "alice");
            repo.save_item(vault, item.clone()).unwrap();
            assert!(
                repo.record_usage(vault, item.id, u.clone(), now, false, "")
                    .unwrap()
            );
        }
        // The store serves an older manifest of `w`: an alert there.
        let old = repo.store.get(RecordKind::Manifest, w.id).unwrap().unwrap();
        repo.save_item(&w, login(&w, "bob")).unwrap();
        let current = repo.store.get(RecordKind::Manifest, w.id).unwrap().unwrap();
        repo.store.put(old).unwrap();
        assert_eq!(integrity(repo.items(&w)), IntegrityError::ManifestRollback);

        // The other vault still forgets; the call still says it failed.
        assert_eq!(
            integrity(repo.forget_site_usage("a.com")),
            IntegrityError::ManifestRollback
        );
        assert!(repo.items(&v).unwrap()[0].usage.is_empty());
        repo.store.put(current).unwrap();
        assert!(repo.items(&w).unwrap().iter().any(|i| !i.usage.is_empty()));

        // A vault the store hides is an alert for the whole call.
        let key = repo.store.get(RecordKind::VaultKey, w.id).unwrap().unwrap();
        repo.store.delete(RecordKind::VaultKey, w.id).unwrap();
        assert_eq!(
            integrity(repo.forget_site_usage("a.com")),
            IntegrityError::VaultMissing
        );
        repo.store.put(key).unwrap();
        assert_eq!(repo.forget_site_usage("a.com").unwrap(), 1);
    }

    /// Store an item record by hand, as an interrupted write would leave it.
    fn put_raw<S: RecordStore>(repo: &mut Repository<S>, vault_id: Id, rec: &ItemRecord) -> Id {
        let mut data = vault_id.0.to_vec();
        data.extend(postcard::to_allocvec(rec).unwrap());
        let id = Id::new();
        repo.store
            .put(Record {
                id,
                kind: RecordKind::Item,
                version: rec.version,
                data,
            })
            .unwrap();
        id
    }

    fn integrity<T: std::fmt::Debug>(r: Result<T>) -> IntegrityError {
        match r {
            Err(Error::Integrity(e)) => e,
            other => panic!("expected an integrity error, got {other:?}"),
        }
    }

    #[test]
    fn account_accessor_returns_unlocked_account() {
        let (repo, _sk) =
            Repository::create_account(MemoryStore::new(), "pass word", kdf()).unwrap();
        assert_eq!(
            repo.account().params.account_id,
            repo.device_state().pinned.clone().unwrap().account_id
        );
    }

    #[test]
    fn create_save_reload() {
        let (mut repo, sk) =
            Repository::create_account(MemoryStore::new(), "pass word", kdf()).unwrap();
        let pinned = repo.device_state().pinned.clone().unwrap();
        assert_eq!(pinned.account_id, repo.account.params.account_id);
        let vaults = repo.vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].meta.name, "Personnel");
        assert_eq!(repo.items(&vaults[0]).unwrap(), vec![]);

        let item = login(&vaults[0], "alice");
        repo.save_item(&vaults[0], item.clone()).unwrap();
        let device = repo.device_state().clone();

        let mut again = Repository::unlock(repo.store, "pass word", &sk, device).unwrap();
        let vaults = again.vaults().unwrap();
        assert_eq!(again.items(&vaults[0]).unwrap(), vec![item]);
        assert_eq!(again.device_state().pinned, Some(pinned));
        assert!(matches!(
            Repository::unlock(again.store, "wrong", &sk, DeviceState::default()),
            Err(Error::WrongPassword)
        ));
    }

    #[test]
    fn interrupted_write_keeps_last_consistent_version() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "v1");
        repo.save_item(&v, item.clone()).unwrap();

        // Next version of the item, record written, manifest never written.
        let rec = v.seal_item(&login_as(&item, "v2"), 2).unwrap();
        put_raw(&mut repo, v.id, &rec);
        // A new item, record written, manifest never written.
        let other = login(&v, "new");
        put_raw(&mut repo, v.id, &v.seal_item(&other, 1).unwrap());

        assert_eq!(repo.items(&v).unwrap(), vec![item.clone()]);

        // The next save goes through and clears the leftovers.
        repo.save_item(&v, login_as(&item, "v3")).unwrap();
        let items = repo.items(&v).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(user(&items[0]), "v3");
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 2);
    }

    fn login_as(item: &Item, name: &str) -> Item {
        let mut out = item.clone();
        out.field_mut("username").unwrap().value = FieldValue::Text(name.into());
        out
    }

    #[test]
    fn stale_older_version_is_ignored_only_beside_the_current_one() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "v1");
        repo.save_item(&v, item.clone()).unwrap();
        let v1 = repo.store.list(RecordKind::Item).unwrap().pop().unwrap();
        repo.save_item(&v, login_as(&item, "v2")).unwrap();
        let current = repo.store.list(RecordKind::Item).unwrap().pop().unwrap();
        // A crash between the manifest write and the delete of v1.
        repo.store.put(v1).unwrap();
        let items = repo.items(&v).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(user(&items[0]), "v2");

        // The old version served instead of the current one stays an error.
        repo.store.delete(RecordKind::Item, current.id).unwrap();
        assert_eq!(
            integrity(repo.items(&v)),
            IntegrityError::ManifestItemMismatch
        );

        // Back to current plus stale: the next save clears the stale record.
        repo.store.put(current).unwrap();
        repo.save_item(&v, login_as(&item, "v3")).unwrap();
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 1);
        assert_eq!(user(&repo.items(&v).unwrap()[0]), "v3");
    }

    #[test]
    fn records_that_are_not_interrupted_writes_stay_errors() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "v1");
        repo.save_item(&v, item.clone()).unwrap();

        // Two versions ahead: not an interrupted write.
        let rec = v.seal_item(&login_as(&item, "v3"), 3).unwrap();
        let stray = put_raw(&mut repo, v.id, &rec);
        assert_eq!(
            integrity(repo.items(&v)),
            IntegrityError::ManifestUnexpectedItem
        );
        repo.store.delete(RecordKind::Item, stray).unwrap();
        assert_eq!(repo.items(&v).unwrap(), vec![item.clone()]);

        // Version + 1, but sealed for another vault: injected, not pending.
        let w = repo.create_vault(meta("B")).unwrap();
        let mut foreign = login_as(&item, "x");
        foreign.vault_id = w.id;
        let rec = w.seal_item(&foreign, 2).unwrap();
        assert_eq!(rec.item_id, item.id);
        put_raw(&mut repo, v.id, &rec);
        assert_eq!(
            integrity(repo.items(&v)),
            IntegrityError::ManifestUnexpectedItem
        );
    }

    #[test]
    fn missing_or_old_manifest_is_refused() {
        let (mut repo, v) = fresh(MemoryStore::new());
        repo.save_item(&v, login(&v, "a")).unwrap();
        let old = repo.store.get(RecordKind::Manifest, v.id).unwrap().unwrap();
        repo.save_item(&v, login(&v, "b")).unwrap();
        assert_eq!(repo.items(&v).unwrap().len(), 2);
        let seen = repo.device_state().last_seen[&v.id].clone();
        assert_eq!(seen.seq, 3);

        let current = repo.store.get(RecordKind::Manifest, v.id).unwrap().unwrap();
        repo.store.put(old).unwrap();
        assert_eq!(integrity(repo.items(&v)), IntegrityError::ManifestRollback);

        repo.store.delete(RecordKind::Manifest, v.id).unwrap();
        assert_eq!(
            integrity(repo.items(&v)),
            IntegrityError::ManifestMissingItem
        );

        let mut bad = current.clone();
        bad.data.truncate(bad.data.len() - 1);
        repo.store.put(bad).unwrap();
        assert_eq!(repo.items(&v), Err(Error::InvalidFormat("manifest")));

        repo.store.put(current).unwrap();
        assert_eq!(repo.items(&v).unwrap().len(), 2);
    }

    #[test]
    fn delete_trash_archive() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let (a, b, c) = (login(&v, "a"), login(&v, "b"), login(&v, "c"));
        for i in [&a, &b, &c] {
            repo.save_item(&v, i.clone()).unwrap();
        }
        repo.delete_item(&v, a.id).unwrap();
        repo.trash_item(&v, b.id).unwrap();
        repo.archive_item(&v, c.id).unwrap();
        let items = repo.items(&v).unwrap();
        assert_eq!(items.len(), 2);
        let get = |id| items.iter().find(|i| i.id == id).unwrap();
        assert!(get(b.id).trashed_at.is_some());
        assert!(!get(b.id).archived);
        assert!(get(c.id).archived);
        assert!(get(c.id).trashed_at.is_none());
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 2);
        assert_eq!(repo.delete_item(&v, a.id), Err(Error::NotFound));
    }

    #[test]
    fn item_record_decoders_are_strict() {
        assert_eq!(
            split_item_record(&[0; 15]).unwrap_err(),
            Error::InvalidFormat("item record")
        );
        let (repo, v) = fresh(MemoryStore::new());
        let rec = v.seal_item(&login(&v, "a"), 1).unwrap();
        let mut data = v.id.0.to_vec();
        data.extend(postcard::to_allocvec(&rec).unwrap());
        let (prefix, body) = split_item_record(&data).unwrap();
        assert_eq!(prefix, v.id);
        assert_eq!(ItemRecord::decode(body).unwrap(), rec);
        data.push(0);
        assert_eq!(
            ItemRecord::decode(&data[16..]).unwrap_err(),
            Error::InvalidFormat("item record")
        );
        drop(repo);
    }

    #[test]
    fn unlock_ratchets_the_pinned_kdf_floor() {
        let (repo, _) = fresh(MemoryStore::new());
        let mut device = repo.device_state().clone();
        let accepted = repo.account.params.kdf.clone();
        // A pin from before the params were strengthened.
        device.pinned.as_mut().unwrap().kdf_floor.m_kib = accepted.m_kib / 2;
        let repo = Repository::unlock(repo.store, "pw", &shared().secret_key, device).unwrap();
        assert_eq!(
            repo.device_state().pinned.as_ref().unwrap().kdf_floor,
            accepted
        );
    }

    #[test]
    fn unlock_requires_exactly_one_account() {
        let n = shared();
        assert!(matches!(
            Repository::unlock(
                MemoryStore::new(),
                "pw",
                &n.secret_key,
                DeviceState::default()
            ),
            Err(Error::NotFound)
        ));
        let (repo, _) = fresh(MemoryStore::new());
        let mut store = repo.store;
        let params = store
            .list(RecordKind::AccountParams)
            .unwrap()
            .pop()
            .unwrap();
        // Params under an id that is not the account id they name are not
        // generation 0 records (a rotation's identity-keyed ones, or junk):
        // a device without a trust state reads past them (Task 14).
        let mut stray = params.clone();
        stray.id = Id::new();
        store.put(stray).unwrap();
        Repository::unlock(store.clone(), "pw", &n.secret_key, DeviceState::default()).unwrap();
        // A second account's generation 0 params: refused.
        let other = Account::create_with_params("pw", kdf()).unwrap();
        let other_id = other.account.params.account_id;
        store
            .put(Record {
                id: other_id,
                kind: RecordKind::AccountParams,
                version: 1,
                data: other.params_record,
            })
            .unwrap();
        assert!(matches!(
            Repository::unlock(store, "pw", &n.secret_key, DeviceState::default()),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn sqlite_store_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("onepass.sqlite");
        let (mut repo, v) = fresh(SqliteStore::open(&path).unwrap());
        let item = login(&v, "alice");
        repo.save_item(&v, item.clone()).unwrap();
        let device = repo.device_state().clone();
        drop(repo);

        let store = SqliteStore::open(&path).unwrap();
        let mut repo = Repository::unlock(store, "pw", &shared().secret_key, device).unwrap();
        let vaults = repo.vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(repo.items(&vaults[0]).unwrap(), vec![item]);
    }

    /// A store that runs `hook` once, just before the first write of a
    /// record of kind `on`, and can refuse writes of one record.
    struct Hooked<S> {
        inner: S,
        on: RecordKind,
        /// Only for this record id, when set.
        on_id: Option<Id>,
        hook: Option<Box<dyn FnOnce()>>,
        refuse: Option<(RecordKind, Id)>,
        refuse_kind: Option<RecordKind>,
    }

    impl<S> Hooked<S> {
        fn new(inner: S) -> Hooked<S> {
            Hooked {
                inner,
                on: RecordKind::Item,
                on_id: None,
                hook: None,
                refuse: None,
                refuse_kind: None,
            }
        }

        fn before_put(&mut self, r: &Record) -> Result<()> {
            if self.refuse == Some((r.kind, r.id)) || self.refuse_kind == Some(r.kind) {
                return Err(Error::Store("cut".into()));
            }
            if r.kind == self.on
                && self.on_id.is_none_or(|id| id == r.id)
                && let Some(hook) = self.hook.take()
            {
                hook();
            }
            Ok(())
        }
    }

    impl<S: RecordStore> RecordStore for Hooked<S> {
        fn put(&mut self, r: Record) -> Result<()> {
            self.before_put(&r)?;
            self.inner.put(r)
        }

        fn put_if_version(&mut self, r: Record, expected: Option<u64>) -> Result<()> {
            self.before_put(&r)?;
            self.inner.put_if_version(r, expected)
        }

        fn get(&self, kind: RecordKind, id: Id) -> Result<Option<Record>> {
            self.inner.get(kind, id)
        }

        fn list(&self, kind: RecordKind) -> Result<Vec<Record>> {
            self.inner.list(kind)
        }

        fn delete(&mut self, kind: RecordKind, id: Id) -> Result<()> {
            self.inner.delete(kind, id)
        }
    }

    #[test]
    fn lost_race_is_a_conflict_not_a_silent_loss() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("onepass.sqlite");
        let (repo, v) = fresh(SqliteStore::open(&path).unwrap());
        let device = repo.device_state().clone();
        drop(repo);
        let open = |device: DeviceState| {
            let store = SqliteStore::open(&path).unwrap();
            Repository::unlock(store, "pw", &shared().secret_key, device).unwrap()
        };

        // Writer 1 saves `first` while writer 2 is between its load and its
        // manifest write.
        let first = login(&v, "first");
        let mut writer1 = open(device.clone());
        let (first_c, v1) = (first.clone(), vault_of(&writer1, v.id));
        let mut store2 = Hooked::new(SqliteStore::open(&path).unwrap());
        store2.hook = Some(Box::new(move || writer1.save_item(&v1, first_c).unwrap()));
        let mut writer2 =
            Repository::unlock(store2, "pw", &shared().secret_key, device.clone()).unwrap();
        let v2 = vault_of(&writer2, v.id);
        let second = login(&v, "second");
        assert_eq!(writer2.save_item(&v2, second.clone()), Err(Error::Conflict));

        // Only the winner is listed, and loading still works.
        let mut reader = open(device);
        let ids: Vec<Id> = reader.items(&v).unwrap().iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![first.id]);
        // The loser retries and gets through.
        let mut writer2 = open(reader.device_state().clone());
        writer2.save_item(&v, second.clone()).unwrap();
        assert_eq!(writer2.items(&v).unwrap().len(), 2);
    }

    #[test]
    fn vaults_requires_a_verified_manifest_and_every_known_vault() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let w = repo.create_vault(meta("B")).unwrap();
        assert_eq!(repo.vaults().unwrap().len(), 2);

        // A listed vault without its manifest.
        let m = repo.store.get(RecordKind::Manifest, w.id).unwrap().unwrap();
        repo.store.delete(RecordKind::Manifest, w.id).unwrap();
        assert_eq!(
            integrity(repo.vaults()),
            IntegrityError::ManifestMissingItem
        );
        // The manifest of another vault served for this one.
        let mut other = repo.store.get(RecordKind::Manifest, v.id).unwrap().unwrap();
        other.id = w.id;
        repo.store.put(other).unwrap();
        assert_eq!(integrity(repo.vaults()), IntegrityError::Commitment);
        repo.store.put(m).unwrap();

        // A vault this device saw, hidden by the store.
        let key = repo.store.get(RecordKind::VaultKey, w.id).unwrap().unwrap();
        repo.store.delete(RecordKind::VaultKey, w.id).unwrap();
        assert_eq!(integrity(repo.vaults()), IntegrityError::VaultMissing);
        // A device that never saw it tells too: the signed vault list
        // lists it.
        repo.device.last_seen.remove(&w.id);
        assert_eq!(integrity(repo.vaults()), IntegrityError::VaultMissing);
        repo.store.put(key).unwrap();
        assert_eq!(repo.vaults().unwrap().len(), 2);
    }

    #[test]
    fn interrupted_create_vault_is_not_remembered() {
        let (repo, _) = fresh(MemoryStore::new());
        let device = repo.device_state().clone();
        let mut store = Hooked::new(repo.store);
        store.refuse_kind = Some(RecordKind::VaultKey);
        let mut repo = Repository::unlock(store, "pw", &shared().secret_key, device).unwrap();
        let seen = repo.device_state().last_seen.clone();
        assert!(matches!(repo.create_vault(meta("B")), Err(Error::Store(_))));
        // Manifest written, key never: the vault is not listed, and the
        // device does not remember it, so this is not a hidden vault.
        assert_eq!(repo.device_state().last_seen, seen);
        repo.store.refuse_kind = None;
        assert_eq!(repo.vaults().unwrap().len(), 1);
    }

    #[test]
    fn move_cut_between_the_two_manifests_leaves_the_item_in_both() {
        let (repo, a) = fresh(MemoryStore::new());
        let device = repo.device_state().clone();
        let mut repo =
            Repository::unlock(Hooked::new(repo.store), "pw", &shared().secret_key, device)
                .unwrap();
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&a, "alice");
        repo.save_item(&a, item.clone()).unwrap();

        // The manifest of `to` is written, the one of `from` is not.
        repo.store.refuse = Some((RecordKind::Manifest, a.id));
        assert!(matches!(
            repo.move_item(item.id, &a, &b),
            Err(Error::Store(_))
        ));
        repo.store.refuse = None;
        let mut in_b = item.clone();
        in_b.vault_id = b.id;
        // Duplicated, never lost: both vaults load and list the item.
        assert_eq!(repo.items(&a).unwrap(), vec![item.clone()]);
        assert_eq!(no_events(repo.items(&b).unwrap()), vec![in_b.clone()]);

        // Moving again heals it: the copy in `b` is replaced, `a` drops it.
        repo.move_item(item.id, &a, &b).unwrap();
        assert_eq!(repo.items(&a).unwrap(), vec![]);
        assert_eq!(no_events(repo.items(&b).unwrap()), vec![in_b]);
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 1);
    }

    /// A store that stops before its first write of a `kind` record: it
    /// says so on `arrived`, then waits for `go`. For races between threads.
    struct Gated<S> {
        inner: S,
        kind: RecordKind,
        gate: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    }

    impl<S> Gated<S> {
        fn before_put(&mut self, r: &Record) {
            if r.kind == self.kind
                && let Some((arrived, go)) = self.gate.take()
            {
                arrived.send(()).unwrap();
                go.recv().unwrap();
            }
        }
    }

    impl<S: RecordStore> RecordStore for Gated<S> {
        fn put(&mut self, r: Record) -> Result<()> {
            self.before_put(&r);
            self.inner.put(r)
        }

        fn put_if_version(&mut self, r: Record, expected: Option<u64>) -> Result<()> {
            self.before_put(&r);
            self.inner.put_if_version(r, expected)
        }

        fn get(&self, kind: RecordKind, id: Id) -> Result<Option<Record>> {
            self.inner.get(kind, id)
        }

        fn list(&self, kind: RecordKind) -> Result<Vec<Record>> {
            self.inner.list(kind)
        }

        fn delete(&mut self, kind: RecordKind, id: Id) -> Result<()> {
            self.inner.delete(kind, id)
        }
    }

    /// How the loser of a same-item race touches the item.
    #[derive(Clone, Copy)]
    enum Loser {
        Edit,
        Delete,
        /// Move the item out of the vault the winner writes to.
        MoveOut,
    }

    /// Two writers on one item over one SQLite file. The winner edits the
    /// item, writes its record and stops just before its manifest. The
    /// loser then loads (the winner's record looks like an interrupted
    /// write), runs up to its own manifest write, lets the winner commit,
    /// and writes its manifest last. Returns the loser's result, a fresh
    /// reader over the file, the vaults and the winner's item.
    fn same_item_race(
        loser: Loser,
    ) -> (
        Result<()>,
        Repository<SqliteStore>,
        Vault,
        Vault,
        Item,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("onepass.sqlite");
        let (mut repo, a) = fresh(SqliteStore::open(&path).unwrap());
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&a, "v1");
        repo.save_item(&a, item.clone()).unwrap();
        let device = repo.device_state().clone();
        drop(repo);
        fn on<S: RecordStore>(store: S, device: &DeviceState) -> Repository<S> {
            Repository::unlock(store, "pw", &shared().secret_key, device.clone()).unwrap()
        }

        let (arrived_tx, arrived) = std::sync::mpsc::channel();
        let (go, go_rx) = std::sync::mpsc::channel();
        let winner_store = Gated {
            inner: SqliteStore::open(&path).unwrap(),
            kind: RecordKind::Manifest,
            gate: Some((arrived_tx, go_rx)),
        };
        let mut winner = on(winner_store, &device);
        let (wa, winner_item) = (vault_of(&winner, a.id), login_as(&item, "winner"));
        let edit = winner_item.clone();
        let winner = std::thread::spawn(move || winner.save_item(&wa, edit));
        arrived.recv().unwrap();

        // The loser lets the winner commit right before its manifest write.
        let mut store = Hooked::new(SqliteStore::open(&path).unwrap());
        store.on = RecordKind::Manifest;
        if let Loser::MoveOut = loser {
            store.on_id = Some(a.id);
        }
        let done = std::sync::Arc::new(std::sync::Mutex::new(None));
        let done_in = std::sync::Arc::clone(&done);
        store.hook = Some(Box::new(move || {
            go.send(()).unwrap();
            *done_in.lock().unwrap() = Some(winner.join().unwrap());
        }));
        let mut l = on(store, &device);
        let (la, lb) = (vault_of(&l, a.id), vault_of(&l, b.id));
        let result = match loser {
            Loser::Edit => l.save_item(&la, login_as(&item, "loser")),
            Loser::Delete => l.delete_item(&la, item.id),
            Loser::MoveOut => l.move_item(item.id, &la, &lb),
        };
        assert_eq!(
            done.lock().unwrap().take(),
            Some(Ok(())),
            "the winner commits"
        );
        let reader = on(SqliteStore::open(&path).unwrap(), &device);
        (result, reader, a, b, winner_item, dir)
    }

    #[test]
    fn same_item_race_edit_leaves_the_winner_readable() {
        let (result, mut reader, a, _, winner, _dir) = same_item_race(Loser::Edit);
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(reader.items(&a).unwrap(), vec![winner.clone()]);
        // The loser cleaned up: only the winner's record is left.
        assert_eq!(reader.store.list(RecordKind::Item).unwrap().len(), 1);
    }

    #[test]
    fn same_item_race_delete_leaves_the_winner_readable() {
        let (result, mut reader, a, _, winner, _dir) = same_item_race(Loser::Delete);
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(reader.items(&a).unwrap(), vec![winner]);
        assert_eq!(reader.store.list(RecordKind::Item).unwrap().len(), 1);
    }

    #[test]
    fn same_item_race_move_duplicates_and_heals() {
        let (result, mut reader, a, b, winner, _dir) = same_item_race(Loser::MoveOut);
        // The target manifest went through, the source one lost the race:
        // the item is in both vaults, as after a crash between the two.
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(reader.items(&a).unwrap(), vec![winner.clone()]);
        assert_eq!(reader.items(&b).unwrap().len(), 1);
        // Moving again heals it, with the winner's content.
        reader.move_item(winner.id, &a, &b).unwrap();
        let mut moved = winner;
        moved.vault_id = b.id;
        assert_eq!(reader.items(&a).unwrap(), vec![]);
        assert_eq!(no_events(reader.items(&b).unwrap()), vec![moved]);
        assert_eq!(reader.store.list(RecordKind::Item).unwrap().len(), 1);
    }

    #[test]
    fn lost_race_on_the_target_vault_leaves_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("onepass.sqlite");
        let (mut repo, a) = fresh(SqliteStore::open(&path).unwrap());
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&a, "mover");
        repo.save_item(&a, item.clone()).unwrap();
        let device = repo.device_state().clone();
        drop(repo);
        let open = |device: DeviceState| {
            Repository::unlock(
                SqliteStore::open(&path).unwrap(),
                "pw",
                &shared().secret_key,
                device,
            )
            .unwrap()
        };
        // Another writer adds an item to `b` right before the move's
        // first manifest write (the one of `b`).
        let mut other = open(device.clone());
        let vb = vault_of(&other, b.id);
        let extra = login(&b, "extra");
        let extra_c = extra.clone();
        let mut store = Hooked::new(SqliteStore::open(&path).unwrap());
        store.on = RecordKind::Manifest;
        store.on_id = Some(b.id);
        store.hook = Some(Box::new(move || other.save_item(&vb, extra_c).unwrap()));
        let mut mover =
            Repository::unlock(store, "pw", &shared().secret_key, device.clone()).unwrap();
        let (ma, mb) = (vault_of(&mover, a.id), vault_of(&mover, b.id));
        assert_eq!(mover.move_item(item.id, &ma, &mb), Err(Error::Conflict));
        // Nothing moved, the moved record is gone, both vaults load.
        let mut reader = open(device);
        assert_eq!(reader.items(&a).unwrap(), vec![item]);
        assert_eq!(reader.items(&b).unwrap(), vec![extra]);
        assert_eq!(reader.store.list(RecordKind::Item).unwrap().len(), 2);
    }

    #[test]
    fn loser_record_left_by_a_crash_is_ignored_beside_the_current_one() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "v1");
        repo.save_item(&v, item.clone()).unwrap();
        repo.save_item(&v, login_as(&item, "winner")).unwrap();
        // A loser that crashed before deleting its record: same item, same
        // version as listed, other content.
        let leftover = put_raw(
            &mut repo,
            v.id,
            &v.seal_item(&login_as(&item, "loser"), 2).unwrap(),
        );
        let items = repo.items(&v).unwrap();
        assert_eq!(user(&items[0]), "winner");
        // Served alone, in place of the current record, it stays an error.
        let current = repo
            .store
            .list(RecordKind::Item)
            .unwrap()
            .into_iter()
            .find(|r| r.id != leftover)
            .unwrap();
        repo.store.delete(RecordKind::Item, current.id).unwrap();
        assert_eq!(
            integrity(repo.items(&v)),
            IntegrityError::ManifestItemMismatch
        );
        repo.store.put(current).unwrap();
        // The next save clears it.
        repo.save_item(&v, login_as(&item, "v3")).unwrap();
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 1);
    }

    /// Items without their timeline: a move records one event (its time is
    /// the clock's).
    fn no_events(mut items: Vec<Item>) -> Vec<Item> {
        for i in &mut items {
            i.events
                .retain(|e| !matches!(e.kind, EventKind::Moved { .. }));
        }
        items
    }

    fn vault_of<S: RecordStore>(repo: &Repository<S>, id: Id) -> Vault {
        repo.vaults()
            .unwrap()
            .into_iter()
            .find(|v| v.id == id)
            .unwrap()
    }

    #[test]
    fn move_item_between_vaults() {
        let (mut repo, a) = fresh(MemoryStore::new());
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&a, "alice");
        let stay = login(&a, "bob");
        repo.save_item(&a, item.clone()).unwrap();
        repo.save_item(&a, stay.clone()).unwrap();

        repo.move_item(item.id, &a, &b).unwrap();
        assert_eq!(repo.items(&a).unwrap(), vec![stay]);
        let mut expected = item.clone();
        expected.vault_id = b.id;
        assert_eq!(no_events(repo.items(&b).unwrap()), vec![expected]);
        assert_eq!(repo.store.list(RecordKind::Item).unwrap().len(), 2);
        assert_eq!(repo.move_item(item.id, &a, &b), Err(Error::NotFound));
    }

    #[test]
    fn update_vault_meta_roundtrips() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let updated = repo.update_vault_meta(&v, meta("B")).unwrap();
        assert_eq!(updated.id, v.id);
        assert_eq!(updated.meta.name, "B");
        let listed = repo.vaults().unwrap();
        let names: Vec<_> = listed
            .iter()
            .filter(|x| x.id == v.id)
            .map(|x| x.meta.name.clone())
            .collect();
        assert_eq!(names, vec!["B".to_string()]);
        // The vault still opens its items.
        assert_eq!(repo.items(&updated).unwrap(), vec![]);
    }

    #[test]
    fn update_vault_meta_conflicts_on_stale_version() {
        let (mut repo, v) = fresh(MemoryStore::new());
        repo.update_vault_meta(&v, meta("B")).unwrap();
        assert!(matches!(
            repo.update_vault_meta(&v, meta("C")),
            Err(Error::Conflict)
        ));
        let listed = repo.vaults().unwrap();
        assert!(listed.iter().any(|x| x.meta.name == "B"));
    }

    #[test]
    fn unlock_exporting_auk_then_unlock_with_auk() {
        let (repo, sk) = Repository::create_account(MemoryStore::new(), "pw", kdf()).unwrap();
        let device = repo.device_state().clone();
        let (repo, auk) =
            Repository::unlock_exporting_auk(repo.store, "pw", &sk, device.clone()).unwrap();
        let again = Repository::unlock_with_auk(repo.store, &auk, device).unwrap();
        assert_eq!(again.vaults().unwrap().len(), 1);
        assert!(again.store().list(RecordKind::Keyset).unwrap().len() == 1);
    }

    #[test]
    fn device_state_roundtrips() {
        let (mut repo, v) = fresh(MemoryStore::new());
        repo.items(&v).unwrap();
        let device = repo.device_state().clone();
        assert!(device.pinned.is_some() && !device.last_seen.is_empty());
        assert_eq!(DeviceState::decode(&device.encode()).unwrap(), device);
        let empty = DeviceState::default();
        assert_eq!(DeviceState::decode(&empty.encode()).unwrap(), empty);
    }

    #[test]
    fn device_state_rejects_trailing_bytes() {
        let mut bytes = DeviceState::default().encode();
        bytes.push(0);
        assert_eq!(
            DeviceState::decode(&bytes),
            Err(Error::InvalidFormat("device state"))
        );
        assert_eq!(
            DeviceState::decode(&[0xFF, 0xFF]),
            Err(Error::InvalidFormat("device state"))
        );
    }

    /// The version 1 layout of `DeviceState` (headerless postcard), copied
    /// here so the legacy bytes stay pinned whatever the struct becomes.
    #[derive(Serialize)]
    struct DeviceStateV1 {
        pinned: Option<PinnedAccount>,
        last_seen: BTreeMap<Id, SeenManifest>,
    }

    fn fixed_last_seen() -> BTreeMap<Id, SeenManifest> {
        BTreeMap::from([(
            Id([1; 16]),
            SeenManifest {
                seq: 7,
                hash: [0xab; 32],
            },
        )])
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn from_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Version 1 bytes of `{ pinned: None, last_seen: { [1; 16]: (7, [0xab; 32]) } }`.
    const LEGACY_V1_HEX: &str = concat!(
        "00",
        "01",
        "01010101010101010101010101010101",
        "07",
        "abababababababababababababababababababababababababababababababab",
    );

    #[test]
    fn legacy_device_state_migrates() {
        let v1 = DeviceStateV1 {
            pinned: None,
            last_seen: fixed_last_seen(),
        };
        let bytes = postcard::to_allocvec(&v1).unwrap();
        assert_eq!(to_hex(&bytes), LEGACY_V1_HEX);
        let migrated = DeviceState::decode(&from_hex(LEGACY_V1_HEX)).unwrap();
        assert_eq!(
            migrated,
            DeviceState {
                pinned: None,
                last_seen: fixed_last_seen(),
                epoch: 0,
            }
        );
        // With a pinned account too.
        let (mut repo, v) = fresh(MemoryStore::new());
        repo.items(&v).unwrap();
        let device = repo.device_state().clone();
        let v1 = DeviceStateV1 {
            pinned: device.pinned.clone(),
            last_seen: device.last_seen.clone(),
        };
        let mut bytes = postcard::to_allocvec(&v1).unwrap();
        let migrated = DeviceState::decode(&bytes).unwrap();
        assert_eq!(migrated.pinned, device.pinned);
        assert_eq!(migrated.last_seen, device.last_seen);
        assert_eq!(migrated.epoch, 0);
        // Trailing bytes after a legacy encoding stay refused.
        bytes.push(0);
        assert_eq!(
            DeviceState::decode(&bytes),
            Err(Error::InvalidFormat("device state"))
        );
    }

    /// A version 1 encoding starts with the `Option` tag of `pinned`, 0 or
    /// 1, so it can never be taken for the `b"ODS"` header (0x4F first).
    #[test]
    fn legacy_device_state_never_looks_like_header() {
        let (repo, _) = fresh(MemoryStore::new());
        for pinned in [None, repo.device_state().pinned.clone()] {
            let bytes = postcard::to_allocvec(&DeviceStateV1 {
                pinned,
                last_seen: fixed_last_seen(),
            })
            .unwrap();
            assert!(bytes[0] == 0 || bytes[0] == 1);
            assert_ne!(bytes[0], b'O');
        }
    }

    #[test]
    fn device_state_v2_roundtrip() {
        let (mut repo, v) = fresh(MemoryStore::new());
        repo.items(&v).unwrap();
        let mut device = repo.device_state().clone();
        device.epoch = 5;
        let mut bytes = device.encode();
        assert_eq!(&bytes[..4], b"ODS\x02");
        assert_eq!(&bytes[..3], b"ODS");
        assert_eq!(bytes[3], crate::format::DEVICE_STATE_VERSION);
        assert_eq!(DeviceState::decode(&bytes).unwrap(), device);
        let empty = DeviceState::default();
        assert_eq!(DeviceState::decode(&empty.encode()).unwrap(), empty);
        bytes.push(0);
        assert_eq!(
            DeviceState::decode(&bytes),
            Err(Error::InvalidFormat("device state"))
        );
    }

    #[test]
    fn future_device_state_refused() {
        let body = &DeviceState::default().encode()[4..];
        for newer in [3u8, 0xFF] {
            let mut bytes = b"ODS".to_vec();
            bytes.push(newer);
            bytes.extend_from_slice(body);
            assert_eq!(
                DeviceState::decode(&bytes),
                Err(Error::InvalidFormat("device state from a newer version"))
            );
        }
        for bad in [0u8, 1] {
            let mut bytes = b"ODS".to_vec();
            bytes.push(bad);
            bytes.extend_from_slice(body);
            assert_eq!(
                DeviceState::decode(&bytes),
                Err(Error::InvalidFormat("device state"))
            );
        }
        assert_eq!(
            DeviceState::decode(b"ODS"),
            Err(Error::InvalidFormat("device state"))
        );
    }

    #[test]
    fn change_password_new_works_old_fails() {
        let (repo, sk) = Repository::create_account(MemoryStore::new(), "ancien", kdf()).unwrap();
        let device = repo.device_state().clone();
        let (mut repo, old_auk) =
            Repository::unlock_exporting_auk(repo.store, "ancien", &sk, device).unwrap();
        let v = repo.vaults().unwrap().remove(0);
        let item = login(&v, "camille.durand@exemple.fr");
        repo.save_item(&v, item.clone()).unwrap();
        let before = repo.account().params.clone();

        let new_auk = repo.change_password("ancien", &sk, "nouveau").unwrap();
        let after = repo.account().params.clone();
        assert_eq!(after.epoch, before.epoch + 1);
        assert_eq!(repo.chain().params_epoch, after.epoch);
        assert_ne!(after.kdf.salt, before.kdf.salt);
        assert!(after.kdf.is_at_least(&before.kdf));
        // Same keys: the session and the vault keep working.
        assert_eq!(after.kem_pub, before.kem_pub);
        assert_eq!(after.signing_pub, before.signing_pub);
        assert_eq!(repo.items(&v).unwrap(), vec![item.clone()]);
        assert_eq!(
            repo.device_state().pinned.as_ref().unwrap().kdf_floor.salt,
            after.kdf.salt
        );
        let device = repo.device_state().clone();
        let store = repo.store;

        assert_eq!(
            Repository::unlock(store.clone(), "ancien", &sk, device.clone()).err(),
            Some(Error::WrongPassword)
        );
        assert_eq!(
            Repository::unlock_with_auk(store.clone(), &old_auk, device.clone()).err(),
            Some(Error::WrongPassword)
        );
        let mut again =
            Repository::unlock_with_auk(store.clone(), &new_auk, device.clone()).unwrap();
        assert_eq!(again.items(&v).unwrap(), vec![item.clone()]);
        let (mut again, auk) =
            Repository::unlock_exporting_auk(store, "nouveau", &sk, device).unwrap();
        assert_eq!(auk.as_bytes(), new_auk.as_bytes());
        assert_eq!(again.account().params, after);
        assert_eq!(again.items(&v).unwrap(), vec![item]);
    }

    #[test]
    fn change_password_rejects_wrong_current() {
        let (mut repo, sk) =
            Repository::create_account(MemoryStore::new(), "ancien", kdf()).unwrap();
        let params_before = repo.store.list(RecordKind::AccountParams).unwrap();
        let keyset_before = repo.store.list(RecordKind::Keyset).unwrap();
        assert_eq!(
            repo.change_password("faux", &sk, "nouveau").unwrap_err(),
            Error::WrongPassword
        );
        let other = SecretKey::generate().unwrap();
        assert_eq!(
            repo.change_password("ancien", &other, "nouveau")
                .unwrap_err(),
            Error::WrongPassword
        );
        // Nothing written, nothing pinned.
        assert_eq!(
            repo.store.list(RecordKind::AccountParams).unwrap(),
            params_before
        );
        assert_eq!(repo.store.list(RecordKind::Keyset).unwrap(), keyset_before);
        assert_eq!(repo.chain().params_epoch, 1);
        assert_eq!(repo.account().params.epoch, 1);
    }

    #[test]
    fn create_account_pins_epoch_one() {
        let (repo, _) = Repository::create_account(MemoryStore::new(), "pw", kdf()).unwrap();
        assert_eq!(repo.account().params.epoch, 1);
        assert_eq!(repo.chain().params_epoch, 1);
    }

    fn chunk_count_in<S: RecordStore>(repo: &Repository<S>) -> usize {
        repo.store.list(RecordKind::Attachment).unwrap().len()
    }

    #[test]
    fn attachment_add_read_remove() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "alice");
        repo.save_item(&v, item.clone()).unwrap();
        let pdf: Vec<u8> = (0..(crate::attachment::CHUNK + 10))
            .map(|i| i as u8)
            .collect();
        let r = repo
            .add_attachment(&v, item.id, "contrat.pdf", "application/pdf", &pdf)
            .unwrap();
        assert_eq!(chunk_count_in(&repo), 2);
        let listed = &repo.items(&v).unwrap()[0];
        assert_eq!(listed.attachments, vec![r.clone()]);
        assert_eq!(
            &repo.read_attachment(&v, item.id, r.id).unwrap()[..],
            &pdf[..]
        );
        // Another item does not reach it.
        let other = login(&v, "bob");
        repo.save_item(&v, other.clone()).unwrap();
        assert_eq!(
            repo.read_attachment(&v, other.id, r.id).unwrap_err(),
            Error::NotFound
        );
        repo.remove_attachment(&v, item.id, r.id).unwrap();
        assert_eq!(chunk_count_in(&repo), 0);
        assert!(
            repo.items(&v)
                .unwrap()
                .iter()
                .all(|i| i.attachments.is_empty())
        );
        assert_eq!(
            repo.remove_attachment(&v, item.id, r.id).unwrap_err(),
            Error::NotFound
        );
    }

    #[test]
    fn attachment_follows_the_item() {
        let (mut repo, a) = fresh(MemoryStore::new());
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&a, "alice");
        repo.save_item(&a, item.clone()).unwrap();
        let r = repo
            .add_attachment(&a, item.id, "f.pdf", "application/pdf", b"%PDF-1.7")
            .unwrap();
        // Edits and the trash keep it.
        repo.trash_item(&a, item.id).unwrap();
        assert_eq!(chunk_count_in(&repo), 1);
        // A move re-wraps it for the target vault.
        repo.move_item(item.id, &a, &b).unwrap();
        assert_eq!(
            &repo.read_attachment(&b, item.id, r.id).unwrap()[..],
            b"%PDF-1.7"
        );
        // Deleting the item for good deletes its chunks.
        repo.delete_item(&b, item.id).unwrap();
        assert_eq!(chunk_count_in(&repo), 0);
    }

    #[test]
    fn attachment_chunks_go_with_a_deleted_vault() {
        let (mut repo, a) = fresh(MemoryStore::new());
        let b = repo.create_vault(meta("B")).unwrap();
        let item = login(&b, "alice");
        repo.save_item(&b, item.clone()).unwrap();
        repo.add_attachment(&b, item.id, "f", "", b"x").unwrap();
        repo.trash_item(&b, item.id).unwrap();
        repo.delete_vault(&b).unwrap();
        assert_eq!(chunk_count_in(&repo), 0);
        drop(a);
    }

    #[test]
    fn attachment_limits() {
        let (mut repo, v) = fresh(MemoryStore::new());
        let item = login(&v, "alice");
        repo.save_item(&v, item.clone()).unwrap();
        let big = vec![0u8; crate::attachment::MAX_ATTACHMENT + 1];
        assert!(repo.add_attachment(&v, item.id, "big", "", &big).is_err());
        assert_eq!(chunk_count_in(&repo), 0);
        assert_eq!(
            repo.add_attachment(&v, Id::new(), "f", "", b"x")
                .unwrap_err(),
            Error::NotFound
        );
    }
}
