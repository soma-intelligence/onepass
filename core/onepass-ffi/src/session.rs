//! The unlocked session and the lock-free sync handle.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onepass_core::Id;
use onepass_core::model::{self, Item};
use onepass_core::repo::profile::ItemRef;
use onepass_core::store::{RecordKind, RecordStore};
use onepass_core::sync::{RemoteChange, SyncStore};
use onepass_core::vault::Vault;
use time::{Duration, OffsetDateTime};

use crate::convert::*;
use crate::error::{OnePassError, invalid};
use crate::key_use::FfiKeyUseAction;
use crate::pairing::FfiItemRef;
use crate::rotation::FfiRemoteCommit;
use crate::types::*;

pub(crate) type Repo = onepass_core::repo::Repository<SyncStore>;

/// An unlocked account. The only writer of pending rows and device state.
/// `lock` drops the repository, which wipes every key it holds.
#[derive(uniffi::Object)]
pub struct Session {
    account_id: String,
    inner: Mutex<Option<Repo>>,
    /// End of the agents-only window (Unix seconds) of a session opened
    /// from the phone (`RemoteUnlocker`); `None` for a full session. Past
    /// it the keys are dropped as by `lock`.
    agent_only: Option<i64>,
    /// The screen locks counted when the session opened (`screen`).
    screen_locks: u64,
    /// The remote requests this session sent and still waits on.
    pub(crate) pending: Mutex<onepass_core::remote::PendingRequests>,
    /// Phone side: the request texts of the missions in the last roster of
    /// each Mac, kept in memory only (the stored roster has none).
    pub(crate) roster_texts: crate::remote::RosterTexts,
}

/// The account id of the session. After a rotation the store holds one
/// params record per identity (spec 6.6), keyed by identity id from
/// generation 1: the id comes from the params the session opened.
pub(crate) fn account_id_of(repo: &Repo) -> Result<Id, OnePassError> {
    Ok(repo.account().params.account_id)
}

/// Whether the session is open on an identity the device left (another
/// session or process followed a rotation): its writes would be refused
/// (`Conflict` on persist, Task 8), so the app locks and unlocks again.
pub(crate) fn identity_left(repo: &Repo) -> Result<bool, OnePassError> {
    Ok(repo
        .store()
        .trust_state()?
        .is_some_and(|t| t.identity_pub != repo.account().params.identity_pub))
}

/// A core refusal as the app shows it: a read-only session locked by a
/// valid lineage record is `Orphaned` or `Quarantined`, not a rotation
/// prompt (spec 8.1).
pub(crate) fn refine(repo: &Repo, e: OnePassError) -> OnePassError {
    use onepass_core::repo::LineageLock;
    use onepass_core::trust::DeviceLineageState;
    if e != OnePassError::ReadOnly {
        return e;
    }
    let stored = repo.store().trust_state().ok().flatten().map(|t| t.state);
    match (repo.pending_lock(), stored) {
        (Some(LineageLock::Quarantine { .. }), _)
        | (_, Some(DeviceLineageState::Quarantined { .. })) => OnePassError::Quarantined,
        (Some(LineageLock::Orphaned { .. }), _)
        | (_, Some(DeviceLineageState::Orphaned { .. })) => OnePassError::Orphaned,
        _ => e,
    }
}

impl Session {
    /// A session over an unlocked repository. A store in Travel Mode keeps
    /// its parked vaults parked (`resume_travel`), so `vaults()` does not
    /// expect them; a sealed state that does not verify fails the unlock.
    pub(crate) fn new(repo: Repo) -> Result<Arc<Session>, OnePassError> {
        Self::open(repo, None)
    }

    /// An agents-only session (spec 6.3) that closes at `ends_at`.
    pub(crate) fn new_agent_only(repo: Repo, ends_at: i64) -> Result<Arc<Session>, OnePassError> {
        Self::open(repo, Some(ends_at))
    }

    fn open(mut repo: Repo, agent_only: Option<i64>) -> Result<Arc<Session>, OnePassError> {
        if let Some(state) = crate::travel::open_state(&repo)? {
            repo.resume_travel(&state);
        }
        Ok(Arc::new(Session {
            account_id: id_hex(account_id_of(&repo)?),
            inner: Mutex::new(Some(repo)),
            agent_only,
            screen_locks: crate::screen::locks(),
            pending: Mutex::new(onepass_core::remote::PendingRequests::new()),
            roster_texts: Mutex::new(Default::default()),
        }))
    }

    pub(crate) fn agent_window(&self) -> Option<i64> {
        self.agent_only
    }

    pub(crate) fn screen_locks(&self) -> u64 {
        self.screen_locks
    }

    /// The repository, if unlocked. An agents-only window that has ended
    /// drops it first (no extension by use).
    pub(crate) fn guard(&self) -> MutexGuard<'_, Option<Repo>> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if self
            .agent_only
            .is_some_and(|end| OffsetDateTime::now_utc().unix_timestamp() >= end)
        {
            guard.take();
        }
        guard
    }

    /// Run `f` on the unlocked repository. A `Conflict` is retried once. The
    /// device state is persisted after every success.
    ///
    /// Key rotation v2: a session of an identity the device left is
    /// `IdentityLeft` before anything runs (never retried: the app locks and
    /// unlocks again), and a read-only refusal of a locked device is
    /// `Orphaned` or `Quarantined` (`refine`).
    pub(crate) fn with<R>(
        &self,
        mut f: impl FnMut(&mut Repo) -> Result<R, OnePassError>,
    ) -> Result<R, OnePassError> {
        let mut guard = self.guard();
        let repo = guard.as_mut().ok_or(OnePassError::Locked)?;
        if identity_left(repo)? {
            return Err(OnePassError::IdentityLeft);
        }
        let out = match f(repo) {
            Err(OnePassError::Conflict) if !identity_left(repo)? => f(repo),
            Err(OnePassError::Conflict) => Err(OnePassError::IdentityLeft),
            other => other,
        }
        .map_err(|e| refine(repo, e))?;
        match repo.persist_device_state() {
            Err(onepass_core::Error::Conflict) if identity_left(repo)? => {
                Err(OnePassError::IdentityLeft)
            }
            other => Ok(other?),
        }?;
        Ok(out)
    }

    /// Take the repository out (the session is locked afterwards): for the
    /// calls that consume the session, a switch or a re-pair. `IdentityLeft`
    /// on a session of an identity left (it stays open, locked by the app).
    pub(crate) fn take(&self) -> Result<Repo, OnePassError> {
        let mut guard = self.guard();
        let repo = guard.as_ref().ok_or(OnePassError::Locked)?;
        if identity_left(repo)? {
            return Err(OnePassError::IdentityLeft);
        }
        guard.take().ok_or(OnePassError::Locked)
    }
}

pub(crate) fn find_vault(repo: &Repo, id: Id) -> Result<Vault, OnePassError> {
    repo.vaults()?
        .into_iter()
        .find(|v| v.id == id)
        .ok_or(OnePassError::NotFound)
}

pub(crate) fn find_item(repo: &mut Repo, vault: &Vault, id: Id) -> Result<Item, OnePassError> {
    repo.items(vault)?
        .into_iter()
        .find(|i| i.id == id)
        .ok_or(OnePassError::NotFound)
}

fn live_count(items: &[Item]) -> u32 {
    u32::try_from(items.iter().filter(|i| i.trashed_at.is_none()).count()).unwrap_or(u32::MAX)
}

impl Session {
    /// Open the item, change it, bump `updated_at`, save a new version.
    fn update(
        &self,
        vault_id: &str,
        item_id: &str,
        change: impl Fn(&mut Item),
    ) -> Result<(), OnePassError> {
        let (vault_id, item_id) = (parse_id(vault_id)?, parse_id(item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let mut item = find_item(repo, &vault, item_id)?;
            let before = item.clone();
            change(&mut item);
            onepass_core::scan::to_item::guard_chip_status(Some(&before), &mut item);
            let now = OffsetDateTime::now_utc();
            model::events::record_edit(Some(&before), &mut item, now);
            item.updated_at = now;
            repo.save_item(&vault, item)?;
            Ok(())
        })
    }
}

#[uniffi::export]
impl Session {
    pub fn account_id(&self) -> String {
        self.account_id.clone()
    }

    pub fn vaults(&self) -> Result<Vec<FfiVault>, OnePassError> {
        self.with(|repo| {
            let mut shared = repo.shared_vaults()?;
            let mut out = Vec::new();
            for v in repo.vaults()? {
                let items = repo.items(&v)?;
                let info = shared
                    .iter()
                    .position(|s| s.vault_id == v.id)
                    .map(|i| crate::sharing::shared_to_ffi(&shared.swap_remove(i)));
                out.push(vault_to_ffi(&v, live_count(&items), info));
            }
            Ok(out)
        })
    }

    pub fn create_vault(&self, meta: FfiVaultMeta) -> Result<FfiVault, OnePassError> {
        self.with(|repo| {
            let v = repo.create_vault(meta_to_core(&meta))?;
            Ok(vault_to_ffi(&v, 0, None))
        })
    }

    pub fn update_vault(
        &self,
        vault_id: String,
        meta: FfiVaultMeta,
    ) -> Result<FfiVault, OnePassError> {
        let id = parse_id(&vault_id)?;
        self.with(|repo| {
            let vault = find_vault(repo, id)?;
            let v = repo.update_vault_meta(&vault, meta_to_core(&meta))?;
            let items = repo.items(&v)?;
            let info = repo
                .shared_vaults()?
                .iter()
                .find(|s| s.vault_id == v.id)
                .map(crate::sharing::shared_to_ffi);
            Ok(vault_to_ffi(&v, live_count(&items), info))
        })
    }

    /// The account profile (display name and photo), synced through the
    /// vault: `None` until a device sets one.
    pub fn profile(&self) -> Result<Option<FfiProfile>, OnePassError> {
        self.with(|repo| Ok(repo.profile()?.map(profile_to_ffi)))
    }

    /// Set the account profile for every device, dated now. A name over 64
    /// characters or a photo over 256 KiB is `Validation`.
    pub fn set_profile(&self, name: String, photo: Vec<u8>) -> Result<FfiProfile, OnePassError> {
        self.with(|repo| {
            let p = repo.set_profile(&name, &photo, time::OffsetDateTime::now_utc())?;
            Ok(profile_to_ffi(p))
        })
    }

    /// Name the main identity and the main credit card of the account
    /// profile for every device, dated now, the name and photo untouched
    /// (`None` names none). `NotFound` for an item that is not there (or
    /// trashed), `Validation` for one of another type. The profile after
    /// the call.
    pub fn set_profile_main(
        &self,
        identity: Option<FfiItemRef>,
        card: Option<FfiItemRef>,
    ) -> Result<FfiProfile, OnePassError> {
        let identity = identity.as_ref().map(item_ref_to_core).transpose()?;
        let card = card.as_ref().map(item_ref_to_core).transpose()?;
        self.with(|repo| {
            let p = repo.set_profile_main(identity, card, time::OffsetDateTime::now_utc())?;
            Ok(profile_to_ffi(p))
        })
    }

    /// Publish a profile this device kept locally (from before the profile
    /// synced) when the account has none: it loses to any real edit. The
    /// account profile after the call.
    pub fn seed_profile(
        &self,
        name: String,
        photo: Vec<u8>,
    ) -> Result<Option<FfiProfile>, OnePassError> {
        self.with(|repo| {
            repo.seed_profile(&name, &photo)?;
            Ok(repo.profile()?.map(profile_to_ffi))
        })
    }

    /// Every item of every vault, trashed and archived ones included.
    pub fn item_summaries(&self) -> Result<Vec<FfiItemSummary>, OnePassError> {
        self.with(|repo| {
            let mut out = Vec::new();
            for v in repo.vaults()? {
                out.extend(repo.items(&v)?.iter().map(summary));
            }
            Ok(out)
        })
    }

    /// Remember a use of the item inside the app (its password or one-time
    /// code copied, its website opened): counted every time, never a
    /// ranking signal of a fill, the item's `updated_at` unchanged. A use
    /// that hands out a secret passes its `action` and the label of the
    /// `field` touched, noted in the same write as a key use (channel App,
    /// client "OnePass"; never the value); `None` for one that hands out
    /// none (the website opened), `field` then ignored. The item's summary
    /// after the write, for the "recently used" and "frequently used"
    /// lists.
    pub fn note_app_use(
        &self,
        vault_id: String,
        item_id: String,
        action: Option<FfiKeyUseAction>,
        field: String,
    ) -> Result<FfiItemSummary, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let key_use = action.map(|a| (a.into(), field.as_str()));
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item =
                repo.record_app_use(&vault, item_id, time::OffsetDateTime::now_utc(), key_use)?;
            Ok(summary(&item))
        })
    }

    /// Record a key use inside the app that is no use of the item for its
    /// counter (a reveal, a copy of a secret other than the password):
    /// the "recently used" and "frequently used" lists do not move. Hourly
    /// coalescing applies; `true` when the item was written.
    pub fn record_app_key_use(
        &self,
        vault_id: String,
        item_id: String,
        action: FfiKeyUseAction,
        field: String,
    ) -> Result<bool, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.record_app_key_use(
                &vault,
                item_id,
                action.into(),
                &field,
                time::OffsetDateTime::now_utc(),
            )?)
        })
    }

    pub fn item(&self, vault_id: String, item_id: String) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(item_to_ffi(&find_item(repo, &vault, item_id)?))
        })
    }

    /// An empty item of this type. Not stored until `save_item`.
    pub fn new_item(
        &self,
        vault_id: String,
        item_type: FfiItemType,
        title: String,
    ) -> Result<FfiItem, OnePassError> {
        let vault_id = parse_id(&vault_id)?;
        self.with(|repo| {
            find_vault(repo, vault_id)?;
            Ok(item_to_ffi(&model::new_item(
                item_type.into(),
                vault_id,
                &title,
            )))
        })
    }

    /// Validate, then write. Keeps what the UI cannot carry (see
    /// `item_to_core`) and returns the item as stored.
    pub fn save_item(&self, item: FfiItem) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&item.vault_id)?, parse_id(&item.id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let stored = repo.items(&vault)?.into_iter().find(|i| i.id == item_id);
            if stored.is_none() {
                // A stale editor: the item moved to another vault meanwhile.
                for other in repo.vaults()?.iter().filter(|v| v.id != vault_id) {
                    if repo.items(other)?.iter().any(|i| i.id == item_id) {
                        return Err(OnePassError::Conflict);
                    }
                }
            }
            let kept = Kept::new(stored.as_ref(), false);
            let now = OffsetDateTime::now_utc();
            let mut core = item_to_core(&item, &kept, now)?;
            // An edit of what the chip vouches for drops the chip badge.
            onepass_core::scan::to_item::guard_chip_status(stored.as_ref(), &mut core);
            let mut core = crate::validate_for_save(core)?;
            model::events::record_edit(stored.as_ref(), &mut core, now);
            repo.save_item(&vault, core.clone())?;
            Ok(item_to_ffi(&core))
        })
    }

    /// Encrypt `bytes` (at most 20 MiB) and attach them to the item, as a
    /// new item version. Returns the item as stored.
    pub fn add_attachment(
        &self,
        vault_id: String,
        item_id: String,
        name: String,
        mime: String,
        bytes: Vec<u8>,
    ) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let bytes = zeroize::Zeroizing::new(bytes);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            repo.add_attachment(&vault, item_id, &name, &mime, &bytes)?;
            Ok(item_to_ffi(&find_item(repo, &vault, item_id)?))
        })
    }

    /// Detach a file from the item and delete its encrypted chunks.
    /// Returns the item as stored.
    pub fn remove_attachment(
        &self,
        vault_id: String,
        item_id: String,
        attachment_id: String,
    ) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let attachment_id = parse_id(&attachment_id)?;
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            repo.remove_attachment(&vault, item_id, attachment_id)?;
            Ok(item_to_ffi(&find_item(repo, &vault, item_id)?))
        })
    }

    /// The decrypted bytes of a file the item lists. `NotFound` while a
    /// chunk is not synced to this device yet.
    pub fn attachment_data(
        &self,
        vault_id: String,
        item_id: String,
        attachment_id: String,
    ) -> Result<Vec<u8>, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let attachment_id = parse_id(&attachment_id)?;
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo
                .read_attachment(&vault, item_id, attachment_id)?
                .to_vec())
        })
    }

    /// Set the item's custom icon from an image of at most 64 KiB (PNG, JPEG
    /// or WebP), as a new item version. Returns the item as stored.
    pub fn set_custom_icon(
        &self,
        vault_id: String,
        item_id: String,
        mime: String,
        bytes: Vec<u8>,
    ) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        let bytes = zeroize::Zeroizing::new(bytes);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            repo.set_custom_icon(&vault, item_id, &mime, &bytes)?;
            Ok(item_to_ffi(&find_item(repo, &vault, item_id)?))
        })
    }

    /// Remove the item's custom icon and delete its encrypted chunks.
    /// Returns the item as stored.
    pub fn clear_custom_icon(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<FfiItem, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            repo.clear_custom_icon(&vault, item_id)?;
            Ok(item_to_ffi(&find_item(repo, &vault, item_id)?))
        })
    }

    /// The decrypted bytes of the item's custom icon. `NotFound` when it has
    /// none or its chunk is not synced to this device yet.
    pub fn custom_icon_data(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<Vec<u8>, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.read_custom_icon(&vault, item_id)?.to_vec())
        })
    }

    pub fn trash_item(&self, vault_id: String, item_id: String) -> Result<(), OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.trash_item(&vault, item_id)?)
        })
    }

    pub fn restore_item(&self, vault_id: String, item_id: String) -> Result<(), OnePassError> {
        self.update(&vault_id, &item_id, |i| i.trashed_at = None)
    }

    pub fn archive_item(&self, vault_id: String, item_id: String) -> Result<(), OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.archive_item(&vault, item_id)?)
        })
    }

    pub fn unarchive_item(&self, vault_id: String, item_id: String) -> Result<(), OnePassError> {
        self.update(&vault_id, &item_id, |i| i.archived = false)
    }

    pub fn delete_item(&self, vault_id: String, item_id: String) -> Result<(), OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            Ok(repo.delete_item(&vault, item_id)?)
        })
    }

    pub fn set_favorite(
        &self,
        vault_id: String,
        item_id: String,
        favorite: bool,
    ) -> Result<(), OnePassError> {
        self.update(&vault_id, &item_id, |i| i.favorite = favorite)
    }

    /// Put the item on the emergency sheet (or take it off) with the fields
    /// `field_ids` shown there (OP-40). Taking it off keeps the marks.
    pub fn set_emergency(
        &self,
        vault_id: String,
        item_id: String,
        on: bool,
        field_ids: Vec<String>,
    ) -> Result<(), OnePassError> {
        self.update(&vault_id, &item_id, |i| {
            i.set_emergency(on);
            i.set_emergency_fields(&field_ids);
        })
    }

    pub fn move_item(
        &self,
        item_id: String,
        from_vault: String,
        to_vault: String,
    ) -> Result<(), OnePassError> {
        let item_id = parse_id(&item_id)?;
        let (from, to) = (parse_id(&from_vault)?, parse_id(&to_vault)?);
        self.with(|repo| {
            let (from, to) = (find_vault(repo, from)?, find_vault(repo, to)?);
            Ok(repo.move_item(item_id, &from, &to)?)
        })
    }

    /// Delete the items trashed at least `older_than_days` days ago and
    /// return how many.
    pub fn purge_trash(&self, older_than_days: u32) -> Result<u32, OnePassError> {
        self.with(|repo| {
            // An age beyond the representable dates matches nothing.
            let Some(cutoff) =
                OffsetDateTime::now_utc().checked_sub(Duration::days(i64::from(older_than_days)))
            else {
                return Ok(0);
            };
            let mut purged = 0u32;
            for v in repo.vaults()? {
                let doomed: Vec<Id> = repo
                    .items(&v)?
                    .iter()
                    .filter(|i| i.trashed_at.is_some_and(|t| t <= cutoff))
                    .map(|i| i.id)
                    .collect();
                for id in doomed {
                    repo.delete_item(&v, id)?;
                    purged = purged.saturating_add(1);
                }
            }
            Ok(purged)
        })
    }

    pub fn password_history(
        &self,
        vault_id: String,
        item_id: String,
    ) -> Result<Vec<FfiHistoryEntry>, OnePassError> {
        let (vault_id, item_id) = (parse_id(&vault_id)?, parse_id(&item_id)?);
        self.with(|repo| {
            let vault = find_vault(repo, vault_id)?;
            let item = find_item(repo, &vault, item_id)?;
            Ok(item
                .password_history
                .iter()
                .map(|h| FfiHistoryEntry {
                    value: h.value.to_string(),
                    replaced_at: ts(h.replaced_at),
                })
                .collect())
        })
    }

    /// Rebase every vault held back by a remote change. Returns their ids.
    pub fn rebase_all(&self) -> Result<Vec<String>, OnePassError> {
        self.with(|repo| Ok(repo.rebase()?.into_iter().map(id_hex).collect()))
    }

    /// Drop the keys. Every later call is `Locked`.
    pub fn lock(&self) {
        self.guard().take();
        self.roster_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Base-layer sync operations over their own connection, usable while the
/// vault is locked. Never writes the device state. It writes pending rows in
/// one case only: `finish_full_fetch` after a zone reset requeues the rows
/// the server lost. `Session::rebase_all` reads pending rows before its
/// batch opens (see `rebase.rs`), so the app must never run a rebase and a
/// reset settlement at the same time: the coordinator serializes them (one
/// sync round at a time, rebases inside the round).
#[derive(uniffi::Object)]
pub struct SyncStoreHandle {
    store: Mutex<SyncStore>,
}

impl SyncStoreHandle {
    pub(crate) fn open(path: &Path) -> Result<Arc<SyncStoreHandle>, OnePassError> {
        Ok(Arc::new(SyncStoreHandle {
            store: Mutex::new(SyncStore::open(path)?),
        }))
    }

    pub(crate) fn guard(&self) -> MutexGuard<'_, SyncStore> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Settle each phase of this device's rotation whose writes are all
/// confirmed (`SyncStore::push_rotation_phase`), up to `Current`.
fn settle_rotation_phases(store: &mut SyncStore) -> Result<(), OnePassError> {
    use onepass_core::sync::PhaseOutcome;
    use onepass_core::trust::DeviceLineageState;
    for _ in 0..3 {
        let Some(DeviceLineageState::Rotating { phase }) = store.trust_state()?.map(|t| t.state)
        else {
            return Ok(());
        };
        if store.push_rotation_phase(phase)? == PhaseOutcome::Retry {
            return Ok(());
        }
    }
    Ok(())
}

/// Every key of the handle lives under this prefix, so it can never reach
/// the device state or any other key the core reserves.
fn handle_key(key: &str) -> String {
    format!("sync.{key}")
}

fn kind_of(code: u8) -> Result<RecordKind, OnePassError> {
    RecordKind::from_code(code).map_err(|_| invalid("record kind"))
}

#[uniffi::export]
impl SyncStoreHandle {
    /// The local writes to push now. Key rotation v2 (spec 7.1, 10.5): a
    /// device pushing its own rotation pushes it phase after phase; each
    /// call first settles the phases whose writes are all confirmed
    /// (`mark_pushed`), so the push loop of the app (push what this
    /// returns, confirm it, ask again until empty) carries the whole
    /// rotation in order without knowing about phases.
    pub fn pending_changes(&self) -> Result<Vec<FfiRecordChange>, OnePassError> {
        let mut store = self.guard();
        settle_rotation_phases(&mut store)?;
        Ok(store
            .pending_changes()?
            .into_iter()
            .map(|c| FfiRecordChange {
                kind: c.kind.code(),
                id: id_hex(c.id),
                version: c.version,
                data: c.data,
            })
            .collect())
    }

    pub fn mark_pushed(
        &self,
        kind: u8,
        id: String,
        version: u64,
        server_meta: Option<Vec<u8>>,
    ) -> Result<(), OnePassError> {
        let (kind, id) = (kind_of(kind)?, parse_id(&id)?);
        Ok(self.guard().mark_pushed(kind, id, version, server_meta)?)
    }

    pub fn stage_remote(&self, record: FfiRemoteRecord) -> Result<(), OnePassError> {
        let change = RemoteChange {
            kind: kind_of(record.kind)?,
            id: parse_id(&record.id)?,
            version: record.version,
            data: record.data,
            server_meta: record.server_meta,
        };
        Ok(self.guard().stage_remote(change)?)
    }

    /// Deprecated (key rotation v2): use `commit_remote_checked` with the
    /// app's clock. Commit the staged fetch and return the vaults held for
    /// a rebase. It never runs the quarantine clock, never reads a clock and
    /// never erases (review Critical 1, fix round 1): an app on this call
    /// has no quarantine screen, so the erase of spec 8.4 must wait for one.
    /// An open session still looks for the prompt and the lock again before
    /// its next write (the lineage mark), so no write slips through.
    pub fn commit_remote(&self) -> Result<Vec<String>, OnePassError> {
        Ok(self
            .guard()
            .commit_remote()?
            .into_iter()
            .map(id_hex)
            .collect())
    }

    /// Commit the staged fetch, then, with the app's clock `now` (Unix
    /// seconds), run the quarantine clock and look for the rotation prompt
    /// and the lock again (spec 8.2, 8.4): what the app shows next. An
    /// `Erased` quarantine means the store is empty now: the app deletes
    /// its Keychain items for the account.
    pub fn commit_remote_checked(&self, now: u64) -> Result<FfiRemoteCommit, OnePassError> {
        let mut store = self.guard();
        let vaults = store.commit_remote()?;
        crate::rotation::after_commit(&mut store, vaults, now)
    }

    pub fn server_meta(&self, kind: u8, id: String) -> Result<Option<Vec<u8>>, OnePassError> {
        let (kind, id) = (kind_of(kind)?, parse_id(&id)?);
        Ok(self.guard().server_meta(kind, id)?)
    }

    pub fn meta(&self, key: String) -> Result<Option<Vec<u8>>, OnePassError> {
        Ok(self.guard().meta(&handle_key(&key))?)
    }

    pub fn set_meta(&self, key: String, value: Vec<u8>) -> Result<(), OnePassError> {
        Ok(self.guard().set_meta(&handle_key(&key), &value)?)
    }

    pub fn has_account(&self) -> Result<bool, OnePassError> {
        Ok(self.guard().has_account()?)
    }

    /// `store_state` over this handle's connection.
    pub fn store_state(&self) -> Result<FfiStoreState, OnePassError> {
        Ok(self.guard().account_state()?.into())
    }

    /// Start of a fetch from scratch (no token, or an expired one): forgets server tags and staged
    /// pages. Pair with `finish_full_fetch` after the commit of the complete fetch.
    pub fn begin_full_fetch(&self) -> Result<(), OnePassError> {
        Ok(self.guard().begin_full_fetch()?)
    }

    /// Start of a fetch after a server data loss: like `begin_full_fetch`, plus the change token stored
    /// under `token_key` is cleared and the records the server lacks will be queued again.
    pub fn begin_zone_reset(&self, token_key: String) -> Result<(), OnePassError> {
        Ok(self.guard().begin_zone_reset(&handle_key(&token_key))?)
    }

    /// The id of the account whose params record the store shows, if any.
    pub fn account_id(&self) -> Result<Option<String>, OnePassError> {
        Ok(self
            .guard()
            .list(RecordKind::AccountParams)?
            .first()
            .map(|r| id_hex(r.id)))
    }

    /// Remote deletions the store refused (account params, keyset, rows of a
    /// vault already read), oldest first, at most 100.
    pub fn ignored_deletions(&self) -> Result<Vec<FfiIgnoredDeletion>, OnePassError> {
        Ok(self
            .guard()
            .ignored_deletions()?
            .into_iter()
            .map(|e| FfiIgnoredDeletion {
                kind: e.kind.code(),
                id: id_hex(e.id),
                at: e.at,
            })
            .collect())
    }

    pub fn clear_ignored_deletions(&self) -> Result<(), OnePassError> {
        Ok(self.guard().clear_ignored_deletions()?)
    }

    /// After the commit of a complete fetch from scratch: settles the rows the server did not return
    /// (deleted, or after a reset queued again). A no-op unless a begin ran. True when rows were deleted.
    pub fn finish_full_fetch(&self) -> Result<bool, OnePassError> {
        Ok(self.guard().finish_full_fetch()?)
    }
}

fn profile_to_ffi(p: onepass_core::repo::profile::Profile) -> FfiProfile {
    let item_ref = |r: ItemRef| FfiItemRef {
        vault_id: id_hex(r.vault_id),
        item_id: id_hex(r.item_id),
    };
    FfiProfile {
        name: p.name,
        photo: p.photo,
        updated_at: p.updated_at.unix_timestamp(),
        main_identity: p.main_identity.map(item_ref),
        main_card: p.main_card.map(item_ref),
    }
}

fn item_ref_to_core(r: &FfiItemRef) -> Result<ItemRef, OnePassError> {
    Ok(ItemRef {
        vault_id: parse_id(&r.vault_id)?,
        item_id: parse_id(&r.item_id)?,
    })
}
