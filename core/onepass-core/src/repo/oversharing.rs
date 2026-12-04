//! The over-sharing store (`crate::privacy::oversharing`): which personal roles each site
//! received from the person's fills. Device-local, never synced, sealed under a key derived from
//! the account (its own salt) in the store's local metadata. It follows the autofill history
//! switch: nothing is written while the history is off or in Travel Mode, and turning the
//! history off erases it.

use time::OffsetDateTime;

use super::Repository;
use crate::crypto::aead::{Aad, BlobKind, open, seal};
use crate::crypto::key::{SymmetricKey, hkdf32};
use crate::fill_plan::context::FieldRole;
use crate::fill_plan::intent::Intent;
use crate::privacy::oversharing::{SharedStore, SiteReport, report};
use crate::store::RecordStore;
use crate::{Id, Result};

/// Local meta key (under the `autofill.` prefix: same consent as the history).
pub(crate) const SHARED_KEY: &str = "autofill.shared_fields";
const SALT: &[u8] = b"onepass/shared-fields/v1";
const AAD_SCHEMA: u16 = 2;
const BLOB_ID: Id = Id(*b"shared-fields-v1");

impl<S: RecordStore> Repository<S> {
    fn shared_key(&self) -> Result<SymmetricKey> {
        let ikm = self.account.keyset().kem.to_bytes();
        hkdf32(SALT, &ikm, &[&self.account_id().0])
    }

    fn shared_aad() -> Aad {
        Aad {
            blob_id: BLOB_ID,
            vault_id: None,
            schema: AAD_SCHEMA,
        }
    }

    /// The store; empty when absent, unreadable (another keyset) or on a store without local
    /// metadata.
    pub fn shared_fields(&self) -> Result<SharedStore> {
        let Ok(Some(blob)) = self.store.local_meta(SHARED_KEY) else {
            return Ok(SharedStore::default());
        };
        let key = self.shared_key()?;
        match open(&key, BlobKind::AutofillHistory, &Self::shared_aad(), &blob) {
            Ok(plain) => Ok(SharedStore::decode(&plain).unwrap_or_default()),
            Err(_) => Ok(SharedStore::default()),
        }
    }

    fn write_shared(&mut self, s: &SharedStore) -> Result<()> {
        let key = self.shared_key()?;
        let blob = seal(
            &key,
            BlobKind::AutofillHistory,
            &Self::shared_aad(),
            &s.encode()?,
        )?;
        self.store.set_local_meta(SHARED_KEY, Some(&blob))
    }

    /// Notes that `item_id` gave `roles` to `site` at `at`. `false` when nothing was written:
    /// history off, Travel Mode, a store without local metadata, or no personal role.
    pub fn record_shared_fields(
        &mut self,
        site: &str,
        item_id: Id,
        roles: &[FieldRole],
        intent: Intent,
        at: OffsetDateTime,
    ) -> Result<bool> {
        if self.travelling || !self.autofill_history_enabled()? {
            return Ok(false);
        }
        let mut s = self.shared_fields()?;
        if !s.record(site, item_id, roles, intent, at.unix_timestamp()) {
            return Ok(false);
        }
        self.write_shared(&s)?;
        Ok(true)
    }

    /// The over-sharing report against the live items of the readable vaults.
    pub fn oversharing_report(&mut self, now: OffsetDateTime) -> Result<Vec<SiteReport>> {
        let mut s = self.shared_fields()?;
        s.prune(now.unix_timestamp());
        let mut items = Vec::new();
        for vault in self.vaults()? {
            if let Ok(mut v) = self.items(&vault) {
                items.append(&mut v);
            }
        }
        Ok(report(&s, &items))
    }

    /// Forgets what `site` received. `false` when it had nothing.
    pub fn forget_shared_site(&mut self, site: &str) -> Result<bool> {
        let mut s = self.shared_fields()?;
        let found = s.forget(site);
        if found {
            self.write_shared(&s)?;
        }
        Ok(found)
    }

    /// Stops flagging `role` on `site`.
    pub fn dismiss_shared_role(&mut self, site: &str, role: FieldRole) -> Result<()> {
        let mut s = self.shared_fields()?;
        s.dismiss(site, role);
        self.write_shared(&s)
    }

    /// Erases the store.
    pub fn clear_shared_fields(&mut self) -> Result<()> {
        match self.store.local_meta(SHARED_KEY) {
            Ok(Some(_)) => self.store.set_local_meta(SHARED_KEY, None),
            _ => Ok(()),
        }
    }
}
