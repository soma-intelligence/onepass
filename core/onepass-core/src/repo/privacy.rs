//! The privacy request tracker (`crate::privacy::requests`) stored as a hidden item, the way
//! the account profile is (`repo::profile`): a SecureNote tagged `PRIVACY_TAG`, its id derived
//! from the account id, written in the vault that holds it, else the first personal vault.
//! `Repository::items` never lists it. Last writer wins across devices (spec 6.3 ruling).
//! Also the account's privacy key (`crate::privacy::key`).

use time::OffsetDateTime;

use super::Repository;
use crate::model::{
    Field, FieldType, FieldValue, Item, ItemType, PRIVACY_TAG, Section, new_item,
};
use crate::privacy::key::PrivacyKey;
use crate::privacy::requests::{PrivacyRequest, Tracker};
use crate::store::RecordStore;
use crate::{Error, Id, Result};

const TITLE: &str = "Privacy requests";
const SECTION: &str = "privacy";
const FIELD: &str = "requests";

/// The id of the account's tracker item: the first 16 bytes of
/// SHA-256("onepass.privacy.v1" || account id).
pub fn privacy_item_id(account_id: Id) -> Id {
    let mut input = b"onepass.privacy.v1".to_vec();
    input.extend_from_slice(&account_id.0);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_ref()[..16]);
    Id(id)
}

fn stored(item: &Item) -> String {
    match item.field(FIELD).map(|f| &f.value) {
        Some(FieldValue::Concealed(s)) => s.to_string(),
        Some(FieldValue::Text(s)) => s.clone(),
        _ => String::new(),
    }
}

impl<S: RecordStore> Repository<S> {
    /// The privacy key of this account (same on every device).
    pub fn privacy_key(&self) -> Result<PrivacyKey> {
        let ikm = self.account.keyset().kem.to_bytes();
        PrivacyKey::derive(&ikm, self.account_id())
    }

    /// The tracker items of the personal vaults, newest first.
    fn tracker_items(&mut self) -> Result<Vec<Item>> {
        let id = privacy_item_id(self.account_id());
        let mut found = Vec::new();
        for vault in self.personal_vaults()? {
            if let Some(item) = self.all_items(&vault)?.into_iter().find(|i| i.id == id) {
                found.push(item);
            }
        }
        found.sort_by_key(|i| std::cmp::Reverse(i.updated_at));
        Ok(found)
    }

    /// The tracker, empty until a first request is saved.
    pub fn privacy_tracker(&mut self) -> Result<Tracker> {
        match self.tracker_items()?.first() {
            Some(item) => Tracker::decode(&stored(item)),
            None => Tracker::decode(""),
        }
    }

    /// Adds or replaces a request (`Tracker::upsert`), dated `now`. Returns the tracker.
    pub fn save_privacy_request(
        &mut self,
        req: PrivacyRequest,
        now: OffsetDateTime,
    ) -> Result<Tracker> {
        let mut t = self.privacy_tracker()?;
        t.upsert(req)?;
        self.write_tracker(&t, now)?;
        Ok(t)
    }

    /// Removes a request; `NotFound` when there was none.
    pub fn delete_privacy_request(&mut self, id: &str, now: OffsetDateTime) -> Result<Tracker> {
        let mut t = self.privacy_tracker()?;
        if !t.remove(id) {
            return Err(Error::NotFound);
        }
        self.write_tracker(&t, now)?;
        Ok(t)
    }

    fn write_tracker(&mut self, t: &Tracker, now: OffsetDateTime) -> Result<()> {
        let existing = self.tracker_items()?;
        let vaults = self.personal_vaults()?;
        let vault_id = match existing.first() {
            Some(item) => item.vault_id,
            None => vaults.first().ok_or(Error::NotFound)?.id,
        };
        let vault = vaults
            .iter()
            .find(|v| v.id == vault_id)
            .ok_or(Error::NotFound)?;
        let mut item = match existing.first() {
            Some(item) => item.clone(),
            None => {
                let mut item = new_item(ItemType::SecureNote, vault.id, TITLE);
                item.id = privacy_item_id(self.account_id());
                item.created_at = now;
                item
            }
        };
        item.title = TITLE.into();
        item.tags = vec![PRIVACY_TAG.to_owned()];
        item.hide_from_autofill = true;
        item.sections = vec![Section {
            id: SECTION.into(),
            label: SECTION.into(),
            fields: vec![Field {
                id: FIELD.into(),
                label: FIELD.into(),
                kind: FieldType::Concealed,
                value: FieldValue::Concealed(t.encode()?.into()),
                required: false,
                repeatable: false,
                autofill: false,
            }],
        }];
        item.updated_at = now;
        self.save_item(vault, item)?;
        for other in existing.iter().skip(1) {
            if other.vault_id == vault.id {
                continue;
            }
            if let Some(v) = vaults.iter().find(|v| v.id == other.vault_id) {
                self.delete_item(v, other.id)?;
            }
        }
        Ok(())
    }
}
