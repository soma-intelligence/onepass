//! High-security vaults behind a hardware key (OP-17, spec
//! `2026-12-04-hardware-key-vault-design.md`): the repository side of
//! `crate::hwgate`. Gate keys live in memory for the session only.

use std::collections::BTreeSet;

use super::Repository;
use crate::hwgate::{GateKey, GatedEnvelope, NewSlot, RecoveryCode};
use crate::store::{Record, RecordKind, RecordStore};
use crate::vault::{Vault, VaultMeta};
use crate::{Error, Id, Result, ValidationError};
use zeroize::Zeroizing;

fn locked() -> Error {
    ValidationError {
        field: "vault".into(),
        reason: "hardware key locked",
    }
    .into()
}

/// One registered hardware key of a gated vault, without its wrapped key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateSlotInfo {
    pub kind: u8,
    pub credential_id: Vec<u8>,
    pub label: String,
    /// The PRF input to ask the key for.
    pub salt: [u8; 32],
}

/// A gated vault as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedVaultInfo {
    pub vault_id: Id,
    pub slots: Vec<GateSlotInfo>,
    /// Its gate key is in memory: `vaults()` lists it.
    pub unlocked: bool,
    /// Its name, once unlocked (the meta is sealed under the vault key).
    pub name: Option<String>,
}

impl<S: RecordStore> Repository<S> {
    /// The KEM envelope inside the gated vault key record `data` of vault
    /// `id`, `None` while its gate is locked. A record that does not decode
    /// is `InvalidFormat`.
    pub(crate) fn gated_inner(&self, id: Id, data: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let env = GatedEnvelope::decode(data, id)?;
        match self.gate_keys.get(&id) {
            Some(g) => env.inner_envelope(g).map(Some),
            None => Ok(None),
        }
    }

    /// The KEM envelope of vault `id` from its key record `data`, gated or
    /// not. A locked gate is `Validation("vault", "hardware key locked")`.
    pub(crate) fn vault_envelope(&self, id: Id, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !crate::hwgate::is_gated(data) {
            return Ok(Zeroizing::new(data.to_vec()));
        }
        self.gated_inner(id, data)?.ok_or_else(locked)
    }

    /// The gated vaults of the store whose gate is not in memory.
    pub(crate) fn locked_gates(&self) -> Result<BTreeSet<Id>> {
        Ok(self
            .store
            .list(RecordKind::VaultKey)?
            .into_iter()
            .filter(|r| crate::hwgate::is_gated(&r.data) && !self.gate_keys.contains_key(&r.id))
            .map(|r| r.id)
            .collect())
    }

    /// `Validation("vault", "hardware key locked")` while a gated vault is
    /// locked (rulings R9 and R11).
    pub(crate) fn refuse_locked_gates(&self) -> Result<()> {
        if self.locked_gates()?.is_empty() {
            Ok(())
        } else {
            Err(locked())
        }
    }

    fn gated_record(&self, vault_id: Id) -> Result<(Record, GatedEnvelope)> {
        let rec = self
            .store
            .get(RecordKind::VaultKey, vault_id)?
            .ok_or(Error::NotFound)?;
        if !crate::hwgate::is_gated(&rec.data) {
            return Err(Error::NotFound);
        }
        let env = GatedEnvelope::decode(&rec.data, vault_id)?;
        Ok((rec, env))
    }

    /// Every gated vault of the store, with its keys (to ask the right key
    /// for the right salt) and whether it is unlocked.
    pub fn gated_vaults(&self) -> Result<Vec<GatedVaultInfo>> {
        let open: Vec<Vault> = if self.gate_keys.is_empty() {
            Vec::new()
        } else {
            self.vaults()?
        };
        let mut out = Vec::new();
        for rec in self.store.list(RecordKind::VaultKey)? {
            if !crate::hwgate::is_gated(&rec.data) {
                continue;
            }
            let env = GatedEnvelope::decode(&rec.data, rec.id)?;
            let unlocked = self.gate_keys.contains_key(&rec.id);
            out.push(GatedVaultInfo {
                vault_id: rec.id,
                slots: env
                    .slots
                    .iter()
                    .map(|s| GateSlotInfo {
                        kind: s.kind,
                        credential_id: s.credential_id.clone(),
                        label: s.label.clone(),
                        salt: s.salt,
                    })
                    .collect(),
                unlocked,
                name: open
                    .iter()
                    .find(|v| v.id == rec.id)
                    .map(|v| v.meta.name.clone()),
            });
        }
        out.sort_by_key(|g| g.vault_id);
        Ok(out)
    }

    /// A new personal vault behind the hardware key `slot`, gated from its
    /// first write (ruling R1). Returns the vault, unlocked for this
    /// session, and its recovery code, to show once.
    pub fn create_gated_vault(
        &mut self,
        meta: VaultMeta,
        slot: NewSlot<'_>,
    ) -> Result<(Vault, RecoveryCode)> {
        let (vault, code) = self.create_vault_gated(Id::new(), None, meta, Some(slot))?;
        Ok((vault, code.ok_or(Error::Crypto)?))
    }

    fn keep_gate(&mut self, vault_id: Id, g: GateKey) -> Result<()> {
        self.gate_keys.insert(vault_id, g);
        // The vault must now open through the verified path; a gate key
        // that does not is dropped again.
        match self.vaults() {
            Ok(v) if v.iter().any(|v| v.id == vault_id) => Ok(()),
            Ok(_) => {
                self.gate_keys.remove(&vault_id);
                Err(Error::NotFound)
            }
            Err(e) => {
                self.gate_keys.remove(&vault_id);
                Err(e)
            }
        }
    }

    /// Unlock gated vault `vault_id` with the PRF output of the key
    /// `credential_id` for its slot's salt.
    pub fn unlock_gate(
        &mut self,
        vault_id: Id,
        credential_id: &[u8],
        prf_output: &[u8],
    ) -> Result<()> {
        let (_, env) = self.gated_record(vault_id)?;
        let g = env.open_with_prf(credential_id, prf_output)?;
        self.keep_gate(vault_id, g)
    }

    /// Unlock gated vault `vault_id` with its recovery code.
    pub fn unlock_gate_with_recovery(&mut self, vault_id: Id, code: &RecoveryCode) -> Result<()> {
        let (_, env) = self.gated_record(vault_id)?;
        let g = env.open_with_recovery(code)?;
        self.keep_gate(vault_id, g)
    }

    /// Forget the gate key of `vault_id`: the vault leaves `vaults()`.
    pub fn lock_gate(&mut self, vault_id: Id) {
        self.gate_keys.remove(&vault_id);
    }

    /// Forget every gate key of this session.
    pub fn lock_all_gates(&mut self) {
        self.gate_keys.clear();
    }

    /// Rewrite the gated key record of an unlocked vault with `change`,
    /// at version + 1, same gate key and vault key.
    fn rewrite_gate<T>(
        &mut self,
        vault_id: Id,
        change: impl FnOnce(&mut GatedEnvelope, &GateKey) -> Result<T>,
    ) -> Result<T> {
        self.writable()?;
        let (rec, mut env) = self.gated_record(vault_id)?;
        let g = self.gate_keys.get(&vault_id).ok_or_else(locked)?;
        let out = change(&mut env, g)?;
        let version = rec.version.checked_add(1).ok_or(Error::Conflict)?;
        let next = Record {
            id: vault_id,
            kind: RecordKind::VaultKey,
            version,
            data: env.encode()?,
        };
        self.store
            .put_all_if_version(vec![(next, Some(rec.version))])?;
        Ok(out)
    }

    /// Register one more hardware key on an unlocked gated vault.
    pub fn add_gate_slot(&mut self, vault_id: Id, slot: NewSlot<'_>) -> Result<()> {
        self.rewrite_gate(vault_id, |env, g| env.add_slot(g, slot))
    }

    /// Forget a hardware key of an unlocked gated vault (never the last).
    /// Older copies of the record still name it: for a lost key, move the
    /// items into a new gated vault (spec ruling R13).
    pub fn remove_gate_slot(&mut self, vault_id: Id, credential_id: &[u8]) -> Result<()> {
        self.rewrite_gate(vault_id, |env, _| env.remove_slot(credential_id))
    }

    /// A new recovery code for an unlocked gated vault; the old one opens
    /// nothing in the current record.
    pub fn renew_gate_recovery(&mut self, vault_id: Id) -> Result<RecoveryCode> {
        self.rewrite_gate(vault_id, |env, g| env.renew_recovery(g))
    }

    /// The gated key record of a vault re-created by a key rotation:
    /// `kem_envelope` under the same gate (ruling R9). `None` for a vault
    /// that is not gated.
    pub(crate) fn regate_for_rotation(
        &self,
        vault_id: Id,
        old_record: &[u8],
        kem_envelope: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        if !crate::hwgate::is_gated(old_record) {
            return Ok(None);
        }
        let env = GatedEnvelope::decode(old_record, vault_id)?;
        let g = self.gate_keys.get(&vault_id).ok_or_else(locked)?;
        Ok(Some(env.regate(g, kem_envelope)?.encode()?))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;
    use crate::account::{Account, NewAccount};
    use crate::crypto::{KdfParams, random_array};
    use crate::model::{FieldValue, Item, ItemType, new_item};
    use crate::repo::DeviceState;
    use crate::store::MemoryStore;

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

    fn store() -> MemoryStore {
        let n = shared();
        let mut store = MemoryStore::new();
        for (kind, data) in [
            (RecordKind::AccountParams, &n.params_record),
            (RecordKind::Keyset, &n.keyset_record),
        ] {
            store
                .put(Record {
                    id: n.account.params.account_id,
                    kind,
                    version: 1,
                    data: data.clone(),
                })
                .unwrap();
        }
        store
    }

    fn unlock(store: MemoryStore) -> Repository<MemoryStore> {
        let n = shared();
        Repository::unlock(store, "pw", &n.secret_key, DeviceState::default()).unwrap()
    }

    fn meta(name: &str) -> VaultMeta {
        VaultMeta {
            name: name.into(),
            icon: "lock".into(),
            color: "red".into(),
            travel_safe: false,
            mcp_access: false,
        }
    }

    const PRF_A: [u8; 32] = [0xA1; 32];
    const PRF_B: [u8; 32] = [0xB2; 32];

    fn key_a() -> NewSlot<'static> {
        NewSlot {
            credential_id: b"cred-a",
            label: "YubiKey A",
            salt: [1; 32],
            prf_output: &PRF_A,
        }
    }

    fn key_b() -> NewSlot<'static> {
        NewSlot {
            credential_id: b"cred-b",
            label: "YubiKey B",
            salt: [2; 32],
            prf_output: &PRF_B,
        }
    }

    fn login(vault: Id, user: &str) -> Item {
        let mut item = new_item(ItemType::Login, vault, "Bank");
        item.field_mut("username").unwrap().value = FieldValue::Text(user.into());
        item
    }

    /// A repo with one plain vault and one gated vault holding one item.
    fn setup() -> (Repository<MemoryStore>, Vault, Vault, RecoveryCode) {
        let mut repo = unlock(store());
        let plain = repo.create_vault(meta("Perso")).unwrap();
        let (gated, code) = repo
            .create_gated_vault(meta("Coffre fort"), key_a())
            .unwrap();
        assert!(gated.is_gated());
        repo.save_item(&gated, login(gated.id, "alice")).unwrap();
        (repo, plain, gated, code)
    }

    fn record_of(repo: &Repository<MemoryStore>, vault: Id, item: Id) -> crate::vault::ItemRecord {
        repo.store
            .list(RecordKind::Item)
            .unwrap()
            .iter()
            .filter_map(|r| {
                let (v, body) = crate::repo::split_item_record(&r.data).ok()?;
                let rec = crate::vault::ItemRecord::decode(body).ok()?;
                (v == vault && rec.item_id == item).then_some(rec)
            })
            .max_by_key(|r| r.version)
            .unwrap()
    }

    fn ids(repo: &Repository<MemoryStore>) -> Vec<Id> {
        repo.vaults().unwrap().iter().map(|v| v.id).collect()
    }

    #[test]
    fn gated_vault_is_hidden_once_locked_without_vault_missing() {
        let (mut repo, plain, gated, _) = setup();
        assert!(ids(&repo).contains(&gated.id));
        repo.lock_gate(gated.id);
        assert_eq!(ids(&repo), vec![plain.id]);
        let info = repo.gated_vaults().unwrap();
        assert_eq!(info.len(), 1);
        assert!(!info[0].unlocked);
        assert_eq!(info[0].name, None);
        assert_eq!(info[0].slots[0].credential_id, b"cred-a");
        assert_eq!(info[0].slots[0].salt, [1; 32]);
    }

    #[test]
    fn a_new_session_sees_it_locked_and_the_key_opens_it() {
        let (repo, _, gated, _) = setup();
        let mut next = unlock(repo.store.clone());
        assert!(!ids(&next).contains(&gated.id));
        assert_eq!(
            next.unlock_gate(gated.id, b"cred-a", &PRF_B).err(),
            Some(crate::hwgate::wrong_key())
        );
        assert!(!ids(&next).contains(&gated.id));
        next.unlock_gate(gated.id, b"cred-a", &PRF_A).unwrap();
        let v = next
            .vaults()
            .unwrap()
            .into_iter()
            .find(|v| v.id == gated.id)
            .unwrap();
        assert!(v.is_gated());
        assert_eq!(v.meta.name, "Coffre fort");
        let items = next.items(&v).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].subtitle(), "alice");
        let info = next.gated_vaults().unwrap();
        assert_eq!(info[0].name.as_deref(), Some("Coffre fort"));
    }

    #[test]
    fn the_recovery_code_opens_it_and_renewal_kills_it() {
        let (repo, _, gated, code) = setup();
        let mut next = unlock(repo.store.clone());
        let typed = RecoveryCode::parse(&code.display()).unwrap();
        next.unlock_gate_with_recovery(gated.id, &typed).unwrap();
        let fresh = next.renew_gate_recovery(gated.id).unwrap();
        let mut third = unlock(next.store.clone());
        assert!(third.unlock_gate_with_recovery(gated.id, &typed).is_err());
        third.unlock_gate_with_recovery(gated.id, &fresh).unwrap();
    }

    #[test]
    fn a_second_key_opens_it_and_the_last_key_stays() {
        let (mut repo, _, gated, _) = setup();
        repo.add_gate_slot(gated.id, key_b()).unwrap();
        let mut next = unlock(repo.store.clone());
        next.unlock_gate(gated.id, b"cred-b", &PRF_B).unwrap();
        next.remove_gate_slot(gated.id, b"cred-a").unwrap();
        assert!(next.remove_gate_slot(gated.id, b"cred-b").is_err());
        let mut third = unlock(next.store.clone());
        assert_eq!(
            third.unlock_gate(gated.id, b"cred-a", &PRF_A).err(),
            Some(Error::NotFound)
        );
    }

    #[test]
    fn slot_changes_need_the_gate_unlocked() {
        let (mut repo, _, gated, _) = setup();
        repo.lock_gate(gated.id);
        assert_eq!(repo.add_gate_slot(gated.id, key_b()).err(), Some(locked()));
        assert_eq!(repo.renew_gate_recovery(gated.id).err(), Some(locked()));
    }

    #[test]
    fn locked_gate_refuses_the_restore_epoch() {
        let (mut repo, _, gated, _) = setup();
        repo.lock_gate(gated.id);
        assert_eq!(
            repo.issue_restore_epoch(crate::epoch::EpochReason::Restore)
                .err(),
            Some(locked())
        );
    }

    #[test]
    fn moving_into_a_gated_vault_takes_a_fresh_item_key() {
        let (mut repo, plain, gated, _) = setup();
        let item = login(plain.id, "bob");
        let id = item.id;
        repo.save_item(&plain, item).unwrap();
        let before = record_of(&repo, plain.id, id);
        repo.move_item(id, &plain, &gated).unwrap();
        let after = record_of(&repo, gated.id, id);
        // Same item, a wrapped key that the old vault key cannot explain:
        // compare the item keys themselves.
        let old_key = plain.item_key_for_tests(&before);
        let new_key = gated.item_key_for_tests(&after);
        assert_ne!(old_key, new_key);
        assert!(repo.items(&gated).unwrap().iter().any(|i| i.id == id));
    }

    #[test]
    fn gated_vault_cannot_be_shared() {
        let (mut repo, _, gated, _) = setup();
        let refused = Error::Validation(ValidationError {
            field: "vault".into(),
            reason: "hardware key vault",
        });
        assert_eq!(repo.share_vault(&gated, 1_700_000_000).err(), Some(refused));
    }

    #[test]
    fn the_store_only_ever_holds_the_gated_envelope() {
        let (repo, _, gated, _) = setup();
        let rec = repo
            .store
            .get(RecordKind::VaultKey, gated.id)
            .unwrap()
            .unwrap();
        assert!(crate::hwgate::is_gated(&rec.data));
        assert_eq!(rec.version, 1);
    }

    #[test]
    fn rotation_regates_only_with_the_gate_unlocked() {
        let (mut repo, plain, gated, _) = setup();
        let rec = repo
            .store
            .get(RecordKind::VaultKey, gated.id)
            .unwrap()
            .unwrap();
        let plain_rec = repo
            .store
            .get(RecordKind::VaultKey, plain.id)
            .unwrap()
            .unwrap();
        assert_eq!(
            repo.regate_for_rotation(plain.id, &plain_rec.data, b"new")
                .unwrap(),
            None
        );
        let next = repo
            .regate_for_rotation(gated.id, &rec.data, b"new kem envelope")
            .unwrap()
            .unwrap();
        let env = GatedEnvelope::decode(&next, gated.id).unwrap();
        let g = env.open_with_prf(b"cred-a", &PRF_A).unwrap();
        assert_eq!(&env.inner_envelope(&g).unwrap()[..], b"new kem envelope");
        repo.lock_gate(gated.id);
        assert_eq!(
            repo.regate_for_rotation(gated.id, &rec.data, b"x").err(),
            Some(locked())
        );
        assert_eq!(repo.refuse_locked_gates().err(), Some(locked()));
    }
}
