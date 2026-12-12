//! High-security vaults behind a hardware key (OP-17) over the UniFFI
//! surface. Swift asks the security key for its PRF output and hands it
//! over for one call; the gate key, the slot keys and the vault key stay in
//! Rust. The PRF outputs and recovery codes handed over are wiped when the
//! call returns.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use onepass_core::crypto::random_array;
use onepass_core::hwgate::{NewSlot, RecoveryCode};
use onepass_core::repo::hwgate::GatedVaultInfo;
use zeroize::Zeroizing;

use crate::convert::{id_hex, meta_to_core, parse_id, vault_to_ffi};
use crate::error::{OnePassError, invalid};
use crate::session::Session;
use crate::types::{FfiVault, FfiVaultMeta};

/// One hardware key registered on a gated vault: what to ask it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGateKey {
    pub credential_id: Vec<u8>,
    pub label: String,
    /// The PRF input (32 bytes) to ask this key for.
    pub salt: Vec<u8>,
}

/// A gated vault on this account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGatedVault {
    pub vault_id: String,
    pub keys: Vec<FfiGateKey>,
    pub unlocked: bool,
    /// Known once unlocked.
    pub name: Option<String>,
}

/// A new gated vault and its recovery code, to show once.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiGatedVaultCreated {
    pub vault: FfiVault,
    pub recovery_code: String,
}

impl std::fmt::Debug for FfiGatedVaultCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiGatedVaultCreated")
            .field("vault", &self.vault)
            .field("recovery_code", &"[redacted]")
            .finish()
    }
}

fn info_to_ffi(g: GatedVaultInfo) -> FfiGatedVault {
    FfiGatedVault {
        vault_id: id_hex(g.vault_id),
        keys: g
            .slots
            .into_iter()
            .map(|s| FfiGateKey {
                credential_id: s.credential_id,
                label: s.label,
                salt: s.salt.to_vec(),
            })
            .collect(),
        unlocked: g.unlocked,
        name: g.name,
    }
}

fn salt_of(salt: &[u8]) -> Result<[u8; 32], OnePassError> {
    salt.try_into().map_err(|_| invalid("salt"))
}

/// A fresh random PRF salt for a new key slot (32 bytes).
#[uniffi::export]
pub fn new_gate_salt() -> Result<Vec<u8>, OnePassError> {
    Ok(random_array::<32>()?.to_vec())
}

#[uniffi::export]
impl Session {
    /// Every gated vault of this account, locked or not, with its keys.
    pub fn gated_vaults(&self) -> Result<Vec<FfiGatedVault>, OnePassError> {
        self.with(|repo| Ok(repo.gated_vaults()?.into_iter().map(info_to_ffi).collect()))
    }

    /// A new vault behind the hardware key `credential_id`, whose PRF output
    /// for `salt` is `prf_output`. Unlocked for this session.
    pub fn create_gated_vault(
        &self,
        meta: FfiVaultMeta,
        credential_id: Vec<u8>,
        label: String,
        salt: Vec<u8>,
        prf_output: Vec<u8>,
    ) -> Result<FfiGatedVaultCreated, OnePassError> {
        let prf = Zeroizing::new(prf_output);
        let salt = salt_of(&salt)?;
        self.with(|repo| {
            let (v, code) = repo.create_gated_vault(
                meta_to_core(&meta),
                NewSlot {
                    credential_id: &credential_id,
                    label: &label,
                    salt,
                    prf_output: &prf[..],
                },
            )?;
            Ok(FfiGatedVaultCreated {
                vault: vault_to_ffi(&v, 0, None),
                recovery_code: code.display().to_string(),
            })
        })
    }

    /// Unlock a gated vault with a hardware key's PRF output.
    pub fn unlock_gated_vault(
        &self,
        vault_id: String,
        credential_id: Vec<u8>,
        prf_output: Vec<u8>,
    ) -> Result<(), OnePassError> {
        let id = parse_id(&vault_id)?;
        let prf = Zeroizing::new(prf_output);
        self.with(|repo| Ok(repo.unlock_gate(id, &credential_id, &prf[..])?))
    }

    /// Unlock a gated vault with its recovery code (spaces, dashes and
    /// case ignored).
    pub fn unlock_gated_vault_with_recovery(
        &self,
        vault_id: String,
        recovery_code: String,
    ) -> Result<(), OnePassError> {
        let id = parse_id(&vault_id)?;
        let typed = Zeroizing::new(recovery_code);
        let code = RecoveryCode::parse(typed.as_str())?;
        self.with(|repo| Ok(repo.unlock_gate_with_recovery(id, &code)?))
    }

    /// Lock one gated vault again.
    pub fn lock_gated_vault(&self, vault_id: String) -> Result<(), OnePassError> {
        let id = parse_id(&vault_id)?;
        self.with(|repo| {
            repo.lock_gate(id);
            Ok(())
        })
    }

    /// Lock every gated vault of this session.
    pub fn lock_all_gated_vaults(&self) -> Result<(), OnePassError> {
        self.with(|repo| {
            repo.lock_all_gates();
            Ok(())
        })
    }

    /// Register one more hardware key on an unlocked gated vault.
    pub fn add_gate_key(
        &self,
        vault_id: String,
        credential_id: Vec<u8>,
        label: String,
        salt: Vec<u8>,
        prf_output: Vec<u8>,
    ) -> Result<(), OnePassError> {
        let id = parse_id(&vault_id)?;
        let prf = Zeroizing::new(prf_output);
        let salt = salt_of(&salt)?;
        self.with(|repo| {
            Ok(repo.add_gate_slot(
                id,
                NewSlot {
                    credential_id: &credential_id,
                    label: &label,
                    salt,
                    prf_output: &prf[..],
                },
            )?)
        })
    }

    /// Forget a hardware key of an unlocked gated vault (never the last).
    pub fn remove_gate_key(
        &self,
        vault_id: String,
        credential_id: Vec<u8>,
    ) -> Result<(), OnePassError> {
        let id = parse_id(&vault_id)?;
        self.with(|repo| Ok(repo.remove_gate_slot(id, &credential_id)?))
    }

    /// A new recovery code for an unlocked gated vault (the old one stops
    /// working), to show once.
    pub fn renew_gate_recovery(&self, vault_id: String) -> Result<String, OnePassError> {
        let id = parse_id(&vault_id)?;
        self.with(|repo| Ok(repo.renew_gate_recovery(id)?.display().to_string()))
    }
}
