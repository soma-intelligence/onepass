import Foundation
import OnePassCore

/// High-security vaults behind a hardware key (OP-17, spec
/// `docs/superpowers/specs/2026-12-04-hardware-key-vault-design.md`).
///
/// The app asks the security key for its PRF output (`HardwareKeyPRF`) and hands it to one of these
/// calls; the core derives the slot key, opens the gate and keeps the gate key in memory for this
/// session only. Locking the session drops every gate. A gated vault whose gate is locked is absent
/// from `allVaults`; `gatedVaults()` lists it with the keys that open it.
extension VaultSession {
    /// Every gated vault of the account, locked or not, with the keys (credential, salt) that open it.
    public func gatedVaults() async throws -> [FfiGatedVault] {
        try await read { try $0.gatedVaults() }
    }

    /// A new vault behind the key that answered `assertion`. Returns the recovery code, to show once.
    public func createGatedVault(_ meta: FfiVaultMeta, key: HardwareKeyAssertion) async throws -> String {
        let created = try await write {
            try $0.createGatedVault(
                meta: meta, credentialId: key.credentialID, label: key.label, salt: key.salt,
                prfOutput: key.prfOutput)
        }
        return created.recoveryCode
    }

    /// Opens a gated vault with the key that answered `assertion`; the vault joins `allVaults`.
    public func unlockGatedVault(id: String, key: HardwareKeyAssertion) async throws {
        _ = try await write {
            try $0.unlockGatedVault(vaultId: id, credentialId: key.credentialID, prfOutput: key.prfOutput)
        }
    }

    /// Opens a gated vault with its recovery code (case, spaces and dashes ignored).
    public func unlockGatedVault(id: String, recoveryCode: String) async throws {
        _ = try await write { try $0.unlockGatedVaultWithRecovery(vaultId: id, recoveryCode: recoveryCode) }
    }

    /// Locks one gated vault again: it leaves `allVaults`.
    public func lockGatedVault(id: String) async throws {
        _ = try await write { try $0.lockGatedVault(vaultId: id) }
    }

    /// Locks every gated vault (background, idle timer).
    public func lockAllGatedVaults() async throws {
        _ = try await write { try $0.lockAllGatedVaults() }
    }

    /// Registers one more key on an unlocked gated vault.
    public func addGateKey(vaultID: String, key: HardwareKeyAssertion) async throws {
        _ = try await write {
            try $0.addGateKey(
                vaultId: vaultID, credentialId: key.credentialID, label: key.label, salt: key.salt,
                prfOutput: key.prfOutput)
        }
    }

    /// Forgets a key of an unlocked gated vault. The last key is refused by the core.
    public func removeGateKey(vaultID: String, credentialID: Data) async throws {
        _ = try await write { try $0.removeGateKey(vaultId: vaultID, credentialId: credentialID) }
    }

    /// A new recovery code for an unlocked gated vault; the old one stops working. Show it once.
    public func renewGateRecovery(vaultID: String) async throws -> String {
        try await write { try $0.renewGateRecovery(vaultId: vaultID) }
    }
}
