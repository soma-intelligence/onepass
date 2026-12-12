import Foundation
import Testing

@testable import VaultKit

/// High-security vault behind a hardware key (OP-17) through `VaultSession`, with a PRF output made
/// up by the test in place of a real security key.
@MainActor
@Suite("Hardware-key vault")
struct HardwareKeyVaultTests {
    private static let key = HardwareKeyAssertion(
        credentialID: Data("cred-a".utf8), label: "YubiKey 5C", salt: Data(repeating: 1, count: 32),
        prfOutput: Data(repeating: 0xA1, count: 32))

    @Test func createLockUnlockWithKeyAndRecoveryCode() async throws {
        let harness = try SessionHarness()
        defer { harness.cleanUp() }
        let session = harness.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)

        let code = try await session.createGatedVault(
            FfiVaultMeta(name: "Coffre fort", icon: "lock", color: "red", travelSafe: false, mcpAccess: false),
            key: Self.key)
        #expect(code.count == 39)
        let gated = try #require(session.allVaults.first { $0.meta.name == "Coffre fort" })
        try await addItem(session, title: "Banque", vaultID: gated.id)

        try await session.lockGatedVault(id: gated.id)
        #expect(!session.allVaults.contains { $0.id == gated.id })
        let listed = try await session.gatedVaults()
        #expect(listed.count == 1 && !listed[0].unlocked && listed[0].name == nil)
        #expect(listed[0].keys.first?.salt == Self.key.salt)

        let wrong = HardwareKeyAssertion(
            credentialID: Self.key.credentialID, label: "", salt: Self.key.salt,
            prfOutput: Data(repeating: 0xB2, count: 32))
        await #expect(throws: (any Error).self) { try await session.unlockGatedVault(id: gated.id, key: wrong) }
        #expect(!session.allVaults.contains { $0.id == gated.id })

        try await session.unlockGatedVault(id: gated.id, key: Self.key)
        #expect(session.summaries.contains { $0.title == "Banque" })

        try await session.lockAllGatedVaults()
        try await session.unlockGatedVault(id: gated.id, recoveryCode: code.lowercased())
        #expect(session.allVaults.contains { $0.id == gated.id })
    }

    @Test func prfOutputMustBe32Bytes() {
        #expect(prfBytes(Data(repeating: 1, count: 32)) != nil)
        #expect(prfBytes(Data(repeating: 1, count: 31)) == nil)
        #expect(prfBytes(nil) == nil)
    }
}
