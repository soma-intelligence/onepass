import Foundation
import Testing

@testable import VaultKit

/// Spec 2026-12-05 password-only join (OP-43): every Secret Key copy in iCloud Keychain is listed with
/// its label, whatever the account's sync home; an organisation can turn the copy off.
@MainActor
struct PasswordOnlyJoinTests {
    private static let orgID = "0123456789abcdef0123456789abcdef"
    private static let orgKind = FfiAccountKind.managed(serverUrl: "https://org.example.test", orgId: orgID)

    /// The second device: the first one's store (what a fetch brings), its own keychain, the same
    /// iCloud Keychain.
    private func secondDevice(from first: SessionHarness, synced: InMemorySyncedSecretKeys) throws -> SessionHarness {
        let second = try SessionHarness(syncedSecretKeys: synced)
        for suffix in ["", "-wal", "-shm"] {
            let source = URL(fileURLWithPath: first.environment.databaseURL.path + suffix)
            guard FileManager.default.fileExists(atPath: source.path) else { continue }
            try FileManager.default.copyItem(
                at: source, to: URL(fileURLWithPath: second.environment.databaseURL.path + suffix))
        }
        return second
    }

    @Test func everyCopyIsListedWithItsLabelAndNoKeyRead() async throws {
        let synced = InMemorySyncedSecretKeys()
        let personal = try SessionHarness(syncedSecretKeys: synced)
        let org = try SessionHarness(syncedSecretKeys: synced)
        defer {
            personal.cleanUp()
            org.cleanUp()
        }
        _ = try await personal.makeSession().createAccount(password: testPassword, displayName: "Quentin", mode: .personal)
        let orgSession = org.makeSession()
        orgSession.syncedKeyAccount = SyncedKeyAccount(kind: Self.orgKind, label: "Soma Labs")
        _ = try await orgSession.createAccount(password: testPassword, displayName: "Quentin", mode: .personal)

        let joining = try SessionHarness(syncedSecretKeys: synced)
        defer { joining.cleanUp() }
        // Nothing in the new device's store: the list does not depend on finding the account first.
        let found = joining.makeSession().iCloudKeychainAccounts()
        #expect(found.count == 2)
        let first = try #require(found.first)
        #expect(first.accountID == personal.settings.accountID)
        #expect(first.label.kind == .personal)
        #expect(first.label.owner == "Quentin")
        #expect(first.label.syncHome == .iCloud)
        let second = try #require(found.last)
        #expect(second.accountID == org.settings.accountID)
        #expect(second.label == SyncedSecretKeyLabel(
            owner: "Quentin", kind: .org, orgName: "Soma Labs", orgID: Self.orgID,
            server: "https://org.example.test", syncHome: .mailbox))
    }

    @Test func aCopyWithoutLabelReadsAsPersonal() async throws {
        let synced = InMemorySyncedSecretKeys()
        let first = try SessionHarness(syncedSecretKeys: synced)
        defer { first.cleanUp() }
        let session = first.makeSession()
        let key = try await session.createAccount(password: testPassword, displayName: "Camille", mode: .personal)
        let accountID = try #require(first.settings.accountID)
        // As a build before the label wrote it: the first name alone.
        synced.writeLegacy(accountID: accountID, Data(key.utf8), owner: "Camille")
        session.lock()
        await session.waitForReleasedSessions()

        let second = try secondDevice(from: first, synced: synced)
        defer { second.cleanUp() }
        let joining = second.makeSession()
        let found = joining.iCloudKeychainAccounts()
        #expect(found == [SyncedSecretKeyEntry(accountID: accountID, label: .legacy(owner: "Camille"))])
        #expect(found.first?.label.kind == .personal)
        #expect(found.first?.label.syncHome == .unknown)
        try await joining.restoreFromICloudKeychain(accountID: accountID, password: SecretBytes(utf8: testPassword))
        #expect(joining.state == .unlocked)
        // The unlock writes the label beside the copy.
        #expect(try synced.label(accountID: accountID)?.syncHome == .iCloud)
    }

    @Test func theChosenAccountJoinsWithItsPassword() async throws {
        let synced = InMemorySyncedSecretKeys()
        let other = try SessionHarness(syncedSecretKeys: synced)
        let first = try SessionHarness(syncedSecretKeys: synced)
        defer {
            other.cleanUp()
            first.cleanUp()
        }
        _ = try await other.makeSession().createAccount(password: "Autre mot de passe 99 !", displayName: "Léa", mode: .personal)
        let session = first.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "Camille", mode: .personal)
        try await addItem(session, title: "Projet Atlas")
        session.lock()
        await session.waitForReleasedSessions()
        let accountID = try #require(first.settings.accountID)

        let second = try secondDevice(from: first, synced: synced)
        defer { second.cleanUp() }
        let joining = second.makeSession()
        #expect(joining.iCloudKeychainAccounts().count == 2)
        await #expect(throws: VaultError.wrongPassword) {
            try await joining.restoreFromICloudKeychain(accountID: accountID, password: SecretBytes(utf8: "faux"))
        }
        #expect(try SecretKeyVault(keychain: second.keychain).contains(accountID: accountID) == false)
        try await joining.restoreFromICloudKeychain(accountID: accountID, password: SecretBytes(utf8: testPassword))
        #expect(joining.summaries.map(\.title) == ["Projet Atlas"])
        #expect(!joining.needsSecretKey)
    }

    /// The mailbox path reads the key once the user picked the account, then restores with it.
    @Test func restoreWithTheKeyBytes() async throws {
        let synced = InMemorySyncedSecretKeys()
        let first = try SessionHarness(syncedSecretKeys: synced)
        defer { first.cleanUp() }
        let session = first.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        session.lock()
        await session.waitForReleasedSessions()
        let accountID = try #require(first.settings.accountID)

        let second = try secondDevice(from: first, synced: synced)
        defer { second.cleanUp() }
        let joining = second.makeSession()
        #expect(throws: VaultError.self) { _ = try joining.iCloudKeychainSecretKey(accountID: "ffffffffffffffffffffffffffffffff") }
        let key = try joining.iCloudKeychainSecretKey(accountID: accountID)
        defer { key.wipe() }
        try await joining.restore(secretKeyBytes: key, password: SecretBytes(utf8: testPassword))
        #expect(joining.state == .unlocked)
    }

    @Test func orgPolicyOffDeletesTheCopyAndKeepsItOff() async throws {
        let synced = InMemorySyncedSecretKeys()
        let h = try SessionHarness(syncedSecretKeys: synced)
        defer { h.cleanUp() }
        let session = h.makeSession()
        session.syncedKeyAccount = SyncedKeyAccount(kind: Self.orgKind, label: "Soma Labs")
        _ = try await session.createAccount(password: testPassword, displayName: "Quentin", mode: .personal)
        let accountID = try #require(h.settings.accountID)
        // On by default for an organisation account.
        #expect(synced.accountIDs == [accountID])

        session.applyOrgSecretKeyCopyPolicy(allowed: false)
        #expect(synced.accountIDs.isEmpty)
        #expect(h.settings.orgSecretKeyCopyAllowed == false)
        session.lock()
        await session.waitForReleasedSessions()
        let again = h.makeSession()
        again.syncedKeyAccount = session.syncedKeyAccount
        try await again.unlock(password: testPassword)
        #expect(synced.accountIDs.isEmpty)

        // A copy another device wrote before it learnt the policy goes at the next unlock.
        let key = try #require(try SecretKeyVault(keychain: h.keychain).loadBytes(accountID: accountID))
        try key.withData { try synced.write(accountID: accountID, $0, label: .legacy(owner: nil)) }
        key.wipe()
        again.lock()
        await again.waitForReleasedSessions()
        let third = h.makeSession()
        third.syncedKeyAccount = session.syncedKeyAccount
        try await third.unlock(password: testPassword)
        #expect(synced.accountIDs.isEmpty)

        // Back on: the next unlock writes it.
        third.applyOrgSecretKeyCopyPolicy(allowed: true)
        third.lock()
        await third.waitForReleasedSessions()
        let fourth = h.makeSession()
        fourth.syncedKeyAccount = session.syncedKeyAccount
        try await fourth.unlock(password: testPassword)
        #expect(synced.accountIDs == [accountID])
    }

    /// The organisation policy never touches a personal account.
    @Test func orgPolicyIgnoresPersonalAccounts() async throws {
        let synced = InMemorySyncedSecretKeys()
        let h = try SessionHarness(syncedSecretKeys: synced)
        defer { h.cleanUp() }
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        session.applyOrgSecretKeyCopyPolicy(allowed: false)
        #expect(synced.accountIDs.count == 1)
    }

    @Test func sharedDeviceWritesNothingForAnyKind() async throws {
        let synced = InMemorySyncedSecretKeys()
        let personal = try SessionHarness(syncedSecretKeys: synced)
        let org = try SessionHarness(syncedSecretKeys: synced)
        defer {
            personal.cleanUp()
            org.cleanUp()
        }
        _ = try await personal.makeSession().createAccount(password: testPassword, displayName: "", mode: .shared)
        let orgSession = org.makeSession()
        orgSession.syncedKeyAccount = SyncedKeyAccount(kind: Self.orgKind, label: "Soma Labs")
        _ = try await orgSession.createAccount(password: testPassword, displayName: "", mode: .shared)
        #expect(synced.accountIDs.isEmpty)
        #expect(try synced.entries().isEmpty)
    }

    @Test func labelReadsForwardAndBackward() {
        let label = SyncedSecretKeyLabel(
            owner: "Quentin", kind: .org, orgName: "Soma Labs", orgID: Self.orgID, server: "https://org.example.test",
            syncHome: .mailbox)
        #expect(SyncedSecretKeyLabel.decode(comment: label.encoded, generic: Data("Quentin".utf8)) == label)
        // A later version with values this build does not know: personal, unknown home, names kept.
        let later = #"{"v":2,"owner":"Léa","kind":"family","sync":"satellite","extra":1}"#
        let read = SyncedSecretKeyLabel.decode(comment: later, generic: nil)
        #expect(read == SyncedSecretKeyLabel(owner: "Léa", kind: .personal, syncHome: .unknown))
        // Not JSON, or nothing: the legacy name alone.
        #expect(SyncedSecretKeyLabel.decode(comment: "n'importe quoi", generic: Data("Camille".utf8)) == .legacy(owner: "Camille"))
        #expect(SyncedSecretKeyLabel.decode(comment: nil, generic: Data()) == .legacy(owner: nil))
    }

    @Test func listedPersonalFirstThenByName() {
        let entries = [
            SyncedSecretKeyEntry(accountID: "b", label: SyncedSecretKeyLabel(owner: "Q", kind: .org, orgName: "Zeta")),
            SyncedSecretKeyEntry(accountID: "c", label: SyncedSecretKeyLabel(owner: "Quentin")),
            SyncedSecretKeyEntry(accountID: "a", label: SyncedSecretKeyLabel(owner: "Q", kind: .org, orgName: "Acme")),
        ]
        #expect(SyncedSecretKeyEntry.listed(entries).map(\.accountID) == ["c", "a", "b"])
    }

    @Test func accountIDShape() {
        #expect(SyncedSecretKeyEntry.isAccountID(Self.orgID))
        #expect(!SyncedSecretKeyEntry.isAccountID("0123456789ABCDEF0123456789abcdef"))
        #expect(!SyncedSecretKeyEntry.isAccountID("short"))
    }
}
