import Foundation
import LocalAuthentication
import Synchronization
import Testing

@testable import VaultKit

/// OP-41: unlocking the Mac with an Apple Watch (`.deviceOwnerAuthenticationWithBiometricsOrCompanion`).
@Suite("Apple Watch unlock on the Mac")
struct WatchUnlockTests {
    let auk = Data(repeating: 0xAB, count: 32)
    let account = "acct-watch"

    /// `kLAErrorCompanionNotAvailable` (-11): no paired Watch nearby, Watch locked or off the wrist.
    static let companionNotAvailable = -11

    @Test func companionNotAvailableIsClassified() {
        let error = NSError(domain: LAError.errorDomain, code: Self.companionNotAvailable)
        #expect(SecureEnclaveKeyring.classify(error) == .companionUnavailable)
    }

    /// The Secure Enclave wraps the LocalAuthentication answer: the nested code still counts.
    @Test func nestedCompanionNotAvailableIsClassified() {
        let inner = NSError(domain: LAError.errorDomain, code: Self.companionNotAvailable)
        let outer = NSError(domain: NSOSStatusErrorDomain, code: -26276, userInfo: [NSUnderlyingErrorKey: inner])
        #expect(SecureEnclaveKeyring.classify(outer) == .companionUnavailable)
    }

    /// A Watch away from the Mac says nothing about the key: one password, the enrollment stays, no
    /// refresh (the key is fine), and the Watch works again once it is back.
    @Test func watchAwayAsksPasswordAndKeepsTheKey() async throws {
        let keyring = FakeEnclaveKeyring()
        let unlock = BiometricUnlock(keyring: keyring, keychain: InMemoryKeychain(), clock: FakeClock())
        try unlock.enroll(auk: auk, accountID: account, allowWatch: true)
        keyring.failNextDecrypt(with: .companionUnavailable)
        await #expect(throws: BiometricError.passwordRequired(reason: .companionUnavailable)) {
            _ = try await unlock.unlock(accountID: account, prompt: "x")
        }
        #expect(unlock.isEnrolled(accountID: account))
        #expect(!unlock.needsRefresh(accountID: account))
        #expect(try await unlock.unlock(accountID: account, prompt: "x") == auk)
    }

    @Test func watchAwayHasItsOwnMessage() {
        let message = PasswordReason.companionUnavailable.message
        #expect(!message.isEmpty)
        #expect(message != PasswordReason.unverified.message)
    }

    /// Availability: Touch ID alone as before; with the Watch allowed, a paired Watch is enough (a Mac
    /// mini, or a closed MacBook on an external keyboard), even when it is not nearby right now (the
    /// unlock then says the Watch was not found instead of hiding the button).
    @Test(arguments: [
        // secureEnclave, biometry, allowWatch, watchPaired, expected
        (true, true, false, false, true),
        (true, true, true, false, true),
        (true, false, false, true, false),
        (true, false, true, true, true),
        (true, false, true, false, false),
        (false, true, true, true, false),
    ] as [(Bool, Bool, Bool, Bool, Bool)])
    func availabilityTable(secureEnclave: Bool, biometry: Bool, allowWatch: Bool, watchPaired: Bool, expected: Bool) {
        #expect(
            SecureEnclaveKeyring.isAvailable(
                secureEnclave: secureEnclave, biometry: biometry, allowWatch: allowWatch, watchPaired: watchPaired)
                == expected)
    }

    /// The setting is read at each check, not when the environment was built: turning the Watch on in
    /// Réglages takes effect without relaunching the app.
    @Test func allowWatchFollowsTheSetting() {
        let flag = Mutex(false)
        let keyring = SecureEnclaveKeyring(accessGroup: nil, allowWatch: { flag.withLock { $0 } })
        #expect(!keyring.allowWatch)
        flag.withLock { $0 = true }
        #expect(keyring.allowWatch)
    }

    /// The Watch row of Réglages shows when a Watch is paired, even without Touch ID.
    @Test func canOfferWatchFollowsThePairedWatch() {
        let paired = BiometricUnlock(
            keyring: FakeEnclaveKeyring(available: false, watchPaired: true), keychain: InMemoryKeychain(),
            clock: FakeClock())
        let none = BiometricUnlock(
            keyring: FakeEnclaveKeyring(available: true, watchPaired: false), keychain: InMemoryKeychain(),
            clock: FakeClock())
        #expect(paired.canOfferWatch)
        #expect(!none.canOfferWatch)
    }

    /// An unsigned build cannot keep the key: no Watch row either.
    @Test func noWatchOfferWithoutAKeychain() {
        let unsigned = BiometricUnlock(
            keyring: FakeEnclaveKeyring(available: false, storesKeys: false, watchPaired: true),
            keychain: InMemoryKeychain(), clock: FakeClock())
        #expect(!unsigned.canOfferWatch)
    }

    /// The lock screen says the Watch was not found, instead of the generic password line, and the
    /// enrollment stays for the next try.
    @MainActor @Test func sessionSaysTheWatchWasNotFound() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        try await session.enrollBiometrics(password: testPassword)
        session.lock()
        h.keyring.failNextDecrypt(with: .companionUnavailable)
        await #expect(throws: VaultError.other(PasswordReason.companionUnavailable.message)) {
            try await session.unlockWithBiometrics()
        }
        #expect(session.state == .locked)
        #expect(session.canUseBiometrics)
        try await session.unlockWithBiometrics()
        #expect(session.state == .unlocked)
    }
}
