import Foundation
import OnePassCore
import Testing

@testable import VaultKit

/// OP-42: the Apple Watch as a presence key. The policy only decides; nothing in it unlocks.
@Suite("Watch presence policy")
struct WatchPresencePolicyTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let policy = WatchPresencePolicy()

    /// Worn, unlocked, 0.6 m away, a heart rate sample two minutes old, observed just now.
    func good(_ change: (inout WatchPresenceSignal) -> Void = { _ in }) -> WatchPresenceSignal {
        var signal = WatchPresenceSignal(
            wornAndUnlocked: true, distance: 0.6, heartRateSampleAt: now.addingTimeInterval(-120),
            heartRateAbnormal: false, observedAt: now.addingTimeInterval(-2))
        change(&signal)
        return signal
    }

    func decide(
        _ signal: WatchPresenceSignal?, tier: PresenceTier = .ordinary, enabled: Bool = true, keyShare: Bool = true
    ) -> PresenceDecision {
        policy.decide(enabled: enabled, signal: signal, tier: tier, keyShareAvailable: keyShare, now: now)
    }

    @Test func everythingRightFillsSilently() {
        #expect(decide(good()) == .silent)
    }

    /// Off by default, and off means Face ID or Touch ID as today, whatever the Watch says.
    @Test func offAsksBiometrics() {
        #expect(decide(good(), enabled: false) == .askBiometrics(.disabled))
        #expect(!VaultSettings(defaults: UserDefaults(suiteName: "presence-\(UUID())")!).watchPresence)
    }

    /// Cards, bank accounts, identity papers, seed phrases: always Face ID or Touch ID.
    @Test func sensitiveTierAlwaysAsks() {
        #expect(decide(good(), tier: .sensitive) == .askBiometrics(.sensitive))
    }

    @Test func noSignalAsks() {
        #expect(decide(nil) == .askBiometrics(.noSignal))
    }

    @Test func staleSignalAsks() {
        #expect(decide(good { $0.observedAt = now.addingTimeInterval(-31) }) == .askBiometrics(.stale))
        #expect(decide(good { $0.observedAt = now.addingTimeInterval(-30) }) == .silent)
    }

    /// A signal from the future (a clock moved back on one side) is not fresh.
    @Test func signalFromTheFutureAsks() {
        #expect(decide(good { $0.observedAt = now.addingTimeInterval(10) }) == .askBiometrics(.stale))
    }

    @Test func notWornAsks() {
        #expect(decide(good { $0.wornAndUnlocked = false }) == .askBiometrics(.notWorn))
    }

    /// Unknown distance (no UWB) is never read as near.
    @Test func farOrUnknownDistanceAsks() {
        #expect(decide(good { $0.distance = 1.6 }) == .askBiometrics(.tooFar))
        #expect(decide(good { $0.distance = nil }) == .askBiometrics(.tooFar))
        #expect(decide(good { $0.distance = 1.5 }) == .silent)
    }

    /// Heart rate is liveness only: a recent sample is required, its value is not a gate.
    @Test func missingOrOldHeartRateAsks() {
        #expect(decide(good { $0.heartRateSampleAt = nil }) == .askBiometrics(.noLiveness))
        #expect(decide(good { $0.heartRateSampleAt = now.addingTimeInterval(-601) }) == .askBiometrics(.noLiveness))
    }

    /// Duress hint: falls back to Face ID, never locks out.
    @Test func abnormalHeartRateFallsBackToBiometrics() {
        #expect(decide(good { $0.heartRateAbnormal = true }) == .askBiometrics(.duress))
    }

    /// Without the Watch's key share on this device, presence alone opens nothing.
    @Test func noKeyShareAsks() {
        #expect(decide(good(), keyShare: false) == .askBiometrics(.noKeyShare))
    }

    // MARK: - Lock when the Watch goes away

    @Test func sessionOpenedByPresenceLocksWhenTheWatchLeaves() {
        func lock(_ s: WatchPresenceSignal?) -> Bool {
            policy.shouldLock(enabled: true, openedByPresence: true, signal: s, now: now)
        }
        #expect(!lock(good()))
        #expect(lock(good { $0.wornAndUnlocked = false }))
        #expect(lock(good { $0.distance = 3 }))
        #expect(lock(good { $0.observedAt = now.addingTimeInterval(-31) }))
        #expect(lock(nil))
    }

    /// A session opened with the password or Face ID never locks because of the Watch, and an
    /// abnormal heart rate never locks anything.
    @Test func otherSessionsAndDuressNeverLock() {
        #expect(!policy.shouldLock(enabled: true, openedByPresence: false, signal: nil, now: now))
        #expect(!policy.shouldLock(enabled: false, openedByPresence: true, signal: nil, now: now))
        #expect(!policy.shouldLock(
            enabled: true, openedByPresence: true, signal: good { $0.heartRateAbnormal = true }, now: now))
    }

    // MARK: - Tiers

    @Test(arguments: [FfiItemType.login, .password, .email])
    func ordinaryLogins(type: FfiItemType) {
        #expect(PresenceTier(itemType: type, reprompt: false) == .ordinary)
        #expect(PresenceTier(itemType: type, reprompt: true) == .sensitive)
    }

    @Test(arguments: [
        FfiItemType.creditCard, .bankAccount, .cryptoWallet, .identity, .idCard, .passport, .driverLicense,
        .socialSecurityNumber, .medicalRecord, .sshKey, .apiCredential, .secureNote, .document, .server,
    ])
    func everythingElseIsSensitive(type: FfiItemType) {
        #expect(PresenceTier(itemType: type, reprompt: false) == .sensitive)
    }
}
