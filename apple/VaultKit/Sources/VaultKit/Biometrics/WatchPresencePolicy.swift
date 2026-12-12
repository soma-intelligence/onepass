import Foundation
import OnePassCore

/// OP-42: what the Apple Watch reports about its wearer, as the host device last received it
/// (design: docs/superpowers/specs/2026-12-04-watch-presence-design.md). Data only: nothing here
/// carries a key, and nothing here is ever sent anywhere.
public struct WatchPresenceSignal: Sendable, Equatable {
    /// The Watch passed `.deviceOwnerAuthenticationWithWristDetection` without asking anything:
    /// unlocked with its passcode and on the wrist ever since.
    public var wornAndUnlocked: Bool
    /// Metres to the host (NearbyInteraction, UWB). Nil when unknown: never read as near.
    public var distance: Double?
    /// End of the newest heart rate sample on the Watch. Liveness only (a living wrist), read on the
    /// Watch; the value itself never leaves it.
    public var heartRateSampleAt: Date?
    /// Optional duress hint computed on the Watch. Only ever sends the user to Face ID or Touch ID.
    public var heartRateAbnormal: Bool
    /// When the Watch made the observation (its clock).
    public var observedAt: Date

    public init(
        wornAndUnlocked: Bool, distance: Double?, heartRateSampleAt: Date?, heartRateAbnormal: Bool, observedAt: Date
    ) {
        self.wornAndUnlocked = wornAndUnlocked
        self.distance = distance
        self.heartRateSampleAt = heartRateSampleAt
        self.heartRateAbnormal = heartRateAbnormal
        self.observedAt = observedAt
    }
}

/// How much an item may be trusted to presence alone.
public enum PresenceTier: Sendable, Equatable {
    /// An ordinary login (login, password, email item) not marked "always ask".
    case ordinary
    /// Everything else: cards, bank accounts, identity papers, seed phrases, keys, notes, documents,
    /// and any item marked "always ask" (`reprompt`). Always Face ID or Touch ID.
    case sensitive

    /// Silent fill is earned item type by item type: only the three ordinary login types, and only
    /// without `reprompt`. A new item type is sensitive until listed here.
    public init(itemType: FfiItemType, reprompt: Bool) {
        switch itemType {
        case .login, .password, .email: self = reprompt ? .sensitive : .ordinary
        default: self = .sensitive
        }
    }
}

/// Why presence did not stand in for Face ID or Touch ID.
public enum PresenceFallback: Sendable, Equatable {
    case disabled, sensitive, noSignal, stale, notWorn, tooFar, noLiveness, duress, noKeyShare
}

public enum PresenceDecision: Sendable, Equatable {
    /// Fill without any gesture.
    case silent
    /// Face ID or Touch ID, as without the Watch.
    case askBiometrics(PresenceFallback)
}

/// Fail closed: every check that cannot be proven sends the user to Face ID or Touch ID. Presence
/// never locks anyone out (no decision is worse than today's), and only a session that presence
/// opened is locked when the Watch goes away.
public struct WatchPresencePolicy: Sendable {
    /// Oldest signal still taken as current.
    public var maxSignalAge: TimeInterval = 30
    /// A signal stamped later than now by more than this (clock moved) is not current.
    public var futureSkew: TimeInterval = 5
    /// Farthest the Watch may be for a silent fill (metres).
    public var maxDistance: Double = 1.5
    /// Oldest heart rate sample still read as a living wrist (the Watch samples every few minutes
    /// outside a workout).
    public var maxHeartRateAge: TimeInterval = 600

    public init() {}

    /// Whether `signal` is current at `now`.
    func isFresh(_ signal: WatchPresenceSignal, now: Date) -> Bool {
        let age = now.timeIntervalSince(signal.observedAt)
        return age <= maxSignalAge && age >= -futureSkew
    }

    func isNear(_ signal: WatchPresenceSignal) -> Bool {
        guard let distance = signal.distance else { return false }
        return distance <= maxDistance
    }

    /// The decision for one fill. `keyShareAvailable`: this device holds its half of the Watch key
    /// share (without it, presence alone opens nothing).
    public func decide(
        enabled: Bool, signal: WatchPresenceSignal?, tier: PresenceTier, keyShareAvailable: Bool, now: Date
    ) -> PresenceDecision {
        guard enabled else { return .askBiometrics(.disabled) }
        guard tier == .ordinary else { return .askBiometrics(.sensitive) }
        guard let signal else { return .askBiometrics(.noSignal) }
        guard isFresh(signal, now: now) else { return .askBiometrics(.stale) }
        guard signal.wornAndUnlocked else { return .askBiometrics(.notWorn) }
        guard isNear(signal) else { return .askBiometrics(.tooFar) }
        guard let sample = signal.heartRateSampleAt, now.timeIntervalSince(sample) <= maxHeartRateAge else {
            return .askBiometrics(.noLiveness)
        }
        guard !signal.heartRateAbnormal else { return .askBiometrics(.duress) }
        guard keyShareAvailable else { return .askBiometrics(.noKeyShare) }
        return .silent
    }

    /// A session presence opened locks as soon as the Watch is no longer proven worn and near: no
    /// signal, a stale one, off the wrist or too far. The duress hint never locks (it only ever asks
    /// for Face ID), and a session opened otherwise never locks because of the Watch.
    public func shouldLock(enabled: Bool, openedByPresence: Bool, signal: WatchPresenceSignal?, now: Date) -> Bool {
        guard enabled, openedByPresence else { return false }
        guard let signal, isFresh(signal, now: now) else { return true }
        return !signal.wornAndUnlocked || !isNear(signal)
    }
}
