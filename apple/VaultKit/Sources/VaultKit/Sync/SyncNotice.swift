import Foundation
import Observation

/// How loud the iPhone's sync problem is on one screen (Accueil, Éléments): a card once, a quiet
/// line after that.
///
/// Rule (OP-35): each kind of problem (offline, failed) gets its full card **once per app
/// session**, on one screen only. The card is spent when the person dismisses it, leaves the screen
/// it was on, or the problem ends. From then on, while the problem lasts, every screen shows only a
/// quiet status line. Once per session and not once per drop: on a train or a weak signal the
/// network comes and goes every few minutes, and a card that came back with each drop would be the
/// noise this replaces. The quiet line still says it the whole time.
public struct SyncNoticePolicy: Equatable, Sendable {
    public enum Kind: Equatable, Hashable, Sendable { case offline, failed }

    /// What a screen shows.
    public enum Presentation: Equatable, Sendable { case none, card, quiet }

    /// A screen that can carry the card.
    public enum Surface: Equatable, Hashable, Sendable { case home, items }

    /// The problem now, nil when sync is fine (or another card speaks for it).
    public private(set) var current: Kind?
    /// Kinds whose card was already used this session.
    public private(set) var spent: Set<Kind> = []
    /// The screen the card of `current` is on, if any.
    public private(set) var owner: Surface?
    /// Visible screens, the last one appeared last (the one in front).
    private var visible: [Surface] = []

    public init() {}

    /// The kind of problem a sync status is, nil for anything that is not offline or failed. Account
    /// changed, refused data and the waits have their own cards.
    public static func kind(of status: SyncStatus) -> Kind? {
        switch status {
        case .offline: .offline
        case .error: .failed
        default: nil
        }
    }

    public mutating func update(_ status: SyncStatus) {
        let next = Self.kind(of: status)
        guard next != current else { return }
        spendOwner()
        current = next
        claim()
    }

    public mutating func appear(_ surface: Surface) {
        visible.removeAll { $0 == surface }
        visible.append(surface)
        claim()
    }

    public mutating func disappear(_ surface: Surface) {
        visible.removeAll { $0 == surface }
        if owner == surface { spendOwner() }
    }

    /// The close button of the card.
    public mutating func dismiss() {
        spendOwner()
    }

    public func presentation(on surface: Surface) -> Presentation {
        guard current != nil else { return .none }
        return owner == surface ? .card : .quiet
    }

    private mutating func spendOwner() {
        guard owner != nil, let current else {
            owner = nil
            return
        }
        spent.insert(current)
        owner = nil
    }

    private mutating func claim() {
        guard owner == nil, let current, !spent.contains(current), let front = visible.last else { return }
        owner = front
    }
}

/// The app's one `SyncNoticePolicy`, observed by the screens. Lives as long as the app process:
/// that is the session the card is shown once in.
@MainActor @Observable
public final class SyncNoticeCenter {
    public private(set) var policy = SyncNoticePolicy()

    public init() {}

    public func update(_ status: SyncStatus) { policy.update(status) }
    public func appear(_ surface: SyncNoticePolicy.Surface) { policy.appear(surface) }
    public func disappear(_ surface: SyncNoticePolicy.Surface) { policy.disappear(surface) }
    public func dismiss() { policy.dismiss() }
    public func presentation(on surface: SyncNoticePolicy.Surface) -> SyncNoticePolicy.Presentation {
        policy.presentation(on: surface)
    }
}
