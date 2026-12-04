import Foundation

/// When the one Pro card shows on Home: a store build, a free plan, a person who has settled in
/// (20 items, 14 days since the first unlock) and has not closed the card.
public enum ProOfferRule {
    public static let minimumItems = 20
    public static let minimumDays: TimeInterval = 14

    /// `firstUse` is nil until the first unlock was recorded: the card waits.
    public static func shouldShow(
        firstUse: Date?, now: Date, itemCount: Int, tier: PlanTier, storeBuild: Bool, dismissed: Bool
    ) -> Bool {
        guard storeBuild, tier == .free, !dismissed, itemCount >= minimumItems, let firstUse else { return false }
        return now.timeIntervalSince(firstUse) >= minimumDays * 86_400
    }
}

/// The date of the first unlock, written once in the shared defaults (`cleon.firstUse`).
public struct FirstUseRecord {
    public static let key = "cleon.firstUse"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    public func recordIfAbsent(now: Date) {
        guard defaults.object(forKey: Self.key) == nil else { return }
        defaults.set(now, forKey: Self.key)
    }

    public func read() -> Date? {
        defaults.object(forKey: Self.key) as? Date
    }
}
