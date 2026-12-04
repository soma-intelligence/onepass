import Foundation

/// Remembers the last tier a successful check returned, so a plan keeps working offline.
/// The tier holds for 30 days after the check, then the app falls back to free until the next
/// successful check.
public struct EntitlementCache {
    private static let tierKey = "cleon.entitlement.tier"
    private static let checkedAtKey = "cleon.entitlement.checkedAt"
    private static let grace: TimeInterval = 30 * 86_400

    private let defaults: UserDefaults

    public init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    public func write(_ tier: PlanTier, checkedAt: Date) {
        defaults.set(tier.rawValue, forKey: Self.tierKey)
        defaults.set(checkedAt, forKey: Self.checkedAtKey)
    }

    /// Never writes. A check date in the future (clock set back, bad sync) counts from `now`,
    /// so a wrong clock cannot stretch the grace period.
    public func read(now: Date) -> PlanTier {
        guard let raw = defaults.object(forKey: Self.tierKey) as? Int,
            let tier = PlanTier(rawValue: raw),
            let checkedAt = defaults.object(forKey: Self.checkedAtKey) as? Date
        else { return .free }
        let age = now.timeIntervalSince(min(checkedAt, now))
        return age < Self.grace ? tier : .free
    }
}
