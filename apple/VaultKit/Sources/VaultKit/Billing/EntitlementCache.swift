import Foundation

/// Remembers the last tier a successful check returned, so a plan keeps working offline.
/// The tier holds for 30 days after the check, then the app falls back to free until the next
/// successful check.
public struct EntitlementCache {
    private static let tierKey = "cleon.entitlement.tier"
    private static let checkedAtKey = "cleon.entitlement.checkedAt"
    private static let storeBuildKey = "cleon.entitlement.storeBuild"
    private static let grace: TimeInterval = 30 * 86_400

    private let defaults: UserDefaults

    public init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    public func write(_ tier: PlanTier, checkedAt: Date) {
        defaults.set(tier.rawValue, forKey: Self.tierKey)
        defaults.set(checkedAt, forKey: Self.checkedAtKey)
    }

    /// Whether the app is a store build. The app writes it at start: extensions cannot tell, since
    /// `CleonProduct.isStoreBuild` reads the main bundle, which is the extension's own there.
    public func writeStoreBuild(_ storeBuild: Bool) {
        defaults.set(storeBuild, forKey: Self.storeBuildKey)
    }

    /// False when the app never wrote it.
    public func readStoreBuild() -> Bool {
        defaults.bool(forKey: Self.storeBuildKey)
    }

    /// Repairs a check date in the future by rewriting it as `now`, then counts the 30 days from
    /// there. A clock set ahead when the tier was written must not extend the grace forever.
    public func read(now: Date) -> PlanTier {
        guard let raw = defaults.object(forKey: Self.tierKey) as? Int,
            let tier = PlanTier(rawValue: raw),
            let checkedAt = defaults.object(forKey: Self.checkedAtKey) as? Date
        else { return .free }
        if checkedAt > now {
            defaults.set(now, forKey: Self.checkedAtKey)
            return tier
        }
        return now.timeIntervalSince(checkedAt) < Self.grace ? tier : .free
    }
}
