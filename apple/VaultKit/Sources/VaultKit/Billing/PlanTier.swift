import Foundation

/// The paid plans, ordered from least to most. Comparing tiers by raw value is how a higher
/// plan covers everything a lower one unlocks, so keep the cases in ascending order.
public enum PlanTier: Int, Comparable, Codable, Sendable, CaseIterable {
    case free, pro, family, business

    public static func < (lhs: PlanTier, rhs: PlanTier) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}
