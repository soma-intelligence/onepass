import Foundation

/// Whether the signed-in member counts toward their organization's plan. Both flags must hold:
/// a member who was removed, or an organization whose subscription lapsed, unlocks nothing.
public struct OrgStanding: Sendable, Equatable {
    public var memberActive: Bool
    public var billingActive: Bool

    public init(memberActive: Bool, billingActive: Bool) {
        self.memberActive = memberActive
        self.billingActive = billingActive
    }
}

/// What this install may use right now: the resolved plan plus whether limits apply at all.
public struct Entitlement: Sendable, Equatable {
    public let tier: PlanTier
    /// False for source builds, which have no store and therefore no paywall.
    public let storeBuild: Bool

    public init(tier: PlanTier, storeBuild: Bool) {
        self.tier = tier
        self.storeBuild = storeBuild
    }

    /// Builds without the store flag unlock everything, so open source users are never gated.
    public func allows(_ feature: ProFeature) -> Bool {
        !storeBuild || tier >= feature.minimumTier
    }

    /// Takes the highest plan among the sources: the store subscription, and Business when the
    /// member belongs to an organization that is paid up.
    public static func resolve(storeTier: PlanTier, org: OrgStanding?, storeBuild: Bool) -> Entitlement {
        var tier = storeTier
        if let org, org.memberActive, org.billingActive {
            tier = max(tier, .business)
        }
        return Entitlement(tier: tier, storeBuild: storeBuild)
    }
}
