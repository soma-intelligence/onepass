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

    /// Whether an organization's plan can be paid up at all. False until Business billing exists
    /// (spec step 5: Stripe and the organization billing webhook): until then membership of any
    /// organization, including one on a self-hosted server, unlocks nothing in a store build.
    public static let businessBillingExists = false

    /// Whether this standing grants Business.
    public var grantsBusiness: Bool { memberActive && billingActive }

    /// The standing that counts across the accounts of a device: Business is granted to the person,
    /// so the best membership of any account wins. A granting standing beats any other; otherwise
    /// the first one is kept. Nil when no account belongs to an organization.
    public static func best(of standings: [OrgStanding]) -> OrgStanding? {
        standings.first(where: \.grantsBusiness) ?? standings.first
    }
}

/// What this install may use right now: the resolved plan plus whether limits apply at all.
public struct Entitlement: Sendable, Equatable {
    public let tier: PlanTier
    /// Whether limits apply: false for source builds, which have no store and therefore no paywall,
    /// and for store builds while the offer is off (`gated(storeBuild:offerOn:)`).
    public let storeBuild: Bool

    public init(tier: PlanTier, storeBuild: Bool) {
        self.tier = tier
        self.storeBuild = storeBuild
    }

    /// Builds without the store flag unlock everything, so open source users are never gated.
    public func allows(_ feature: ProFeature) -> Bool {
        !storeBuild || tier >= feature.minimumTier
    }

    /// Whether paid limits apply at all: only in a store build, and only while the server keeps the
    /// offer on (`RemoteOfferConfig`, OP-44). With the offer off, a store build is unlocked exactly
    /// like a build from source: no paywall, no plan rows, nothing gated and nothing switched off.
    public static func gated(storeBuild: Bool, offerOn: Bool) -> Bool {
        storeBuild && offerOn
    }

    /// `resolve` for the app: limits apply only when `gated(storeBuild:offerOn:)` holds.
    public static func resolve(
        storeTier: PlanTier, org: OrgStanding?, storeBuild: Bool, offerOn: Bool
    ) -> Entitlement {
        resolve(storeTier: storeTier, org: org, storeBuild: gated(storeBuild: storeBuild, offerOn: offerOn))
    }

    /// Takes the highest plan among the sources: the store subscription, and Business when the
    /// member belongs to an organization that is paid up.
    public static func resolve(storeTier: PlanTier, org: OrgStanding?, storeBuild: Bool) -> Entitlement {
        var tier = storeTier
        if let org, org.grantsBusiness {
            tier = max(tier, .business)
        }
        return Entitlement(tier: tier, storeBuild: storeBuild)
    }
}
