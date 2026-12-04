import Foundation

/// A purchase the store reported, reduced to what the plan needs. `expires` is nil for a lifetime
/// purchase; `revoked` covers refunds and Family Sharing removal.
public struct OwnedProduct: Sendable {
    public let productID: String
    public let revoked: Bool
    public let expires: Date?

    public init(productID: String, revoked: Bool, expires: Date?) {
        self.productID = productID
        self.revoked = revoked
        self.expires = expires
    }
}

/// The six products Cléon sells. The raw values are the App Store Connect product ids and must
/// match `Cleon.storekit`.
public enum CleonProduct: String, CaseIterable, Sendable {
    case proMonthly = "me.somalabs.onepass.pro.monthly"
    case proAnnual = "me.somalabs.onepass.pro.annual"
    case proLifetime = "me.somalabs.onepass.pro.lifetime"
    case familyMonthly = "me.somalabs.onepass.family.monthly"
    case familyAnnual = "me.somalabs.onepass.family.annual"
    case familyLifetime = "me.somalabs.onepass.family.lifetime"

    public enum Kind: Sendable {
        case monthly, annual, lifetime

        fileprivate var rank: Int {
            switch self {
            case .monthly: 0
            case .annual: 1
            case .lifetime: 2
            }
        }
    }

    public var tier: PlanTier {
        switch self {
        case .proMonthly, .proAnnual, .proLifetime: .pro
        case .familyMonthly, .familyAnnual, .familyLifetime: .family
        }
    }

    public var kind: Kind {
        switch self {
        case .proMonthly, .familyMonthly: .monthly
        case .proAnnual, .familyAnnual: .annual
        case .proLifetime, .familyLifetime: .lifetime
        }
    }

    /// USD, shown only while the store has not returned a localized price. Store prices win.
    public var fallbackPrice: Decimal {
        switch self {
        case .proMonthly: Decimal(string: "3.99")!
        case .proAnnual: Decimal(string: "34.99")!
        case .proLifetime: Decimal(string: "119.99")!
        case .familyMonthly: Decimal(string: "6.99")!
        case .familyAnnual: Decimal(string: "59.99")!
        case .familyLifetime: Decimal(string: "199.99")!
        }
    }

    /// The 14-day free trial exists on the annual products only.
    public var hasTrial: Bool { kind == .annual }

    /// The highest plan among live purchases: not revoked, and either lifetime or not yet expired.
    /// Ids this build does not know are ignored.
    public static func storeTier(_ owned: [OwnedProduct], now: Date) -> PlanTier {
        owned
            .filter { !$0.revoked && ($0.expires.map { $0 > now } ?? true) }
            .compactMap { CleonProduct(rawValue: $0.productID)?.tier }
            .max() ?? .free
    }

    /// The live product behind `storeTier`: the highest plan, and within it the longest period
    /// (lifetime over annual over monthly). Nil when nothing live is owned.
    public static func ownedProduct(_ owned: [OwnedProduct], now: Date) -> CleonProduct? {
        owned
            .filter { !$0.revoked && ($0.expires.map { $0 > now } ?? true) }
            .compactMap { CleonProduct(rawValue: $0.productID) }
            .max { ($0.tier, $0.kind.rank) < ($1.tier, $1.kind.rank) }
    }

    /// True only in builds that ship through the stores (`CLEON_STORE_BUILD = YES`). Every other
    /// build, including AGPL builds from source, has all features unlocked. In Debug the launch
    /// argument `-CleonStoreBuild YES` turns it on for tests.
    public static var isStoreBuild: Bool {
        if Bundle.main.object(forInfoDictionaryKey: "CleonStoreBuild") as? String == "YES" {
            return true
        }
        #if DEBUG
        return UserDefaults.standard.bool(forKey: "CleonStoreBuild")
        #else
        return false
        #endif
    }
}
