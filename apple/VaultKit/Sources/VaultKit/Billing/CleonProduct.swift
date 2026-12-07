import Foundation

/// A purchase the store reported, reduced to what the plan needs. `expires` is nil for a lifetime
/// purchase; `revoked` covers refunds and Family Sharing removal. `graceUntil` is the end of the
/// App Store's billing grace period when a renewal failed and the subscription is in it: the plan
/// stays on until then, although `expires` has passed. A subscription in billing retry without
/// grace has no `graceUntil` and is off.
public struct OwnedProduct: Sendable {
    public let productID: String
    public let revoked: Bool
    public let expires: Date?
    public let graceUntil: Date?

    public init(productID: String, revoked: Bool, expires: Date?, graceUntil: Date? = nil) {
        self.productID = productID
        self.revoked = revoked
        self.expires = expires
        self.graceUntil = graceUntil
    }

    /// Owned now: not refunded or revoked, and lifetime, not yet expired, or in its grace period.
    public func isLive(at now: Date) -> Bool {
        guard !revoked else { return false }
        guard let expires else { return true }
        return expires > now || (graceUntil.map { $0 > now } ?? false)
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

    /// USD catalog prices, for the DEBUG fake store only (UI tests, screenshots). The paywall never
    /// shows them to a person: a price appears only as the App Store returns it.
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

    /// A free trial can exist on the annual products only; its length comes from StoreKit.
    public var hasTrial: Bool { kind == .annual }

    /// Where the product sits in the ladder: plan first, then period (monthly, annual, lifetime).
    /// A higher rank covers everything a lower one does.
    public var rank: Int { tier.rawValue * 10 + kind.rank }

    /// What the paywall may sell to someone who owns `owned` (the live product behind their plan):
    /// only products above it. Nothing remains for the top product. Buying below or beside what is
    /// owned would double bill or unlock nothing.
    public static func offered(above owned: CleonProduct?) -> [CleonProduct] {
        guard let owned else { return allCases }
        return allCases.filter { $0.rank > owned.rank }
    }

    /// Whether the person has a subscription of their own the system can manage: not a lifetime
    /// purchase (nothing to manage) and not a family plan shared by an organizer.
    public static func isManageable(_ owned: CleonProduct?, familyShared: Bool) -> Bool {
        guard let owned, !familyShared else { return false }
        return owned.kind != .lifetime
    }

    /// The highest plan among live purchases (`OwnedProduct.isLive`). Ids this build does not know
    /// are ignored.
    public static func storeTier(_ owned: [OwnedProduct], now: Date) -> PlanTier {
        owned
            .filter { $0.isLive(at: now) }
            .compactMap { CleonProduct(rawValue: $0.productID)?.tier }
            .max() ?? .free
    }

    /// The live product behind `storeTier`: the highest plan, and within it the longest period
    /// (lifetime over annual over monthly). Nil when nothing live is owned.
    public static func ownedProduct(_ owned: [OwnedProduct], now: Date) -> CleonProduct? {
        owned
            .filter { $0.isLive(at: now) }
            .compactMap { CleonProduct(rawValue: $0.productID) }
            .max { ($0.tier, $0.kind.rank) < ($1.tier, $1.kind.rank) }
    }

    /// When the plan may next change by itself: the earliest end (expiry, or grace end when later)
    /// among live subscriptions. The store reads what is owned again then, so a subscription that
    /// ends while the app stays open is noticed without a relaunch. Nil with nothing to end.
    public static func nextChange(_ owned: [OwnedProduct], now: Date) -> Date? {
        owned
            .filter { $0.isLive(at: now) }
            .compactMap { product -> Date? in
                guard let expires = product.expires else { return nil }
                return max(expires, product.graceUntil ?? expires)
            }
            .filter { $0 > now }
            .min()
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
