import CryptoKit
import Foundation

/// Soma One: one subscription for every Soma Labs app (Cléon, Soma News, Soma Flight, Soma
/// Health), bought in any of them. In Cléon it grants Pro, never Famille or Business.
/// Spec: docs/superpowers/specs/2026-12-04-soma-one-design.md.
public enum SomaOne {
    /// Whether this build talks to the entitlements server. Off until the service is deployed and
    /// its public route approved; until then only Soma One bought in Cléon itself counts (StoreKit).
    public static let serverLive = false

    /// The public door the owner is to approve (`/entitlements/v1/*` on the backend host).
    public static let baseURL = URL(string: "https://soma-supabase-5ace01.westus.cloudapp.azure.com:8443/entitlements")!

    /// The Ed25519 public key that signs the server's answers (raw 32 bytes, base64). Empty until
    /// the owner generates the key pair; nothing verifies while it is empty.
    public static let publicKeyBase64 = ""

    public static var publicKey: Curve25519.Signing.PublicKey? {
        guard let raw = Data(base64Encoded: publicKeyBase64), !raw.isEmpty else { return nil }
        return try? Curve25519.Signing.PublicKey(rawRepresentation: raw)
    }
}

/// Soma One as sold inside Cléon, in the Cléon subscription group (level between Famille and Pro).
/// The raw values are App Store Connect product ids and must match `Cleon.storekit`.
public enum SomaOneProduct: String, CaseIterable, Sendable {
    case monthly = "me.somalabs.onepass.one.monthly"
    case annual = "me.somalabs.onepass.one.annual"

    /// What Soma One unlocks inside Cléon.
    public var tier: PlanTier { .pro }

    /// The 14-day free trial exists on the annual product only, like Cléon Pro.
    public var hasTrial: Bool { self == .annual }

    /// USD, shown only while the store has not answered. Store prices win.
    public var fallbackPrice: Decimal {
        switch self {
        case .monthly: Decimal(string: "9.99")!
        case .annual: Decimal(string: "89.99")!
        }
    }

    /// Whether a live (not revoked, not expired) Soma One bought in Cléon is among `owned`.
    public static func owned(_ owned: [OwnedProduct], now: Date) -> Bool {
        owned.contains { item in
            SomaOneProduct(rawValue: item.productID) != nil && !item.revoked
                && (item.expires.map { $0 > now } ?? true)
        }
    }
}

extension CleonProduct {
    /// What the paywall sells above: the owned product, raised to the top of Pro when Soma One
    /// (bought here or in another app) already covers Pro. With Soma One only Famille is offered,
    /// so nobody pays twice for Pro.
    public static func offerFloor(owned: CleonProduct?, somaOne: Bool) -> CleonProduct? {
        guard somaOne else { return owned }
        guard let owned else { return .proLifetime }
        return owned.rank >= CleonProduct.proLifetime.rank ? owned : .proLifetime
    }
}

extension Entitlement {
    /// `resolve(storeTier:org:storeBuild:)` plus Soma One: an active bundle lifts the plan to at
    /// least Pro and never lowers a higher one.
    public static func resolve(storeTier: PlanTier, org: OrgStanding?, somaOne: Bool, storeBuild: Bool) -> Entitlement {
        let base = resolve(storeTier: storeTier, org: org, storeBuild: storeBuild)
        guard somaOne else { return base }
        return Entitlement(tier: max(base.tier, SomaOneProduct.annual.tier), storeBuild: storeBuild)
    }
}

extension Data {
    func base64URLEncodedString() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL string: String) {
        var s = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s.append("=") }
        self.init(base64Encoded: s)
    }
}
