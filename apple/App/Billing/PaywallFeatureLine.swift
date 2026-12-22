import SwiftUI
import VaultKit

extension ProFeature {
    /// The feature as the paywall context line names it ("Travel Mode fait partie de Cleon Pro.").
    var paywallName: String {
        switch self {
        case .sharing: String(localized: "pro.feature.sharing")
        case .shareLink: String(localized: "pro.feature.shareLink")
        case .travelMode: String(localized: "pro.feature.travelMode")
        case .attachments: String(localized: "pro.feature.attachments")
        case .maskedEmail: String(localized: "pro.feature.maskedEmail")
        case .developerTools: String(localized: "pro.feature.developerTools")
        case .continuousWatchtower: String(localized: "pro.feature.continuousWatchtower")
        case .cleonServerSync: String(localized: "pro.feature.cleonServerSync")
        case .appearance: String(localized: "pro.feature.appearance")
        case .familyVault: String(localized: "pro.feature.familyVault")
        case .familyRecovery: String(localized: "pro.feature.familyRecovery")
        case .organizations: String(localized: "pro.feature.organizations")
        case .privacySuite: String(localized: "pro.feature.privacySuite")
        }
    }
}

/// The features a plan unlocks, as the paywall lists them: each one exists and is gated by
/// `ProFeature.minimumTier`.
enum PaywallBenefit: Hashable, CaseIterable {
    case sharing, travelMode, attachments, developer
    case familyVault, familyRecovery, allPro

    static func list(for tier: PlanTier) -> [PaywallBenefit] {
        tier >= .family ? [.familyVault, .familyRecovery, .allPro] : [.sharing, .travelMode, .attachments, .developer]
    }

    var title: LocalizedStringKey {
        switch self {
        case .sharing: "pro.paywall.benefit.sharing"
        case .travelMode: "pro.paywall.benefit.travelMode"
        case .attachments: "pro.paywall.benefit.attachments"
        case .developer: "pro.paywall.benefit.developer"
        case .familyVault: "pro.paywall.benefit.familyVault"
        case .familyRecovery: "pro.paywall.benefit.familyRecovery"
        case .allPro: "pro.paywall.benefit.allPro"
        }
    }
}
