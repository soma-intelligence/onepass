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

    /// The perk line of the paywall list; nil for a feature this build does not sell by itself.
    var perkText: String? {
        switch self {
        case .sharing: String(localized: "pro.perk.sharing")
        case .travelMode: String(localized: "pro.perk.travel")
        case .attachments: String(localized: "pro.perk.attachments")
        case .developerTools: String(localized: "pro.perk.developerTools")
        case .appearance: String(localized: "pro.perk.appearance")
        case .familyVault: String(localized: "pro.perk.familyVault")
        case .familyRecovery: String(localized: "pro.perk.familyRecovery")
        case .privacySuite: String(localized: "pro.perk.privacySuite")
        default: nil
        }
    }

    /// The perks of a plan, in display order: Pro first, the family ones added on Famille.
    static func perks(for tier: PlanTier) -> [ProFeature] {
        let pro: [ProFeature] = [.sharing, .travelMode, .attachments, .privacySuite, .developerTools, .appearance]
        return tier >= .family ? pro + [.familyVault, .familyRecovery] : pro
    }
}

/// A check mark and one perk of the plan.
struct PaywallFeatureLine: View {
    let feature: ProFeature

    var body: some View {
        if let text = feature.perkText {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: "checkmark")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                Text(text)
                    .font(.subheadline)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("pro.paywall.perk.\(feature.rawValue)")
        }
    }
}
