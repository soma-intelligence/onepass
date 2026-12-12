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

/// What the paywall says Cléon does: four things it really does, each a title and one line. Famille
/// swaps the agents line for the shared vault.
enum PaywallBenefit: Hashable, CaseIterable {
    case encryption, autofill, watchtower, agents, family

    static func list(for tier: PlanTier) -> [PaywallBenefit] {
        tier >= .family ? [.encryption, .autofill, .watchtower, .family] : [.encryption, .autofill, .watchtower, .agents]
    }

    var symbol: String {
        switch self {
        case .encryption: "lock.shield.fill"
        case .autofill: "person.badge.key.fill"
        case .watchtower: "checkmark.shield.fill"
        case .agents: "sparkles"
        case .family: "person.3.fill"
        }
    }

    var title: LocalizedStringKey {
        switch self {
        case .encryption: "pro.paywall.benefit.encryption.title"
        case .autofill: "pro.paywall.benefit.autofill.title"
        case .watchtower: "pro.paywall.benefit.watchtower.title"
        case .agents: "pro.paywall.benefit.agents.title"
        case .family: "pro.paywall.benefit.family.title"
        }
    }

    var detail: LocalizedStringKey {
        switch self {
        case .encryption: "pro.paywall.benefit.encryption.detail"
        case .autofill: "pro.paywall.benefit.autofill.detail"
        case .watchtower: "pro.paywall.benefit.watchtower.detail"
        case .agents: "pro.paywall.benefit.agents.detail"
        case .family: "pro.paywall.benefit.family.detail"
        }
    }
}

/// One benefit: a symbol, the title in bold, the line under it.
struct PaywallBenefitRow: View {
    let benefit: PaywallBenefit

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: benefit.symbol)
                .font(.title3)
                .foregroundStyle(.primary)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(benefit.title)
                    .font(.headline)
                Text(benefit.detail)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("pro.paywall.benefit.\(benefit)")
    }
}
