import SwiftUI
import VaultKit

/// A small capsule next to a row the current plan does not unlock, named after the plan that unlocks
/// it ("Pro", "Famille", "Business"). It shows nothing once the plan allows the feature (and in
/// builds from source, which allow everything).
struct ProBadge: View {
    @Environment(AppModel.self) private var model
    let feature: ProFeature

    init(_ feature: ProFeature) { self.feature = feature }

    var body: some View {
        if !model.entitlement.allows(feature) {
            label
                .font(.caption2.weight(.bold))
                .foregroundStyle(.white)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.tint, in: Capsule())
                .accessibilityIdentifier("pro.badge.\(feature.rawValue)")
        }
    }

    /// The name of the plan that unlocks the feature.
    @ViewBuilder private var label: some View {
        switch feature.minimumTier {
        case .family:
            Text("pro.paywall.plan.family")
        case .business:
            // swiftlint:disable:next db_unlocalized_string - plan name, the same in every language
            Text(verbatim: "Business")
        case .pro, .free:
            // swiftlint:disable:next db_unlocalized_string - plan name, the same in every language
            Text(verbatim: "Pro")
        }
    }
}
