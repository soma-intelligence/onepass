import SwiftUI
import VaultKit

/// A small "Pro" capsule next to a row the current plan does not unlock. It shows nothing once the
/// plan allows the feature (and in builds from source, which allow everything).
struct ProBadge: View {
    @Environment(AppModel.self) private var model
    let feature: ProFeature

    init(_ feature: ProFeature) { self.feature = feature }

    var body: some View {
        if !model.entitlement.allows(feature) {
            // swiftlint:disable:next db_unlocalized_string - plan name, the same in every language
            Text(verbatim: "Pro")
                .font(.caption2.weight(.bold))
                .foregroundStyle(.white)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.tint, in: Capsule())
                .accessibilityLabel(Text(verbatim: "Pro"))
                .accessibilityIdentifier("pro.badge.\(feature.rawValue)")
        }
    }
}
