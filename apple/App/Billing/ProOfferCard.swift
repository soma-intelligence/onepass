import DesignKit
import GlanceKit
import SwiftUI
import VaultKit

/// Where the Pro card keeps its two facts: the first unlock date and whether it was closed. The
/// shared defaults (the App Group), not the demo's browse suite, which a demo launch empties.
enum ProOfferStore {
    /// The Pro card was closed: forever, in `defaults`.
    static let dismissedKey = "cleon.proOfferDismissed"

    static var defaults: UserDefaults {
        #if DEBUG
        if TestIsolation.isActive { return TestIsolation.defaults }
        #endif
        return UserDefaults(suiteName: AppGroup.identifier) ?? .standard
    }

    /// Stored once, at the first unlock. Debug: `-CleonFirstUse 2026-01-01` replaces it.
    static var firstUse: Date? {
        #if DEBUG
        if let text = UserDefaults.standard.string(forKey: "CleonFirstUse"),
            let date = ISO8601DateFormatter.date(fromDay: text) {
            return date
        }
        #endif
        return FirstUseRecord(defaults: defaults).read()
    }

    static func recordFirstUse() {
        FirstUseRecord(defaults: defaults).recordIfAbsent(now: .now)
    }
}

#if DEBUG
extension ISO8601DateFormatter {
    fileprivate static func date(fromDay text: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withFullDate]
        return formatter.date(from: text)
    }
}
#endif

/// The one Pro offer on Home: after two weeks and twenty items on the free plan of a store build.
/// It shows itself only when `ProOfferRule` says so, so every home just places it. The close
/// button hides it for good; the button opens the paywall. `frame` is the home's own card surface.
struct ProOfferCard<Frame: View>: View {
    @Environment(AppModel.self) private var model
    @AppStorage(ProOfferStore.dismissedKey, store: ProOfferStore.defaults) private var dismissed = false
    private let frame: (ProOfferCardBody) -> Frame

    init(@ViewBuilder frame: @escaping (ProOfferCardBody) -> Frame) {
        self.frame = frame
    }

    var body: some View {
        let entitlement = model.entitlement
        if !model.onboardingInProgress,
            ProOfferRule.shouldShow(
                firstUse: ProOfferStore.firstUse, now: .now, itemCount: model.session.counts().all,
                tier: entitlement.tier, storeBuild: entitlement.storeBuild, dismissed: dismissed)
        {
            frame(
                ProOfferCardBody(
                    open: { model.paywall = PaywallRequest(feature: nil) },
                    close: { withAnimation(.snappy) { dismissed = true } }))
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("pro.offer")
        }
    }
}

struct ProOfferCardBody: View {
    let open: () -> Void
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "sparkles")
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                Text("pro.offer.title")
                    .font(.subheadline.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button(action: close) {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Fermer"))
                .accessibilityIdentifier("pro.offer.dismiss")
            }
            Text("pro.offer.body")
                .font(.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Button(action: open) {
                Text("pro.offer.cta")
                    .font(.footnote.weight(.semibold))
            }
            .buttonStyle(.glassProminent)
            .controlSize(.small)
            .accessibilityIdentifier("pro.offer.open")
        }
    }
}
