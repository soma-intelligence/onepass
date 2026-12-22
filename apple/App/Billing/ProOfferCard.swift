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

/// The one Pro card on Home. Two things can fill it, never both: the notice of what a plan drop
/// stopped (until it is dismissed), else the offer after two weeks and twenty items on the free plan
/// of a store build (when `ProOfferRule` says so). Every home just places it. The close button hides
/// the card for good; the button opens the paywall. `frame` is the home's own card surface.
struct ProOfferCard<Frame: View>: View {
    @Environment(AppModel.self) private var model
    @AppStorage(ProOfferStore.dismissedKey, store: ProOfferStore.defaults) private var dismissed = false
    @AppStorage(DowngradeNoticeStore.key, store: ProOfferStore.defaults) private var noticeText = ""
    private let frame: (ProOfferCardBody) -> Frame

    init(@ViewBuilder frame: @escaping (ProOfferCardBody) -> Frame) {
        self.frame = frame
    }

    var body: some View {
        let entitlement = model.entitlement
        let stopped = DowngradeNoticeStore.items(from: noticeText)
        if !model.onboardingInProgress, !stopped.isEmpty {
            frame(
                ProOfferCardBody(
                    content: .notice(stopped),
                    open: { model.paywall = PaywallRequest(feature: nil) },
                    close: { withAnimation(.easeOut(duration: 0.2)) { noticeText = "" } }))
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("pro.notice")
        } else if !model.onboardingInProgress,
            ProOfferRule.shouldShow(
                firstUse: ProOfferStore.firstUse, now: .now, itemCount: model.session.counts().all,
                tier: entitlement.tier, storeBuild: entitlement.storeBuild, dismissed: dismissed)
        {
            frame(
                ProOfferCardBody(
                    content: .offer,
                    open: { model.paywall = PaywallRequest(feature: nil) },
                    close: { withAnimation(.easeOut(duration: 0.2)) { dismissed = true } }))
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("pro.offer")
        }
    }
}

struct ProOfferCardBody: View {
    enum Content {
        case offer
        /// What a plan drop stopped.
        case notice([DowngradeNotice.Item])
    }

    let content: Content
    let open: () -> Void
    let close: () -> Void

    private var isNotice: Bool {
        if case .notice = content { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xs) {
            HStack(spacing: Theme.Space.s) {
                Text(isNotice ? LocalizedStringKey("pro.notice.title") : LocalizedStringKey("pro.offer.title"))
                    .font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button(action: close) {
                    Image(systemName: "xmark")
                        .font(.footnote.weight(.bold))
                        .foregroundStyle(.secondaryInk)
                        .frame(width: Self.target, height: Self.target, alignment: .trailing)
                        .contentShape(.rect)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(Text("Fermer"))
                .accessibilityIdentifier(isNotice ? "pro.notice.dismiss" : "pro.offer.dismiss")
            }
            Text(bodyText)
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier(isNotice ? "pro.notice.body" : "pro.offer.body")
            Button(action: open) {
                Text(isNotice ? LocalizedStringKey("pro.notice.cta") : LocalizedStringKey("pro.offer.cta"))
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight: Platform.isMac ? 20 : 30)
            }
            .neutralGlass()
            .padding(.top, Theme.Space.s)
            .accessibilityIdentifier(isNotice ? "pro.notice.open" : "pro.offer.open")
        }
    }

    private static let target: CGFloat = Platform.isMac ? 28 : 44

    private var bodyText: String {
        switch content {
        case .offer:
            return String(localized: "pro.offer.body")
        case .notice(let items):
            let names = items.map(Self.name(of:)).formatted(.list(type: .and))
            return String(localized: "pro.notice.body \(names)")
        }
    }

    private static func name(of item: DowngradeNotice.Item) -> String {
        switch item {
        case .ssh: String(localized: "pro.notice.item.ssh")
        case .mcp: String(localized: "pro.notice.item.mcp")
        case .agents: String(localized: "pro.notice.item.agents")
        case .appearance: String(localized: "pro.notice.item.appearance")
        }
    }
}
