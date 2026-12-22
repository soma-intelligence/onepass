import DesignKit
import SwiftUI
import VaultKit

/// Card at the top of a login whose site offers two-factor authentication or a passkey it does
/// not use yet: collapsible, with the main button (`SiteSetupButton`) and "Ignorer" (the check is
/// excluded for this item, saved). A plain card like its neighbours: only the button has a color.
struct SiteSetupBanner: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let offer: SiteSetupOffer
    let onIgnore: () -> Void
    @State private var expanded: Bool

    init(offer: SiteSetupOffer, initiallyExpanded: Bool, onIgnore: @escaping () -> Void) {
        self.offer = offer
        self.onIgnore = onIgnore
        _expanded = State(initialValue: initiallyExpanded)
    }

    var body: some View {
        let style = SiteSetupStyle(offer.kind)
        EditorCard {
            card(style)
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.s)
        }
        // A container: the identifier names the card, its buttons keep their own.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(style.identifier)
    }

    private func card(_ style: SiteSetupStyle) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Button {
                withAnimation(FoldMotion.animation(reduceMotion: reduceMotion)) { expanded.toggle() }
            } label: {
                HStack(spacing: Theme.Space.s) {
                    Text(style.title).font(.headline)
                    Spacer(minLength: Theme.Space.s)
                    Image(systemName: "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .accessibilityHidden(true)
                        .rotationEffect(.degrees(expanded ? 0 : -90))
                }
                .frame(minHeight: Theme.RX.Metrics.minTapTarget)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("\(style.identifier).toggle")
            .accessibilityValue(expanded ? Text("item.expanded") : Text("item.collapsed"))
            if expanded {
                if offer.kind == .passkey {
                    Text("item.passkeyOffer.gloss")
                        .font(.callout)
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // One under the other when the text is too large for both on a line.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Space.m) { buttons(style) }
                    VStack(alignment: .leading, spacing: Theme.Space.s) { buttons(style) }
                }
                .padding(.bottom, Theme.Space.s)
            }
        }
    }

    @ViewBuilder private func buttons(_ style: SiteSetupStyle) -> some View {
        SiteSetupButton(offer: offer)
        Button("Ignorer", action: onIgnore)
            .buttonStyle(.bordered)
            .tint(.primary)
            // The page can hold several "Ignorer": each says what it ignores.
            .accessibilityLabel(Text("item.watchtower.ignore \(Text(style.title))"))
            .accessibilityIdentifier("\(style.identifier).ignore")
    }
}

/// The main button of a site setup offer: opens the site's settings, its help page (2FA), or its
/// passkey enrollment page, looked up only when tapped (`PasskeyEnrollment.page`). `identifier`
/// replaces the banner's accessibility identifier (Watchtower rows: `watchtower.setup.<itemID>`).
struct SiteSetupButton: View {
    @Environment(\.openURL) private var openURL
    let offer: SiteSetupOffer
    var identifier: String?
    @State private var finding = false

    var body: some View {
        let style = SiteSetupStyle(offer.kind)
        Group {
            // The item page has one such button; a Watchtower list has one per row, kept quiet.
            if identifier == nil {
                Button(label) { open() }.buttonStyle(.borderedProminent).tint(Theme.accent)
            } else {
                Button(label) { open() }.buttonStyle(.bordered).tint(.primary)
            }
        }
        .disabled(finding)
        .accessibilityIdentifier(identifier ?? "\(style.identifier).\(offer.kind == .passkey ? "use" : "open")")
    }

    private var label: LocalizedStringKey {
        switch (offer.kind, offer.action) {
        case (.passkey, _): "item.usePasskey"
        case (.twoFactor, .seeHow): "item.seeHow"
        case (.twoFactor, _): "item.openSettings"
        }
    }

    private func open() {
        switch offer.action {
        case .openSettings(let url), .seeHow(let url):
            openURL(url)
        case .findPasskeyPage(let host):
            finding = true
            Task {
                let url = await PasskeyEnrollment.page(for: host)
                finding = false
                openURL(url)
            }
        }
    }
}

/// A row of the "2FA disponible" or "Clé d'accès disponible" Watchtower list (Mac, iPad, iPhone):
/// the row as is, then the offer's main button (`watchtower.setup.<itemID>`) when the list carries
/// a site check and the last report has an offer for the item. Any other list: the row alone.
struct WatchtowerSetupRow<Row: View>: View {
    @Environment(AppModel.self) private var model
    let itemID: String
    let check: String?
    @ViewBuilder let row: () -> Row

    var body: some View {
        if let check, let kind = SiteSetupOffer.Kind(rawValue: check),
            let offer = SiteSetupOffer.offer(kind: kind, itemID: itemID, report: model.watchtower.report)
        {
            HStack(spacing: Theme.Space.m) {
                row()
                SiteSetupButton(offer: offer, identifier: "watchtower.setup.\(itemID)")
                    .controlSize(.small)
            }
        } else {
            row()
        }
    }
}

/// Title and accessibility identifier prefix of each kind of offer.
private struct SiteSetupStyle {
    let title: LocalizedStringKey
    let identifier: String

    init(_ kind: SiteSetupOffer.Kind) {
        switch kind {
        case .passkey:
            title = "item.passkeyAvailable"
            identifier = "item.passkeyOffer"
        case .twoFactor:
            title = "item.twoFactorAvailable"
            identifier = "item.twoFactorOffer"
        }
    }
}
