import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// The Cleon Pro offer of Réglages: the plan card on the iPhone and the plan page it opens. Only store builds with the offer switched on by
/// the server sell a plan (`CleonOffer`): every other build has everything unlocked, so the card
/// stays hidden there.
enum RXPlus {
    @MainActor static var offered: Bool { CleonOffer.active }
}

#if os(iOS)

/// Réglages in the RX look: the screen below blurred behind the page, the account big in the middle ("Partager mon
/// profil" under it), the Plus plan card while a plan is offered (`RXPlus.offered`), then every
/// page of Réglages in solid cards, grouped and ordered as the Mac's column (`RXMacSettingsColumn`). Each row pushes the same page as
/// the classic list (`SettingsPage`), so nothing is lost. Every pushed page zooms out of its row.
///
/// Every row and card pushes by value (`SettingsRoute`) through the path of the stack in
/// `SettingsView`, which draws them with its one `navigationDestination(for:)`: the back button's
/// menu and the demo launch arguments see every page.
struct RXSettingsHome: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var showsFeatureRequest = false

    private typealias RX = Theme.RX

    @ViewBuilder private var planCard: some View {
        let plan = model.planSummary
        let card = PlanCard(title: plan.title, frosted: true)
        if plan.tier == .free {
            Button { model.paywall = PaywallRequest(feature: nil) } label: { card }
                .buttonStyle(.plain)
                .rxPress()
                .accessibilityIdentifier("settings.plan")
        } else {
            NavigationLink(value: SettingsRoute.plan) { card }
                .rxPress()
                .zoomSource(Self.planZoomID)
                .accessibilityIdentifier("settings.plan")
        }
    }

    var body: some View {
        let _ = model.settingsRevision
        RXSettingsPage {
            RXAvatar(initials: model.initials, photo: model.profileImage, size: RXFrost.compactAvatar, ring: false)
        } header: {
            header
        } content: {
            // The plan card scrolls with the rest: free opens the paywall, a plan opens its page.
            // Hidden outside store builds (`RXPlus.offered`).
            if RXPlus.offered { planCard }
            RXCard {
                menu(.general)
                pushRow(Text("rx.settings.homeCards"), systemImage: "house.fill", id: "rx.settings.homeCards",
                        route: .homeCards)
                menu(.security)
                menu(.autofill)
                menu(.sync)
            }
            RXCard {
                menu(.accounts)
                menu(.vaults, value: model.session.vaults.count)
                menu(.contacts)
                menu(.family)
                menu(.organisation)
                menu(.devices, value: model.session.devices.isEmpty ? nil : model.session.devices.count)
                menu(.travel)
                menu(.crypto)
                // swiftlint:disable:next db_unlocalized_string - product name, the same in every language
                pushRow(Text(verbatim: "Apple Watch"), systemImage: "applewatch", id: "settings.watch", route: .watch)
                // swiftlint:disable:next db_unlocalized_string - feature name, the same in every language
                pushRow(Text(verbatim: "Agents"), systemImage: "point.3.connected.trianglepath.dotted",
                        id: "settings.agents", route: .agents)
            }
            RXCard {
                menu(.about)
                Button {
                    showsFeatureRequest = true
                } label: {
                    RXFrostedRow(Text("featureRequest.title", tableName: FeatureRequestSheet.table),
                                 systemImage: "lightbulb.fill")
                }
                .accessibilityIdentifier("settings.featureRequest")
                #if DEBUG
                menu(.iconCheck)
                #endif
            }
            RXCard {
                // The same words as the account menu; not destructive (nothing is lost), and
                // through `perform`, which asks first when an edit is not saved.
                Button {
                    dismiss()
                    model.perform(.lock)
                } label: {
                    RXFrostedRow(Text("Verrouiller"), systemImage: "lock.fill")
                }
                .accessibilityIdentifier("rx.settings.lock")
            }
        }
        .rxPress()
        .toolbarColorScheme(colorScheme, for: .navigationBar)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button(role: .close) { dismiss() }
                    .tint(RX.Palette.textPrimary.color)
                    .accessibilityIdentifier("settings.done")
            }
        }
        .accessibilityIdentifier("rx.settings")
        .sheet(isPresented: $showsFeatureRequest) { FeatureRequestSheet() }
        #if DEBUG
        // Captures: `-OnePassDemoFeatureRequest YES` opens Suggérer une idée.
        .task {
            guard UserDefaults.standard.bool(forKey: "OnePassDemoFeatureRequest") else { return }
            try? await Task.sleep(for: .milliseconds(600))
            showsFeatureRequest = true
        }
        #endif
    }

    static let planZoomID = "rx.plan"
    static let profileQRZoomID = "rx.profileQR"

    /// The account: the avatar and the name open the profile, the line under them the profile QR.
    private var header: some View {
        VStack(spacing: 0) {
            NavigationLink(value: SettingsRoute.profile) {
                RXFrostedProfileName(Text(verbatim: model.settings.displayName.isEmpty
                                          ? String(localized: "app.myAccount") : model.settings.displayName)) {
                    RXAvatar(initials: model.initials, photo: model.profileImage, size: RXFrost.avatar)
                }
            }
            .rxPress()
            .zoomSource("settings.account")
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("settings.account")
            NavigationLink(value: SettingsRoute.profileQR) {
                RXFrostedProfileDetail(Text("rx.profileQR.open"), systemImage: "qrcode")
            }
            .buttonStyle(.plain)
            .zoomSource(Self.profileQRZoomID)
            .accessibilityIdentifier("rx.settings.profileQR")
        }
    }

    private func menu(_ page: SettingsPage, value: Int? = nil) -> some View {
        NavigationLink(value: SettingsRoute.page(page)) {
            RXFrostedRow(Text(page.title), systemImage: page.symbol, value: value.map { Text($0, format: .number) })
        }
        .zoomSource(page)
        .accessibilityIdentifier("settings.\(page.rawValue)")
    }

    /// A row that pushes a page outside `SettingsPage`, zooming out of the row like the others (the
    /// destination zooms from `id`).
    private func pushRow(_ title: Text, systemImage: String, id: String, route: SettingsRoute) -> some View {
        NavigationLink(value: route) {
            RXFrostedRow(title, systemImage: systemImage)
        }
        .zoomSource(id)
        .accessibilityIdentifier(id)
    }
}

/// The page of Réglages: one scroll on the plain grouped background. The large header scrolls away
/// and `compact` (a small avatar) takes its place in the middle of the bar.
private struct RXSettingsPage<Compact: View, Header: View, Content: View>: View {
    @ViewBuilder let compact: Compact
    @ViewBuilder let header: Header
    @ViewBuilder let content: Content
    @State private var offset: CGFloat = 0
    @State private var headerHeight: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var collapsed: Bool { headerHeight > 0 && offset > headerHeight * 0.55 }

    var body: some View {
        ScrollView {
            VStack(spacing: Theme.RX.Space.l) {
                header
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { headerHeight = $0 }
                content
            }
            .padding(.horizontal, Theme.RX.Space.gutter)
            .padding(.bottom, Theme.RX.Space.xxl)
        }
        .onScrollGeometryChange(for: CGFloat.self) { $0.contentOffset.y + $0.contentInsets.top } action: { _, new in
            offset = new
        }
        .modifier(RXSettingsBackdrop())
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                compact
                    .opacity(collapsed ? 1 : 0)
                    .scaleEffect(collapsed || reduceMotion ? 1 : 0.8)
                    .animation(Motion.control(reduceMotion: reduceMotion), value: collapsed)
                    .accessibilityHidden(!collapsed)
            }
            .sharedBackgroundVisibility(.hidden)
        }
    }
}

/// The background of Réglages and its pushed pages: the screen under Réglages, blurred
/// (docs/design-rules.md, section 8). The same as `ClassicSettingsBackground`.
struct RXSettingsBackdrop: ViewModifier {
    func body(content: Content) -> some View {
        content
            .modifier(RXPullDownToDismiss())
            .background(RXFrostedBackdrop().ignoresSafeArea())
            .containerBackground(Color.clear, for: .navigation)
    }
}

/// The keys of the Home cards picked in Réglages > Personnaliser l'accueil, in the browse defaults
/// (the same keys and defaults as `HomeTab`, which reads them).
enum HomeCardKeys {
    static let nearby = "onepass.home.showsNearbyCard"
    static let profile = "onepass.home.showsProfile"
    static let frequent = "onepass.home.showsFrequent"
    static let crypto = "onepass.home.showsCrypto"
    /// The Pro offer card was closed (kept in the shared defaults, see `ProOfferStore`).
    static let proOffer = ProOfferStore.dismissedKey
}

/// Réglages > Personnaliser l'accueil (RX): the cards the RX Home shows under its own sections. The
/// RX Home has no navigation bar, so the options menu of the classic Home is here. Favoris and
/// Récemment utilisés are part of the RX Home itself, so they are not listed.
struct RXHomeCardsSettings: View {
    @AppStorage(HomeCardKeys.nearby, store: AppModel.browseDefaults) private var showsNearby = false
    @AppStorage(HomeCardKeys.profile, store: AppModel.browseDefaults) private var showsProfile = false
    @AppStorage(HomeCardKeys.frequent, store: AppModel.browseDefaults) private var showsFrequent = true
    @AppStorage(HomeCardKeys.crypto, store: AppModel.browseDefaults) private var showsCrypto = true

    private typealias RX = Theme.RX

    var body: some View {
        ScrollView {
            RXCard {
                toggle("À proximité", isOn: $showsNearby, id: "nearby")
                toggle("Profil", isOn: $showsProfile, id: "profile")
                toggle("home.frequentlyUsed", isOn: $showsFrequent, id: "frequent")
                toggle("crypto.title", isOn: $showsCrypto, id: "crypto")
            }
            .padding(RX.Space.gutter)
        }
        .modifier(RXSettingsBackdrop())
        .navigationTitle(Text("rx.settings.homeCards"))
        .navigationBarTitleDisplayMode(.inline)
        .accessibilityIdentifier("rx.homeCards")
    }

    private func toggle(_ title: LocalizedStringKey, isOn: Binding<Bool>, id: String) -> some View {
        Toggle(isOn: isOn) {
            Text(title)
                .rxFont(.bodyMedium)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .dbText(maxLines: 2)
        }
        .tint(RX.Palette.accent.color)
        .padding(.horizontal, RX.Space.l)
        .padding(.vertical, RX.Space.m)
        .frame(minHeight: RX.Metrics.menuPitch)
        .accessibilityIdentifier("rx.homeCards.\(id)")
    }
}

#endif

/// The account in the RX look: a round photo, or the initials on a graphite disc, with a soft white
/// ring.
struct RXAvatar: View {
    let initials: String
    var photo: Image?
    var size: CGFloat = 40
    var ring = true

    var body: some View {
        Group {
            if let photo {
                photo.resizable().scaledToFill()
            } else {
                Text(verbatim: initials.isEmpty ? "?" : initials)
                    .font(Theme.RX.Glyph.font(size * 0.38, weight: .bold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(RXInk.disc)
            }
        }
        .frame(width: size, height: size)
        .clipShape(Circle())
        .overlay {
            if ring { Circle().strokeBorder(.white.opacity(0.6), lineWidth: 2) }
        }
        .accessibilityHidden(true)
    }
}

/// The page of the plan: its name in the bar, the App Store subscription when the person has one,
/// then what the plan includes. Drawn like the other pages of Réglages (docs/design-rules.md, 3.3: no
/// picture behind a title). Each line opens the page of Réglages that holds it, and every benefit
/// listed is a feature of this build. The name is the plan this install runs on.
struct RXPlanPage: View {
    @Environment(AppModel.self) private var model
    #if os(macOS)
    @Environment(\.rxMacSettingsSelect) private var select
    #endif

    private typealias RX = Theme.RX

    var body: some View {
        let plan = model.planSummary
        ScrollView {
            VStack(spacing: RX.Space.l) {
                if plan.managedByStore {
                    RXCard {
                        ManageSubscriptionButton {
                            RXFrostedRow(Text("pro.settings.manage"), systemImage: "creditcard.fill")
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("rx.plan.manage")
                    }
                }
                VStack(alignment: .leading, spacing: RX.Space.s) {
                    Text("rx.plan.included")
                        .rxFont(.headline)
                        .foregroundStyle(RX.Palette.textPrimary.color)
                        .padding(.horizontal, RX.Space.l)
                        .accessibilityAddTraits(.isHeader)
                    RXCard {
                        benefit(.family, Text("rx.perks.family.title"))
                        benefit(.security, Text("rx.perks.keys.title"))
                        benefit(.autofill, Text("Passkeys"))
                        benefit(.travel, Text("Travel Mode"))
                        benefit(.vaults, Text("rx.plan.vaults"))
                        benefit(.contacts, Text("rx.plan.sharing"))
                        benefit(.organisation, Text("rx.plan.organisation"))
                        benefit(.devices, Text("rx.plan.devices"))
                        benefit(.crypto, Text("rx.plan.crypto"))
                    }
                }
            }
            .rxPress()
            .padding(RX.Space.gutter)
        }
        .navigationTitle(plan.name)
        #if os(iOS)
        .modifier(RXSettingsBackdrop())
        .navigationBarTitleDisplayMode(.inline)
        #else
        .background(RX.Palette.pageBackground.color.ignoresSafeArea())
        #endif
        .accessibilityIdentifier("rx.plan")
    }

    @ViewBuilder private func benefit(_ page: SettingsPage, _ title: Text) -> some View {
        #if os(macOS)
        if let select {
            // In the Réglages page of the main window: the page opens in place.
            Button { select(.page(page)) } label: { RXFrostedRow(title, systemImage: page.symbol) }
                .buttonStyle(.plain)
                .accessibilityIdentifier("rx.plan.\(page.rawValue)")
        } else {
            benefitLink(page, title)
        }
        #else
        benefitLink(page, title)
        #endif
    }

    private func benefitLink(_ page: SettingsPage, _ title: Text) -> some View {
        NavigationLink(value: SettingsRoute.page(page)) {
            RXFrostedRow(title, systemImage: page.symbol)
        }
        .accessibilityIdentifier("rx.plan.\(page.rawValue)")
    }
}

/// The QR button of Réglages: the account as a contact card (vCard 3.0 with the display name
/// only), drawn as a QR code on the device with CoreImage. Nothing leaves the device until the
/// person shares the card; no server is involved. A page that scrolls, so Partager stays reachable
/// at every text size. The iPhone pushes it inside Réglages; the Mac shows it in a sheet. When the
/// code cannot be drawn, the page says so in its place, offers Réessayer, and Partager still sends
/// the card.
struct RXProfileQRPage: View {
    @Environment(AppModel.self) private var model
    /// Taps on Partager, for its haptic.
    @State private var shares = 0
    /// Taps on Réessayer: each one draws the code again (and plays its haptic).
    @State private var attempts = 0

    private typealias RX = Theme.RX

    private var name: String {
        let trimmed = model.settings.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? String(localized: "app.myAccount") : trimmed
    }

    /// The vCard text: FN is the whole name, N splits the last word off as the family name. The
    /// characters vCard escapes (RFC 6350 3.4) are escaped.
    var card: String {
        let words = name.split(separator: " ").map(String.init)
        let family = words.count > 1 ? words[words.count - 1] : ""
        let given = words.count > 1 ? words.dropLast().joined(separator: " ") : name
        return "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:\(Self.escape(name))\r\n"
            + "N:\(Self.escape(family));\(Self.escape(given));;;\r\nEND:VCARD\r\n"
    }

    /// The code of the card, or nil when CoreImage cannot draw it. Debug builds:
    /// `-OnePassDemoQRFail YES` fails the first try, so the fallback and Réessayer can be seen.
    private func code(attempt: Int) -> CGImage? {
        #if DEBUG
        if attempt == 0, UserDefaults.standard.bool(forKey: "OnePassDemoQRFail") { return nil }
        #endif
        return PairingQRView.image(card, side: 720)
    }

    private static func escape(_ text: String) -> String {
        text.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: ",", with: "\\,")
            .replacingOccurrences(of: ";", with: "\\;")
            .replacingOccurrences(of: "\n", with: " ")
    }

    var body: some View {
        ScrollView {
            VStack(spacing: RX.Space.l) {
                RXAvatar(initials: model.initials, photo: model.profileImage, size: RX.Metrics.avatarLarge, ring: false)
                Text(verbatim: name)
                    .rxFont(.title)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .multilineTextAlignment(.center)
                    .dbText(maxLines: 2)
                let image = code(attempt: attempts)
                Group {
                    if let image {
                        // A labelled image, not `Image(decorative:)`: a decorative image is hidden
                        // from accessibility, and a label added afterwards does not bring it back,
                        // so VoiceOver (and the UI tests) never found the drawn code.
                        Image(image, scale: 3, label: Text("rx.profileQR.code"))
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(maxWidth: RX.Metrics.profileQR)
                            .padding(RX.Space.l)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous))
                            .padding(.vertical, RX.Space.s)
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel(Text("rx.profileQR.code"))
                            .accessibilityAddTraits(.isImage)
                            .accessibilityIdentifier("rx.profileQR.code")
                        Text("rx.profileQR.hint")
                            .rxFont(.callout)
                            .foregroundStyle(RX.Palette.textSecondary.color)
                            .multilineTextAlignment(.center)
                            .dbText()
                    } else {
                        fallback
                    }
                }
                .dbAnimation(value: image == nil)
                ShareLink(item: card, preview: SharePreview(Text(verbatim: name))) {
                    Label("rx.profileQR.share", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(.borderedProminent).tint(Theme.accent)
                // ShareLink has no action to observe: count the taps for the haptic.
                .simultaneousGesture(TapGesture().onEnded { shares += 1 })
                .dbHaptic(.selection, trigger: shares)
                .accessibilityIdentifier("rx.profileQR.share")
            }
            .padding(.horizontal, RX.Space.xl)
            .padding(.vertical, RX.Space.xl)
            .frame(maxWidth: .infinity)
        }
        #if os(iOS)
        .modifier(RXSettingsBackdrop())
        #else
        .background(RX.Palette.pageBackground.color.ignoresSafeArea())
        #endif
        .navigationTitle(Text("rx.profileQR.open"))
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .accessibilityIdentifier("rx.profileQR")
    }

    /// In place of the code when it cannot be drawn: what happened, that Partager still works, and
    /// Réessayer. The same square as the code, so Partager does not jump when the code comes back.
    private var fallback: some View {
        VStack(spacing: RX.Space.m) {
            Image(systemName: "qrcode")
                .rxFont(.title)
                .foregroundStyle(RX.Palette.textTertiary.color)
                .accessibilityHidden(true)
            Text("rx.profileQR.failed.title")
                .rxFont(.bodyMedium)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .multilineTextAlignment(.center)
                .dbText()
            Text("rx.profileQR.failed.message")
                .rxFont(.callout)
                .foregroundStyle(RX.Palette.textSecondary.color)
                .multilineTextAlignment(.center)
                .dbText()
            Button {
                attempts += 1
            } label: {
                Label("Réessayer", systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .dbHaptic(.selection, trigger: attempts)
            .accessibilityIdentifier("rx.profileQR.retry")
        }
        .padding(RX.Space.l)
        .frame(maxWidth: RX.Metrics.profileQR + 2 * RX.Space.l, minHeight: RX.Metrics.profileQR + 2 * RX.Space.l)
        .background(RX.Palette.cardBackground.color, in: RoundedRectangle(cornerRadius: RX.Radius.card, style: .continuous))
        .padding(.vertical, RX.Space.s)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.profileQR.fallback")
    }
}

#if os(macOS)
/// The Mac Settings window: the profile QR page in a sheet, with the system close button.
struct RXProfileQRSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            RXProfileQRPage()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(role: .close) { dismiss() }
                            .accessibilityIdentifier("rx.profileQR.done")
                            .tint(.primary)
                    }
                }
        }
        .frame(minWidth: 380, minHeight: 520)
    }
}
#endif
