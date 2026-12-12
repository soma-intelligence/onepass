import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Accueil in the RX look (Penpot "iPhone · Home"): a photo hero (the security score, three quick
/// actions) that the page sheet scrolls over. The sheet holds the mock's cards in its order
/// (Récents, Favoris, Coffres) followed by the classic cards (`extras`). The navigation bar shows,
/// transparent over the art: the account menu and the large title "Accueil" are set by `HomeTab`,
/// the art runs up behind them.
struct RXHomePage<Extras: View>: View {
    @Environment(AppModel.self) private var model
    let itemCount: Int
    let recents: [FfiItemSummary]
    let favorites: [FfiItemSummary]
    let extras: Extras

    private typealias RX = Theme.RX

    init(itemCount: Int, recents: [FfiItemSummary], favorites: [FfiItemSummary], @ViewBuilder extras: () -> Extras) {
        self.itemCount = itemCount
        self.recents = recents
        self.favorites = favorites
        self.extras = extras()
    }

    var body: some View {
        RXHeroPage(photo: wallpaper.image, lightPhoto: lightHero, livePhoto: liveWallpaper,
            flowPhoto: wallpaper.flows,
            initialOffset: Self.demoScroll) {
            // One block under the large title (layout 2, owner pick 2026-12-02): air above the
            // greeting, then the status, the score and the actions at one rhythm.
            // One token per gap between the blocks (audit F1): 32 above the actions, the page's
            // 24 under them. Above the greeting 48, the room the search field left under the
            // large title (owner decision 2026-12-03), so the block sits balanced in the photo.
            VStack(spacing: RX.Space.xxl) {
                RXHomeScore(itemCount: itemCount)
                quickActions
            }
            .padding(.top, RX.Space.xxl + RX.Space.l)
            .environment(\.colorScheme, lightHero ? .light : .dark)
        } sheet: {
            VStack(spacing: RX.Space.l) {
                RXPlanCard()
                if itemCount == 0 {
                    // An empty vault keeps the same page (audit M7): the first item comes first.
                    firstItemCard
                } else {
                    recentCard
                    favoritesCard
                }
                emergencyCard
                vaultsCard
                extras
            }
        }
    }

    @Environment(\.colorScheme) private var colorScheme
    /// Light appearance: the airy art (Clarity) with dark words and white disc actions; dark
    /// appearance: the indigo art with white words and glass actions.
    private var lightHero: Bool { wallpaper.isLight }
    /// The art behind the hero: the default (light or dark with the appearance), a theme of
    /// Réglages > Général > Fond d'écran, or an imported photo.
    @AppStorage(RXWallpaper.storageKey, store: AppModel.browseDefaults) private var wallpaperID = RXWallpaper.automatic
    private var wallpaper: RXWallpaper.Resolved { RXWallpaper.resolve(wallpaperID, colorScheme: colorScheme) }
    @AppStorage(RXWallpaper.liveKey, store: AppModel.browseDefaults) private var liveWallpaper = true

    /// Captures: `-OnePassDemoScroll <points>` starts Accueil scrolled. Debug builds only.
    private static var demoScroll: CGFloat? {
        #if DEBUG
        let value = UserDefaults.standard.double(forKey: "OnePassDemoScroll")
        return value > 0 ? CGFloat(value) : nil
        #else
        return nil
        #endif
    }

    /// New item, Generate, Share (the security score). No "More" menu: everything it held is a
    /// direct row of the account menu (Réglages, Importer, Scanner un code, Configurer un appareil,
    /// Verrouiller), and the duplicates have their own banner on the sheet.
    private var quickActions: some View {
        let score = model.watchtower.report.map { Int($0.score) }
        return QuickActionRow {
            // "Ajouter" under the disc (one short word, so the three labels sit on one line in
            // every language); VoiceOver still says "Nouvel élément".
            Button { model.showNewItemPicker = true } label: {
                QuickActionLabel(Text("rx.home.action.add"), systemImage: "plus", onPhoto: !lightHero)
            }
            .accessibilityLabel(Text("Nouvel élément"))
            .accessibilityIdentifier("rx.home.newItem")
            Button { model.showGenerator = true } label: {
                QuickActionLabel(Text("Générer"), systemImage: "key.horizontal", onPhoto: !lightHero)
            }
            .accessibilityIdentifier("rx.home.generate")
            ShareLink(item: String(localized: "browse.myOnepassSecurityScore \(score ?? 0)")) {
                QuickActionLabel(Text("common.share"), systemImage: "square.and.arrow.up", onPhoto: !lightHero)
            }
            .disabled(score == nil)
            .accessibilityIdentifier("rx.home.share")
        }
        // No haptic on a navigation tap (audit M3): Apple keeps them for results.
        .rxPress()
        .background { if lightHero { lightActionsVeil } }
    }

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    /// Light appearance: the dark labels sit low on the light art, where the sphere's purple
    /// reflection runs darkest (under Générer above all) and the page veil is at its thinnest. A
    /// soft white pool under the row, light pooling under the white discs, lifts that band so the
    /// labels keep their contrast; stronger under Reduce Transparency or Increase Contrast.
    private var lightActionsVeil: some View {
        let flat = Theme.Wash.isFlat(increaseContrast: contrast == .increased, reduceTransparency: reduceTransparency)
        let white = Color.white.opacity(flat ? RX.Veil.lightHero(flat: true)[2] : Self.actionsVeil)
        // A gradient, not a blurred shape: a blur (or `accessibilityHidden` on it) leaves an empty
        // element in the accessibility tree, which the audit reports as one with no description.
        return EllipticalGradient(
            stops: [
                .init(color: white, location: 0),
                .init(color: white, location: 0.55),
                .init(color: .white.opacity(0), location: 1),
            ])
            .padding(.horizontal, -RX.Space.l)
            .padding(.vertical, -RX.Space.l)
            .allowsHitTesting(false)
    }

    /// The white pool under the light quick actions (between the hero veil's middle and bottom).
    private static var actionsVeil: Double { 0.55 }

    /// An empty vault: what goes in it and the one button that starts it (the classic words).
    private var firstItemCard: some View {
        RXCard {
            RXCardHeader(Text("browse.vaultEmpty2"))
            RXCardMessage(Text("browse.passwordsCardsIdentitiesNotes"))
            Button { model.showNewItemPicker = true } label: {
                Text("browse.createFirstItem")
                    .rxFont(.calloutMedium)
                    .foregroundStyle(RX.Palette.onAccent.color)
                    .dbText(maxLines: 2)
                    .padding(.horizontal, RX.Space.l)
                    .frame(maxWidth: .infinity, minHeight: RX.Metrics.minTapTarget)
                    .background(RX.Palette.accent.color, in: Capsule())
            }
            .rxPress()
            .padding(.horizontal, RX.Space.l)
            .padding(.bottom, RX.Space.m)
            .accessibilityIdentifier("home.firstItem")
        }
        .accessibilityElement(children: .contain)
    }

    /// Récents: the last items used, or how the card fills (classic parity: the same words).
    private var recentCard: some View {
        RXCard {
            HStack(alignment: .firstTextBaseline) {
                RXCardHeader(Text("Récents"))
                if !recents.isEmpty {
                    // The same section in full (audit M1), not every item in another order.
                    NavigationLink(value: PhoneRoute.recents) {
                        Text("rx.home.seeAll")
                            .rxFont(.calloutMedium)
                            .foregroundStyle(RX.Palette.accentText.color)
                            .dbText(maxLines: 1)
                            .frame(minHeight: RX.Metrics.minTapTarget)
                            .contentShape(Rectangle())
                    }
                    .rxPress()
                    .routeZoomSource(.recents)
                    .padding(.trailing, RX.Space.l)
                    .accessibilityIdentifier("rx.home.seeAll")
                }
            }
            if recents.isEmpty {
                RXCardMessage(Text("browse.itemsUsedAppearHere"))
            } else {
                ForEach(recents.prefix(3), id: \.id) { summary in
                    PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                        RXSummaryRow(summary: summary)
                    }
                    .rxPress()
                }
            }
        }
        // The card keeps its identifier without lending it to the buttons inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("home.recents")
    }

    /// Favoris as a carousel (D-CAROUSELS): tiles snap one by one, the next one peeks.
    private var favoritesCard: some View {
        RXCard {
            RXCardHeader(Text("Favoris"))
            if favorites.isEmpty {
                RXCardMessage(Text("browse.tapItemsStarTo"))
            } else {
                RXCarousel(nil, items: favorites.map(RXFavorite.init), spacing: RX.Space.s, inset: RX.Space.l) { favorite in
                    PhoneItemLink(ref: favorite.ref) {
                        RXFavoriteTile(title: Text(favorite.summary.title)) {
                            RXSummaryIcon(summary: favorite.summary, size: RX.Metrics.favoriteLogo)
                        }
                    }
                    .rxPress()
                    .accessibilityIdentifier("rx.home.favorite.\(favorite.summary.title)")
                }
                .padding(.top, RX.Space.s)
                .padding(.bottom, RX.Space.m)
            }
        }
        // The card keeps its identifier without lending it to the buttons inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("home.favorites")
    }

    /// "Urgence" (OP-40): shown once an item is on the emergency sheet.
    @ViewBuilder private var emergencyCard: some View {
        let count = model.session.summaries.filter { $0.emergency && $0.trashedAt == nil && !$0.archived }.count
        if count > 0 {
            RXCard {
                NavigationLink(value: PhoneRoute.emergency) {
                    RXItemRow(title: Text("emergency.title"), subtitle: Text("browse.items \(count)"), chevron: true) {
                        Image(systemName: "cross.case.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                            .frame(width: RX.Metrics.itemLead, height: RX.Metrics.itemLead)
                    }
                }
                .rxPress()
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("rx.home.emergency")
        }
    }

    private var vaultsCard: some View {
        let summaries = model.session.summaries
        return RXCard {
            RXCardHeader(Text("Coffres"))
            ForEach(model.session.vaults, id: \.id) { vault in
                let count = summaries.filter { ItemFilter.vault(vault.id).matches($0) }.count
                NavigationLink(value: PhoneRoute.list(.vault(vault.id))) {
                    RXItemRow(
                        title: Text(vault.meta.name), subtitle: Text("browse.items \(count)"), chevron: true
                    ) {
                        VaultIconTile(icon: vault.meta.icon, colorName: vault.meta.color, size: RX.Metrics.itemLead)
                    }
                }
                .rxPress()
                .routeZoomSource(.list(.vault(vault.id)))
            }
        }
        // The card keeps its identifier without lending it to the buttons inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.home.vaults")
    }
}

/// Accueil > Récents > Tout voir: the same rows as the card, every item used, last first.
struct RXRecentsPage: View {
    @Environment(AppModel.self) private var model

    /// How many rows the page lists.
    static let limit = 50

    var body: some View {
        let recents = model.session.recentlyUsed(limit: Self.limit).filter { $0.trashedAt == nil }
        ScrollView {
            RXCard {
                ForEach(recents, id: \.id) { summary in
                    PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                        RXSummaryRow(summary: summary)
                    }
                    .rxPress()
                }
            }
            .padding(.horizontal, Theme.RX.Space.gutter)
            .padding(.vertical, Theme.RX.Space.gutter)
        }
        .background(Theme.RX.Palette.pageBackground.color.ignoresSafeArea())
        .navigationTitle(Text("Récents"))
        .navigationBarTitleDisplayMode(.large)
        .environment(\.rxCards, true)
        .accessibilityIdentifier("rx.recents.page")
    }
}

/// A favourite as a carousel element.
private struct RXFavorite: Identifiable {
    let summary: FfiItemSummary
    var id: String { summary.id }
    var ref: ItemRef { ItemRef(vaultID: summary.vaultId, itemID: summary.id) }
}

#endif

/// An item of the RX Home (iPhone and Mac): its icon (loaded like the list rows), the title, the
/// subtitle, and when it was last used.
struct RXSummaryRow: View {
    let summary: FfiItemSummary

    var body: some View {
        RXItemRow(
            title: Text(summary.title),
            subtitle: Text(summary.listSubtitle.isEmpty ? ItemCategory.of(summary.itemType).singular : summary.listSubtitle),
            value: summary.lastUsedAt.map(Self.usedLabel),
            valueColor: Theme.RX.Palette.textSecondary.color,
            // A date reads small and secondary, as in Apple's lists (audit M10).
            valueTypography: .footnote
        ) {
            // The row's lead (44 pt), as the vault tiles of the card below: one text edge.
            RXSummaryIcon(summary: summary, size: Theme.RX.Metrics.itemLogo)
        }
    }

    /// "maintenant" for the last minute, then minutes, hours, "hier": the seconds counted up on
    /// every render ("il y a 6 s") and the row's width moved with them (jank audit J17).
    static func usedLabel(_ date: Date) -> Text {
        let now = Date()
        let shown = now.timeIntervalSince(date) < 60 ? now : date
        return Text(shown, format: .relative(presentation: .named, unitsStyle: .abbreviated))
    }
}

/// The icon of an item summary, as the list rows load it.
struct RXSummaryIcon: View {
    @Environment(AppModel.self) private var model
    let summary: FfiItemSummary
    let size: CGFloat
    @State private var resolved: ResolvedIcon?

    private var taskID: ItemIconTaskID { ItemIconTaskID(summary, epoch: model.iconEpoch) }

    var body: some View {
        ItemIcon(
            type: summary.itemType, title: summary.title, siteIcon: model.iconLoader.shownIcon(taskID, resolved: resolved),
            size: size, brand: summary.cardBrand, useCategory: summary.usesCategoryIcon,
            tint: ItemTint.color(named: summary.color), domain: ItemIconResolver.registrableDomain(summary.primaryUrl))
            .task(id: taskID) {
                let id = taskID
                resolved = ResolvedIcon(id: id, data: await model.iconLoader.icon(for: id.url, title: id.title, custom: id.custom))
            }
    }
}

/// What the Home score shows (iPhone and Mac), from the Watchtower model: the score of the last
/// report, a failed first run (with a retry), the last score after a failed refresh (with a retry),
/// or a run on its way.
enum RXScoreStatus: Equatable {
    case checking
    case failed
    case score(Int)
    /// The last refresh failed: the figure is the previous report's, the headline says it is old.
    case stale(Int)

    @MainActor static func of(_ watchtower: WatchtowerModel) -> RXScoreStatus {
        let failed = if case .failed = watchtower.phase { true } else { false }
        if let report = watchtower.report { return failed ? .stale(Int(report.score)) : .score(Int(report.score)) }
        return failed ? .failed : .checking
    }

    var score: Int? {
        switch self {
        case .score(let score), .stale(let score): score
        case .checking, .failed: nil
        }
    }

    /// The last run failed: the Home offers to run it again.
    var canRetry: Bool { self == .failed || { if case .stale = self { true } else { false } }() }

    /// The headline in words (Clarity), the same on the iPhone and the Mac (audit M9).
    var headline: LocalizedStringKey {
        switch self {
        case .checking: "rx.home.status.checking"
        case .failed: "rx.home.status.failed"
        case .stale: "rx.home.status.stale"
        case .score(80...): "rx.home.status.good"
        case .score(60..<80): "rx.home.status.almost"
        case .score: "rx.home.status.attention"
        }
    }
}

#if os(iOS)
/// The security score over the photo: the label with the item count, the figure over 100, the
/// status pill. Tapping it opens Watchtower, zooming out of the block.
struct RXHomeScore: View {
    @Environment(AppModel.self) private var model
    @Environment(\.pushPhoneRoute) private var push
    @Environment(\.colorScheme) private var colorScheme
    let itemCount: Int

    private typealias RX = Theme.RX

    /// "Bonjour Camille" (the first word of the display name), or "Bonjour" without one.
    private var greeting: Text {
        let first = model.settings.displayName.split(separator: " ").first.map(String.init) ?? ""
        return first.isEmpty ? Text("rx.home.hello") : Text("rx.home.hi \(first)")
    }

    /// The words-first headline (Clarity): the Display typography (Penpot), the largest words of
    /// the page (layout 2). It scales with Large Title under Dynamic Type up to 72 pt, as Weather
    /// caps its temperature (audit E3): the greeting, the chip and the actions keep growing, the
    /// headline stops before it pushes every card off the screen. It shrinks to fit two lines;
    /// the tracking keeps the token's ratio.
    private static let headlineBase: CGFloat = Theme.RX.Typography.display.spec.size
    private static let headlineMax: CGFloat = 72
    @ScaledMetric(relativeTo: .largeTitle) private var scaledHeadline: CGFloat = RXHomeScore.headlineBase
    private var headlineSize: CGFloat { min(scaledHeadline, Self.headlineMax) }

    private var headlineTracking: CGFloat {
        let token = RX.Typography.display.spec
        return token.tracking * headlineSize / token.size
    }

    var body: some View {
        let status = RXScoreStatus.of(model.watchtower)
        // One button: the whole score block opens Watchtower (no tap gesture, UX-PRESS-02).
        // Pushed on Accueil's stack rather than a tab switch, so the page zooms out of this
        // block and back into it, as items zoom out of their rows (owner request 2026-11-25).
        VStack(spacing: RX.Space.s) {
            Button { push(.watchtowerPage) } label: {
                VStack(spacing: RX.Space.s) {
                    greeting
                        .rxFont(.calloutMedium)
                        .foregroundStyle(.primary)
                        .dbText(maxLines: 2)
                    // While the first report runs, the headline keeps its place as a placeholder
                    // (audit M6): no 56 pt "Vérification…", no jump when the score lands.
                    Text(status == .checking ? RXScoreStatus.score(100).headline : status.headline)
                        .font(RX.Typography.display.font(size: headlineSize))
                        .tracking(headlineTracking)
                        .foregroundStyle(.primary)
                        .multilineTextAlignment(.center)
                        .dbText(maxLines: 2, minimumScale: 0.7)
                        .redacted(reason: status == .checking ? .placeholder : [])
                        .contentTransition(.opacity)
                }
                .frame(maxWidth: .infinity)
                .contentShape(Rectangle())
            }
            .rxPress()
            .routeZoomSource(.watchtowerPage)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(accessibilityLabel(status))
            .accessibilityHint(Text("rx.home.score.hint"))
            .accessibilityAddTraits(.isButton)
            .accessibilityIdentifier("rx.home.score")
            // The chip's slot: the score, or after a failed run the retry in its place, so the
            // hero keeps its height (audit M6). Hidden while the first report runs.
            ZStack {
                scoreChip(status.score ?? 100)
                    .opacity(status.score == nil || status.canRetry ? 0 : 1)
                    .accessibilityHidden(true)
                if status.canRetry {
                    Button {
                        model.watchtower.refresh(model.session)
                    } label: {
                        Label(DBStrings.tryAgain, systemImage: "arrow.clockwise")
                            .rxFont(.footnoteBold)
                            .foregroundStyle(.primary)
                            .padding(.horizontal, RX.Space.l)
                            .frame(minHeight: RX.Metrics.minTapTarget)
                            .rxGlass(in: Capsule(), onPhoto: colorScheme == .dark, interactive: true)
                    }
                    .rxPress()
                    .accessibilityIdentifier("rx.home.score.retry")
                }
            }
            .padding(.top, RX.Space.xs)
        }
        .animation(.smooth(duration: 0.35), value: status)
        // A retry that brings the score back: one success tap (audit M3), not one per press.
        .sensoryFeedback(trigger: status) { old, new in
            old.canRetry && !new.canRetry && new.score != nil ? .success : nil
        }
        // The score comes from the Watchtower report: computed here too when the tab was not opened.
        .task(id: model.session.summariesRevision) { model.watchtower.refreshIfNeeded(model.session) }
    }

    /// VoiceOver: "Tout va bien, score de sécurité 94 sur 100" (audit F5), the greeting left out.
    private func accessibilityLabel(_ status: RXScoreStatus) -> Text {
        guard let score = status.score else { return Text(status.headline) }
        return Text(status.headline) + Text(verbatim: ", ") + Text("rx.home.score.a11y \(score)")
    }

    /// The score as a chip: the shield, then the figure in rolling digits. A soft veil, not glass:
    /// it is a status, not a control (audit F3, glass only on controls).
    private func scoreChip(_ score: Int) -> some View {
        HStack(spacing: RX.Space.s) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundStyle(ScoreGauge.color(score))
                .accessibilityHidden(true)
            Text("rx.home.score")
                .rxFont(.footnoteBold)
            RXNumber(score, typography: .footnoteBold)
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, RX.Space.m)
        .padding(.vertical, RX.Space.s)
        .background(colorScheme == .dark ? Color.white.opacity(0.16) : Color.black.opacity(0.06), in: Capsule())
        .overlay { Capsule().strokeBorder(colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.06), lineWidth: 0.5) }
    }
}
#endif
