import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Accueil: the search, the favorites and the items used last, then what needs the person. The
/// title and the search scroll with the wallpaper.
struct RXHomePage<Notices: View, Extras: View>: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openPhoneTab) private var openTab
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.phoneTabScrollToTop) private var scrollToTop
    let itemCount: Int
    let recents: [FfiItemSummary]
    let favorites: [FfiItemSummary]
    /// What stopped working or waits for an answer, first on the sheet.
    let notices: Notices
    let extras: Extras

    private typealias RX = Theme.RX

    init(
        itemCount: Int, recents: [FfiItemSummary], favorites: [FfiItemSummary],
        @ViewBuilder notices: () -> Notices, @ViewBuilder extras: () -> Extras
    ) {
        self.itemCount = itemCount
        self.recents = recents
        self.favorites = favorites
        self.notices = notices()
        self.extras = extras()
    }

    var body: some View {
        let wallpaper = RXWallpaper.resolve(wallpaperID, colorScheme: colorScheme)
        RXHeroPage(photo: wallpaper.image, lightPhoto: wallpaper.isLight, livePhoto: liveWallpaper,
            flowPhoto: wallpaper.flows,
            initialOffset: Self.demoScroll, scrollToTop: scrollToTop) {
            VStack(spacing: RX.Space.l) {
                RXHomeTitleRow()
                GlassEffectContainer(spacing: RX.Space.xs) { controls }
            }
            .padding(.top, RX.Space.xl)
            .environment(\.colorScheme, wallpaper.isLight ? .light : .dark)
        } sheet: {
            VStack(spacing: RX.Space.l) {
                notices
                if itemCount == 0 {
                    firstItemCard
                } else {
                    if !favorites.isEmpty || recents.isEmpty { favoritesCard }
                    if !recents.isEmpty { recentCard }
                    // Under the items: it arrives after the check, and must not move them.
                    RXHomeScore()
                }
                extras
            }
        }
        // Here, not on the alert: an empty view never runs its task.
        .task(id: model.session.summariesRevision) { model.watchtower.refreshIfNeeded(model.session) }
    }

    @Environment(\.colorScheme) private var colorScheme
    /// The art behind the hero: the default (light or dark with the appearance), a theme of
    /// Réglages > Général > Fond d'écran, or an imported photo.
    @AppStorage(RXWallpaper.storageKey, store: AppModel.browseDefaults) private var wallpaperID = RXWallpaper.automatic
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

    private var controls: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: RX.Space.m))
            : AnyLayout(HStackLayout(spacing: RX.Space.s))
        return layout {
            Button { openTab(.search) } label: {
                Label("common.search", systemImage: "magnifyingglass")
                    .rxFont(.calloutMedium)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, RX.Space.l)
                    .frame(minHeight: RX.Metrics.minTapTarget)
                    .contentShape(Capsule())
                    .rxGlass(in: Capsule())
            }
            .buttonStyle(.plain)
            // The tab bar has a button of the same name.
            .accessibilityLabel(Text("browse.searchItems"))
            .accessibilityIdentifier("rx.home.search")
            HStack(spacing: RX.Space.s) {
                Button { model.showGenerator = true } label: {
                    Text("Générer")
                        .rxFont(.calloutMedium)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                        .padding(.horizontal, RX.Space.l)
                        .frame(minHeight: RX.Metrics.minTapTarget)
                        .contentShape(Capsule())
                        .rxGlass(in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("rx.home.generate")
                Button { model.showNewItemPicker = true } label: { RXGlassGlyph(systemImage: "plus") }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("Nouvel élément"))
                    .accessibilityIdentifier("rx.home.newItem")
            }
            .layoutPriority(1)
        }
        .foregroundStyle(RX.Palette.textPrimary.color)
    }

    /// An empty vault: the one button that starts it.
    private var firstItemCard: some View {
        RXCard {
            RXCardHeader(Text("browse.vaultEmpty2"))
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
            .padding(.vertical, RX.Space.s)
            .accessibilityIdentifier("home.firstItem")
        }
        .accessibilityElement(children: .contain)
    }

    private var recentCard: some View {
        RXCard {
            RXHomeHeader(title: "Récents", route: .recents, id: "rx.home.seeAll")
            RXHomeRows(items: Array(recents.prefix(HomeTab.cardRows)))
        }
        // The card keeps its identifier without lending it to the buttons inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("home.recents")
    }

    /// Show complete tiles at rest. The shelf still scrolls and snaps by favorite.
    private var favoritesCard: some View {
        RXCard {
            if favorites.isEmpty {
                RXCardHeader(Text("Favoris"))
                RXCardMessage(Text("browse.tapItemsStarTo"))
            } else {
                RXHomeHeader(title: "Favoris", route: .list(.favorites), id: "rx.home.favorites.all")
                favoriteShelf
            }
        }
        // The card keeps its identifier without lending it to the buttons inside.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("home.favorites")
    }

    @ViewBuilder private var favoriteShelf: some View {
        if typeSize > .large {
            // At larger sizes, give names a full line and keep the same shortcuts
            // visible rather than pushing them out of the horizontal viewport.
            ForEach(favorites.prefix(4), id: \.id) { summary in
                favoriteLink(RXFavorite(summary: summary)) {
                    HStack(spacing: RX.Space.m) {
                        RXSummaryIcon(summary: summary, size: RX.Metrics.itemLogo)
                            .accessibilityHidden(true)
                        Text(summary.title)
                            .font(.body)
                            .multilineTextAlignment(.leading)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, RX.Space.l)
                    .padding(.vertical, RX.Space.s)
                }
            }
        } else {
            RXCarousel(nil, items: favorites.map(RXFavorite.init), spacing: 0) { favorite in
                favoriteLink(favorite) {
                    VStack(spacing: RX.Space.s) {
                        RXSummaryIcon(summary: favorite.summary, size: 48)
                            .frame(width: 52, height: 52)
                            .accessibilityHidden(true)
                        Text(favorite.summary.title)
                            .font(.footnote)
                            .multilineTextAlignment(.center)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.horizontal, RX.Space.xs)
                            .frame(maxHeight: .infinity, alignment: .top)
                    }
                    .containerRelativeFrame(.horizontal) { width, _ in
                        let count = min(5, max(1, Int(width / RX.Metrics.favoriteWidth)))
                        return width / CGFloat(count)
                    }
                }
            }
            .padding(.horizontal, RX.Space.s)
            .padding(.top, RX.Space.xs)
            .padding(.bottom, RX.Space.m)
        }
    }

    private func favoriteLink(_ favorite: RXFavorite, @ViewBuilder label: () -> some View) -> some View {
        PhoneItemLink(ref: favorite.ref) {
            label()
                .foregroundStyle(RX.Palette.textPrimary.color)
                .contentShape(.rect)
                .accessibilityElement(children: .combine)
        }
        .rxPress()
        .itemCopyMenu(favorite.summary)
        .accessibilityIdentifier("rx.home.favorite.\(favorite.summary.title)")
    }
}

/// The title of a Home card, which opens the whole section.
private struct RXHomeHeader: View {
    let title: LocalizedStringKey
    let route: PhoneRoute
    let id: String

    private typealias RX = Theme.RX

    var body: some View {
        NavigationLink(value: route) {
            HStack(spacing: RX.Space.xs) {
                Text(title)
                    .rxFont(.headline)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .dbText(maxLines: 2)
                RXChevron()
                Spacer(minLength: 0)
            }
            .padding(.horizontal, RX.Space.l)
            .frame(minHeight: RX.Metrics.minTapTarget)
            .contentShape(.rect)
        }
        .rxPress()
        .routeZoomSource(route)
        .accessibilityAddTraits(.isHeader)
        .accessibilityHint(Text("rx.home.seeAll"))
        .accessibilityIdentifier(id)
    }
}

/// Item rows of a Home card.
private struct RXHomeRows: View {
    let items: [FfiItemSummary]

    var body: some View {
        ForEach(items, id: \.id) { summary in
            PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                RXSummaryRow(summary: summary)
            }
            .rxPress()
            .itemCopyMenu(summary)
        }
    }
}

/// Fréquemment utilisés: what neither the favorites nor the recents above already show.
struct RXHomeFrequentCard: View {
    let items: [FfiItemSummary]

    var body: some View {
        RXCard {
            RXCardHeader(Text("home.frequentlyUsed"))
            RXHomeRows(items: items)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("home.frequent")
    }
}

/// "Urgence" (OP-40): shown once an item is on the emergency sheet.
struct RXHomeEmergencyCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.session.summaries.contains(where: { $0.emergency && $0.trashedAt == nil && !$0.archived }) {
            RXCard {
                NavigationLink(value: PhoneRoute.emergency) {
                    RXMenuRow(Text("emergency.title"), systemImage: "cross.case.fill")
                }
                .rxPress()
            }
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("rx.home.emergency")
        }
    }
}

/// Accueil > Récents: every item used, last first, with when.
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
                        RXSummaryRow(summary: summary, showsDate: true)
                    }
                    .rxPress()
                    .itemCopyMenu(summary)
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

/// An item of the iPhone Home: its icon (loaded like the list rows), the title, what tells it from
/// another one, and on the Récents page when it was last used.
struct RXSummaryRow: View {
    let summary: FfiItemSummary
    var showsDate = false

    var body: some View {
        RXItemRow(
            title: Text(summary.title),
            subtitle: summary.listSubtitle.isEmpty ? nil : Text(summary.listSubtitle),
            value: showsDate ? summary.lastUsedAt.map(Self.usedLabel) : nil,
            valueColor: Theme.RX.Palette.textSecondary.color,
            // A date reads small and secondary, as in Apple's lists (audit M10).
            valueTypography: .footnote
        ) {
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

/// What the last Watchtower run says (the Mac Home, the plan card): the score of the last report, a
/// failed first run (with a retry), the last score after a failed refresh (with a retry), or a run on
/// its way.
enum RXScoreStatus: Equatable {
    case checking
    case failed
    case score(Int)
    case alert(Int, WatchtowerAlerts.Alert)
    case incomplete(Int)
    case improve(Int)
    /// The last refresh failed: the figure is the previous report's, the headline says it is old.
    case stale(Int)

    @MainActor static func of(_ watchtower: WatchtowerModel) -> RXScoreStatus {
        let failed = if case .failed = watchtower.phase { true } else { false }
        guard let report = watchtower.report else { return failed ? .failed : .checking }
        let value = Int(report.score)
        if failed { return .stale(value) }
        if let alert = WatchtowerAlerts.priority(in: report) { return .alert(value, alert) }
        if WatchtowerCard.alertGap(report: report, checkBreaches: watchtower.checkBreaches,
            breachCatalog: watchtower.breachCatalogUsed, isRunning: watchtower.isRunning) != nil {
            return .incomplete(value)
        }
        if report.checks.contains(where: { !$0.itemIds.isEmpty }) { return .improve(value) }
        return .score(value)
    }

    var score: Int? {
        switch self {
        case .score(let score), .stale(let score), .alert(let score, _), .incomplete(let score), .improve(let score): score
        case .checking, .failed: nil
        }
    }

    var symbol: String {
        switch self {
        case .alert: "exclamationmark.shield.fill"
        case .score(80...): "checkmark.shield.fill"
        default: "shield"
        }
    }

    /// Monochrome: the filled shield and the words carry the alert.
    @MainActor var tint: Color {
        if case .alert = self { .primary } else { .secondary }
    }

    /// The last run failed: the Home offers to run it again.
    var canRetry: Bool { self == .failed || { if case .stale = self { true } else { false } }() }

    /// The headline in words (Clarity), the same on the iPhone and the Mac (audit M9).
    var headline: LocalizedStringKey {
        switch self {
        case .checking: "rx.home.status.checking"
        case .failed: "rx.home.status.failed"
        case .stale: "rx.home.status.stale"
        case .alert(_, let alert): RXWatchtowerText.alertKey(alert.check, count: alert.count)
        case .incomplete: "rx.watchtower.notChecked"
        case .improve: "rx.home.status.improve"
        case .score: "rx.watchtower.allClear"
        }
    }
}

#if os(iOS)
/// An exposed or expiring item, from the last Watchtower report: one row that opens the page.
/// Nothing when no alert is up.
struct RXHomeScore: View {
    @Environment(AppModel.self) private var model
    @Environment(\.pushPhoneRoute) private var push

    private typealias RX = Theme.RX

    var body: some View {
        if let report = model.watchtower.report, let alert = WatchtowerAlerts.priority(in: report) {
            // The words of the Watchtower page, where the row leads, when the alert is about one item.
            let named = WatchtowerCard.namedAlert(in: report, of: model.session.summaries)
            // Pushed on Accueil's stack rather than a tab switch, so the page zooms out of this
            // row and back into it, as items zoom out of their rows (owner request 2026-11-25).
            Button { push(.watchtowerPage) } label: {
                HStack(spacing: RX.Space.m) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.title3)
                        .foregroundStyle(RX.Palette.textPrimary.color)
                        .accessibilityHidden(true)
                    (named ?? Text(RXWatchtowerText.alertKey(alert.check, count: alert.count)))
                        .rxFont(.bodyMedium)
                        .foregroundStyle(RX.Palette.textPrimary.color)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    RXChevron()
                }
                .padding(RX.Space.l)
                .contentShape(.rect)
                .accessibilityElement(children: .combine)
            }
            .rxPress()
            .background(RX.Palette.cardBackground.color, in: .rect(cornerRadius: RX.Radius.card, style: .continuous))
            .routeZoomSource(.watchtowerPage)
            .transition(.opacity.animation(Motion.fade))
            .accessibilityHint(Text("rx.home.score.hint"))
            .accessibilityIdentifier("rx.home.score")
        }
    }
}
#endif
