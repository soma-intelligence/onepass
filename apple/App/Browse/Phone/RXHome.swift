import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

#if os(iOS)

/// Accueil: where the vault stands and the three quick actions over the wallpaper, then the items
/// used last and the favorites on the sheet.
struct RXHomePage<Notices: View, Extras: View>: View {
    @Environment(AppModel.self) private var model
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
        RXWallpaperPage(initialOffset: Self.demoScroll, scrollToTop: scrollToTop) {
            VStack(spacing: 0) {
                RXHomeTitleRow()
                VStack(spacing: RX.Space.xxl) {
                    RXHomeStatus(isEmptyVault: itemCount == 0)
                    RXHomeActions()
                }
                .padding(.top, RX.Space.xxxl)
            }
            .padding(.top, RX.Space.xl)
        } sheet: {
            VStack(spacing: RX.Space.l) {
                notices
                if itemCount == 0 {
                    firstItemCard
                } else {
                    if !recents.isEmpty { recentCard }
                    if !favorites.isEmpty || recents.isEmpty { favoritesCard }
                }
                extras
            }
        }
        .task(id: model.session.summariesRevision) { model.watchtower.refreshIfNeeded(model.session) }
    }

    /// Captures: `-OnePassDemoScroll <points>` starts Accueil scrolled. Debug builds only.
    private static var demoScroll: CGFloat? {
        #if DEBUG
        let value = UserDefaults.standard.double(forKey: "OnePassDemoScroll")
        return value > 0 ? CGFloat(value) : nil
        #else
        return nil
        #endif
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
            RXHomeRows(items: Array(recents.prefix(HomeTab.cardRows)), showsDate: true)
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
                        RXSummaryIcon(summary: favorite.summary, size: 52)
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

/// The title of a Home card and "Tout voir": the whole line opens the section.
private struct RXHomeHeader: View {
    let title: LocalizedStringKey
    let route: PhoneRoute
    let id: String

    @Environment(\.dynamicTypeSize) private var typeSize

    private typealias RX = Theme.RX

    var body: some View {
        // Accessibility text sizes: one under the other, so neither word is cut.
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: RX.Space.xs))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: RX.Space.s))
        NavigationLink(value: route) {
            layout {
                Text(title)
                    .rxFont(.headline)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .dbText(maxLines: 2)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("rx.home.seeAll")
                    .rxFont(.calloutMedium)
                    .foregroundStyle(RX.Palette.accentText.color)
                    .dbText(maxLines: 1)
            }
            .padding(.horizontal, RX.Space.l)
            .frame(minHeight: RX.Metrics.minTapTarget)
            .contentShape(.rect)
        }
        .rxPress()
        .routeZoomSource(route)
        .accessibilityLabel(Text(title))
        .accessibilityAddTraits(.isHeader)
        .accessibilityHint(Text("rx.home.seeAll"))
        .accessibilityIdentifier(id)
    }
}

/// Item rows of a Home card.
private struct RXHomeRows: View {
    let items: [FfiItemSummary]
    var showsDate = false

    var body: some View {
        ForEach(items, id: \.id) { summary in
            PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                RXSummaryRow(summary: summary, showsDate: showsDate)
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
/// another one, and in Récents when it was last used.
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
extension RXScoreStatus {
    /// The large words over the wallpaper. What is exposed comes before the score, so a good figure
    /// never says "Tout va bien" over an open alert.
    var heroHeadline: LocalizedStringKey {
        switch self {
        case .alert(_, let alert) where alert.check == "expiring": "rx.home.status.expiring \(alert.count)"
        case .alert(_, let alert): "rx.home.status.atRisk \(alert.count)"
        case .improve(80...), .score(80...): "rx.home.status.good"
        case .improve, .score: "rx.home.status.improve"
        case .checking, .failed, .incomplete, .stale: headline
        }
    }

    /// What VoiceOver reads for them: an alert in full ("9 comptes exposés").
    var spokenHeadline: LocalizedStringKey {
        if case .alert = self { headline } else { heroHeadline }
    }

    /// The shield of the score chip.
    var chip: (symbol: String, color: Color) {
        switch self {
        case .alert(_, let alert) where alert.check == "expiring":
            ("exclamationmark.shield.fill", Theme.RX.Palette.warning.color)
        case .alert:
            ("exclamationmark.shield.fill", Theme.RX.Palette.negative.color)
        default:
            ((score ?? 0) >= 80 && !isIncomplete ? "checkmark.shield.fill" : "shield.fill",
             Theme.Wash.scaleColor(at: Double(score ?? 0) / 100))
        }
    }

    private var isIncomplete: Bool { if case .incomplete = self { true } else { false } }
}

/// The greeting, where the vault stands and the score, over the wallpaper: one button that opens
/// Watchtower. An empty vault has nothing to score: the greeting alone.
private struct RXHomeStatus: View {
    @Environment(AppModel.self) private var model
    @Environment(\.pushPhoneRoute) private var push
    @Environment(\.colorScheme) private var colorScheme
    let isEmptyVault: Bool

    private typealias RX = Theme.RX

    /// The headline follows Large Title under Dynamic Type up to this size, then stops before it
    /// pushes every card off the screen.
    private static let headlineMax: CGFloat = 72
    @ScaledMetric(relativeTo: .largeTitle) private var scaledHeadline: CGFloat = Theme.RX.Typography.display.spec.size

    /// "Bonjour Camille" (the first word of the display name), or "Bonjour" without one.
    private var greeting: Text {
        let first = model.settings.displayName.split(separator: " ").first.map(String.init) ?? ""
        return first.isEmpty ? Text("rx.home.hello") : Text("rx.home.hi \(first)")
    }

    var body: some View {
        if isEmptyVault {
            headline(greeting).accessibilityAddTraits(.isHeader)
        } else {
            status(RXScoreStatus.of(model.watchtower))
        }
    }

    private func status(_ status: RXScoreStatus) -> some View {
        VStack(spacing: RX.Space.m) {
            // Pushed on Accueil's stack rather than a tab switch, so the page zooms out of this
            // block and back into it (owner request 2026-11-25).
            Button { push(.watchtowerPage) } label: {
                VStack(spacing: RX.Space.m) {
                    VStack(spacing: RX.Space.xs) {
                        greeting
                            .rxFont(.bodyMedium)
                            .dbText(maxLines: 2)
                        // While the first report runs the words keep their place, so nothing jumps.
                        headline(Text(status == .checking ? "rx.home.status.good" : status.heroHeadline))
                            .redacted(reason: status == .checking ? .placeholder : [])
                    }
                    if !status.canRetry {
                        scoreChip(status).opacity(status.score == nil ? 0 : 1)
                    }
                }
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity)
                .contentShape(.rect)
                // On the words, not on the button: around it, VoiceOver found the button twice.
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(label(status))
            }
            .rxPress()
            .routeZoomSource(.watchtowerPage)
            .accessibilityHint(Text("rx.home.score.hint"))
            .accessibilityIdentifier("rx.home.score")
            if status.canRetry {
                Button { model.watchtower.refresh(model.session) } label: {
                    Label(DBStrings.tryAgain, systemImage: "arrow.clockwise")
                        .rxFont(.calloutMedium)
                        .foregroundStyle(.primary)
                        .padding(.horizontal, RX.Space.l)
                        .frame(minHeight: RX.Metrics.minTapTarget)
                        .rxGlass(in: Capsule(), onPhoto: colorScheme == .dark)
                }
                .rxPress()
                .accessibilityIdentifier("rx.home.score.retry")
            }
        }
    }

    private func headline(_ text: Text) -> some View {
        text
            .font(RX.Typography.display.font(size: min(scaledHeadline, Self.headlineMax)))
            .foregroundStyle(.primary)
            .multilineTextAlignment(.center)
            .dbText(maxLines: 2, minimumScale: 0.6)
            .frame(maxWidth: .infinity)
    }

    private func label(_ status: RXScoreStatus) -> Text {
        guard let score = status.score else { return Text(status.spokenHeadline) }
        return Text(status.spokenHeadline) + Text(verbatim: ", ") + Text("rx.home.score.a11y \(score)")
    }

    /// A state, not a control: a veil over the photo, no glass.
    private func scoreChip(_ status: RXScoreStatus) -> some View {
        let chip = status.chip
        return HStack(spacing: RX.Space.s) {
            Image(systemName: chip.symbol)
                .foregroundStyle(chip.color)
                .accessibilityHidden(true)
            Text("rx.home.score")
            Text(status.score ?? 0, format: .number)
                .monospacedDigit()
        }
        .rxFont(.calloutMedium)
        .padding(.horizontal, RX.Space.m)
        .padding(.vertical, RX.Space.s)
        .background(colorScheme == .dark ? Color.black.opacity(0.32) : Color.white.opacity(0.55), in: Capsule())
    }
}

/// New item, Générer, Scanner: round buttons over the wallpaper.
private struct RXHomeActions: View {
    @Environment(AppModel.self) private var model
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let onPhoto = colorScheme == .dark
        QuickActionRow {
            Button { model.showNewItemPicker = true } label: {
                QuickActionLabel(Text("Nouvel élément"), systemImage: "plus", onPhoto: onPhoto)
            }
            .accessibilityIdentifier("rx.home.newItem")
            Button { model.showGenerator = true } label: {
                QuickActionLabel(Text("Générer"), systemImage: "key.horizontal", onPhoto: onPhoto)
            }
            .accessibilityIdentifier("rx.home.generate")
            Button { model.showOtpScanner = true } label: {
                QuickActionLabel(Text("rx.home.action.scan"), systemImage: "qrcode.viewfinder", onPhoto: onPhoto)
            }
            .accessibilityLabel(Text("account.panel.scanCode"))
            .accessibilityIdentifier("rx.home.scan")
        }
        .rxPress()
    }
}
#endif
