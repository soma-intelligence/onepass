import DesignBridgeKit
import DesignKit
import SwiftUI
#if os(iOS)
import MapKit
import VaultKit

/// Accueil: where the item needed now is. The RX look is `RXHomePage`; the classic look (Réglages >
/// Général > Nouveau design, off) keeps the tiles and the foldable cards (À proximité, which asks for
/// the position only once opened, Favoris, Fréquemment and Récemment utilisés), picked in the
/// options button of the navigation bar. An empty vault offers the first item.
struct HomeTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.phoneSearchActive) private var searchActive
    /// A tap on the selected Accueil tab at its root: back to the top, the large title unfolded.
    @Environment(\.phoneTabScrollToTop) private var scrollToTop
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @AppStorage("onepass.home.favoritesOpen", store: AppModel.browseDefaults) private var favoritesOpen = true
    @AppStorage("onepass.home.recentsOpen", store: AppModel.browseDefaults) private var recentsOpen = true
    @AppStorage("onepass.home.frequentOpen", store: AppModel.browseDefaults) private var frequentOpen = true
    // The À proximité tile leads to the same list: its card is off unless chosen.
    @AppStorage(HomeCardKeys.nearby, store: AppModel.browseDefaults) private var showsNearby = false
    /// Nil until chosen. Off in the RX look: the account menu in the header opens the same page.
    @AppStorage(HomeCardKeys.profile, store: AppModel.browseDefaults) private var profileChoice: Bool?
    @AppStorage("onepass.home.showsFavorites", store: AppModel.browseDefaults) private var showsFavorites = true
    @AppStorage("onepass.home.showsRecents", store: AppModel.browseDefaults) private var showsRecents = true
    @AppStorage(HomeCardKeys.frequent, store: AppModel.browseDefaults) private var showsFrequent = true
    // Shown only when a crypto wallet carries watch data (spec 2026-11-02-crypto-watch).
    @AppStorage(HomeCardKeys.crypto, store: AppModel.browseDefaults) private var showsCrypto = true
    /// The RX look (Réglages > Général > Nouveau design): the score banner in place of the tiles.
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    // Loaded here: a banner with nothing to show is an empty view, and an empty view never runs its task.
    @State private var duplicates = DuplicatesLoader()
    /// AutoFill went on while Accueil was on screen.
    @State private var autoFillTurnedOn = false
    /// The plan card already lists AutoFill among its next steps: no second card for it.
    @State private var planAsksAutoFill =
        OnboardingPlanStore.plan()?.nextSteps.contains { $0.kind == .autofill } ?? false

    private var session: VaultSession { model.session }

    var body: some View {
        let counts = session.counts()
        let favorites = session.items(filter: .favorites, query: "", sort: .title)
        let recents = session.recentlyUsed(limit: Self.usedLimit).filter { $0.trashedAt == nil }
        Group {
            if counts.all == 0, !rxDesign {
                firstItemState
            } else if rxDesign {
                RXHomePage(itemCount: counts.all, recents: recents, favorites: favorites) {
                    notices
                } extras: {
                    rxExtras(frequent: frequent(besides: favorites + recents.prefix(Self.cardRows)))
                }
                .environment(\.rxCards, true)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: Theme.Space.l) {
                        notices
                        // Under the search, above Tous les éléments and Favoris (spec 2026-11-03-duplicates).
                        if !searchActive { DuplicatesBanner(loader: duplicates) }
                        tiles(all: counts.all, favorites: counts.favorites)
                        if model.travel.showsCard, !searchActive {
                            TravelSuggestionCard()
                                .padding(Theme.Space.l)
                                .phoneCard()
                        }
                        if !searchActive { autoFillCards }
                        if !searchActive { ProOfferCard { $0.padding(Theme.Space.l).phoneCard() } }
                        if showsNearby { HomeNearbyCard() }
                        if showsCrypto { HomeCryptoCard() }
                        if showsProfile { HomeProfileCard(summary: session.mainIdentity) }
                        if showsFavorites, !favorites.isEmpty || recents.isEmpty {
                            HomeListCard(
                                title: "Favoris", isOpen: $favoritesOpen, items: favorites,
                                emptyText: "browse.tapItemsStarTo", id: "home.favorites")
                        }
                        // These two are hidden until an item has been used.
                        let frequent = session.frequentlyUsed(limit: Self.usedLimit)
                        if showsFrequent, !frequent.isEmpty {
                            HomeListCard(
                                title: "home.frequentlyUsed", isOpen: $frequentOpen, items: frequent, id: "home.frequent")
                        }
                        if showsRecents, !recents.isEmpty {
                            HomeListCard(
                                title: "home.recentlyUsed", isOpen: $recentsOpen, items: recents, id: "home.recents")
                        }
                    }
                    .padding(.horizontal, Theme.Space.gutter(regularWidth: sizeClass == .regular))
                    .padding(.bottom, Theme.Space.xl)
                }
                .background(PhoneBackground())
                .task(id: session.summariesRevision) { await duplicates.load(session) }
            }
        }
        // The large title shows unfolded at launch and after a tap on the selected tab (UIKit
        // starts a tab root with an always shown search field folded, see `expandsLargeTitle`).
        .expandsLargeTitle(scrollToTop: scrollToTop, enabled: !rxDesign)
        .syncNoticeSurface(.home)
        // Here, not on its card: a card that is not shown never runs its task.
        .task(id: showsCrypto) { if showsCrypto { await model.prepareCryptoWatch() } }
        .onChange(of: model.autofillEnabled) { old, new in
            if old == false, new == true { autoFillTurnedOn = true }
        }
        // A custom large-title toolbar item hides its child controls from VoiceOver.
        // Keep the title and account menu together in the RX scroll content.
        .navigationTitle("Accueil")
        .navigationBarTitleDisplayMode(rxDesign ? .inline : .large)
        .toolbar(rxDesign ? .hidden : .automatic, for: .navigationBar)
        .toolbar {
            if !rxDesign { classicToolbar }
        }
    }

    @ToolbarContentBuilder private var classicToolbar: some ToolbarContent {
        PhoneRootToolbar {
            Section("browse.showOnHome") {
                Toggle("À proximité", systemImage: "location", isOn: $showsNearby)
                Toggle("Profil", systemImage: "person.crop.circle", isOn: Binding(
                    get: { showsProfile }, set: { profileChoice = $0 }))
                Toggle("Favoris", systemImage: "star", isOn: $showsFavorites)
                Toggle("home.frequentlyUsed", systemImage: "chart.bar", isOn: $showsFrequent)
                Toggle("home.recentlyUsed", systemImage: "clock.arrow.circlepath", isOn: $showsRecents)
                Toggle("crypto.title", systemImage: "bitcoinsign.circle", isOn: $showsCrypto)
            }
        }
    }

    private var showsProfile: Bool { profileChoice ?? !rxDesign }

    /// What stopped working or waits for an answer: a refused or failed sync, another iCloud
    /// account, a recovery to refuse, an invitation. Nothing at rest.
    @ViewBuilder private var notices: some View {
        SyncRefusalSection()
        AccountChangedSection()
        SyncProblemSection(surface: .home)
        // Always there, for the page it presents. Empty, it gives its gap back.
        SharingBanners(horizontalPadding: 0)
            .padding(.bottom, hasSharingNotices ? 0 : -Theme.Space.l)
    }

    private var hasSharingNotices: Bool {
        let sharing = session.sharing
        return !session.recoveryAlerts.isEmpty || !sharing.shareInvites.isEmpty || !sharing.identityChanges.isEmpty
            || !sharing.receivedItems.isEmpty
    }

    /// The items used most that the page does not show yet.
    private func frequent(besides shown: [FfiItemSummary]) -> [FfiItemSummary] {
        let ids = Set(shown.map(\.id))
        return Array(session.frequentlyUsed(limit: ids.count + Self.cardRows).filter { !ids.contains($0.id) }.prefix(Self.cardRows))
    }

    /// RX: the cards under the favorites and the recents.
    @ViewBuilder private func rxExtras(frequent: [FfiItemSummary]) -> some View {
        if showsFrequent, !frequent.isEmpty { RXHomeFrequentCard(items: frequent) }
        if showsNearby { HomeNearbyCard() }
        RXHomeEmergencyCard()
        if showsCrypto { HomeCryptoCard() }
        RXPlanCard()
        if model.travel.showsCard, !searchActive {
            TravelSuggestionCard().padding(Theme.Space.l).phoneCard()
        }
        if !searchActive { autoFillCards }
        if showsProfile { HomeProfileCard(summary: session.mainIdentity) }
        if !searchActive { ProOfferCard { $0.padding(Theme.Space.l).phoneCard() } }
    }

    /// The AutoFill card, else the Safari one. The Safari card waits for the next visit when AutoFill
    /// was just turned on from here: taking the same place at once, it read as the answer to
    /// "Activer".
    @ViewBuilder private var autoFillCards: some View {
        if model.showsAutoFillTip {
            if !rxDesign || !planAsksAutoFill { AutoFillTipCard().padding(Theme.Space.l).phoneCard() }
        } else if !autoFillTurnedOn, model.showsSafariSetupCard {
            SafariSetupCard().padding(Theme.Space.l).phoneCard()
        }
    }

    /// Rows of an RX card.
    static let cardRows = 3

    /// Rows of Fréquemment utilisés and Récemment utilisés.
    static let usedLimit = 6

    private func tiles(all: Int, favorites: Int) -> some View {
        let score = model.watchtower.report.map { Int($0.score) }
        let allTile = NavigationLink(value: PhoneRoute.list(.all)) {
            HomeTile(title: "Tous les éléments", symbol: "square.grid.2x2.fill") {
                Text(all, format: .number)
            }
        }
        .accessibilityIdentifier("home.all")
        let favoritesTile = NavigationLink(value: PhoneRoute.list(.favorites)) {
            HomeTile(title: "Favoris", symbol: "star.fill") {
                Text(favorites, format: .number)
            }
        }
        .accessibilityIdentifier("home.favoritesTile")
        // Pushed on Accueil's stack, zooming out of the tile (as the RX score does).
        let watchtowerTile = NavigationLink(value: PhoneRoute.watchtowerPage) {
            HomeTile(title: "Watchtower", symbol: "shield.lefthalf.filled") {
                if let score { Text(score, format: .number) }
            }
        }
        .routeZoomSource(.watchtowerPage)
        .accessibilityIdentifier("home.watchtower")
        let nearbyTile = NavigationLink(value: PhoneRoute.list(.nearby)) {
            HomeTile(title: "À proximité", symbol: "location.fill") { EmptyView() }
        }
        .accessibilityIdentifier("home.nearby")
        return Group {
            if dynamicTypeSize.isAccessibilitySize {
                // Accessibility text sizes: one tile a row, so every name reads in full.
                VStack(spacing: Theme.Space.m) {
                    allTile
                    favoritesTile
                    watchtowerTile
                    nearbyTile
                }
            } else {
                Grid(horizontalSpacing: Theme.Space.m, verticalSpacing: Theme.Space.m) {
                    GridRow {
                        allTile
                        favoritesTile
                    }
                    GridRow {
                        watchtowerTile
                        nearbyTile
                    }
                }
            }
        }
        .buttonStyle(PressableButtonStyle())
    }

    private var firstItemState: some View {
        VStack(spacing: Theme.Space.l) {
            Text("browse.vaultEmpty2")
                .font(.title2.weight(.bold))
            Button {
                model.showNewItemPicker = true
            } label: {
                Text("browse.createFirstItem").font(.headline)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .controlSize(.large)
            .accessibilityIdentifier("home.firstItem")
        }
        .padding(.horizontal, Theme.Space.xxl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(PhoneBackground())
    }
}

/// RX Accueil: the title on the leading edge and the account menu on the trailing edge, both on one
/// centre line (issue #46). At accessibility text sizes the title moves under the avatar so it keeps
/// the full width, as the Watchtower header does.
struct RXHomeTitleRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: Theme.RX.Space.s) {
                HStack {
                    Spacer(minLength: 0)
                    AccountMenu()
                }
                title
            }
        } else {
            HStack(alignment: .center, spacing: Theme.RX.Space.m) {
                title
                Spacer(minLength: Theme.RX.Space.s)
                AccountMenu()
            }
        }
    }

    private var title: some View {
        Text("Accueil")
            .rxFont(.largeTitle)
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            .dbText(maxLines: 1, minimumScale: 0.7)
            .accessibilityAddTraits(.isHeader)
    }
}

/// The header line of a home card: the title and what was measured, the card's own controls, and the
/// fold chevron. The title and the chevron fold the card.
private struct HomeCardHeader<Controls: View>: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let title: LocalizedStringKey
    var measure: String?
    @Binding var isOpen: Bool
    let id: String
    @ViewBuilder var controls: Controls

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            Button(action: toggle) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(title).font(.headline).foregroundStyle(.primary)
                    if let measure {
                        Text(verbatim: measure).font(.footnote).foregroundStyle(.secondaryInk)
                    }
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                .frame(minHeight: 44)
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(.isHeader)
            .accessibilityValue(isOpen ? Text("browse.expanded") : Text("browse.collapsed"))
            .accessibilityIdentifier(id)
            controls
            Button(action: toggle) {
                Image(systemName: "chevron.down")
                    .font(.footnote.weight(.bold))
                    .foregroundStyle(.secondaryInk)
                    .rotationEffect(.degrees(isOpen ? 0 : -90))
                    .frame(width: 44, height: 44)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(isOpen ? Text("browse.collapse") : Text("browse.expand"))
        }
        .padding(.leading, Theme.Space.l)
        .padding(.vertical, Theme.Space.xs)
    }

    private func toggle() {
        withAnimation(Motion.fold(reduceMotion: reduceMotion)) { isOpen.toggle() }
    }
}

/// Favoris or Récents: the title, then the rows.
private struct HomeListCard: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let title: LocalizedStringKey
    @Binding var isOpen: Bool
    let items: [FfiItemSummary]
    /// The way in when there is no item yet.
    var emptyText: LocalizedStringKey?
    let id: String

    var body: some View {
        VStack(spacing: 0) {
            HomeCardHeader(title: title, isOpen: $isOpen, id: id) { EmptyView() }
            if isOpen {
                Group {
                    if let emptyText, items.isEmpty {
                        Text(emptyText)
                            .font(.subheadline)
                            .foregroundStyle(.secondaryInk)
                            .padding(.horizontal, Theme.Space.l)
                            .padding(.bottom, Theme.Space.l)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } else {
                        PhoneItemRows(items: items, vaultName: { _ in nil })
                    }
                }
                .transition(Motion.reveal(reduceMotion: reduceMotion))
            }
        }
        .phoneCard()
    }
}

/// The profile: whose it is, one row that opens the Profil page. Without an identity, the row still
/// leads there (it offers to add one).
private struct HomeProfileCard: View {
    @Environment(AppModel.self) private var model
    let summary: FfiItemSummary?

    private var person: String { summary?.title ?? model.settings.displayName }

    var body: some View {
        NavigationLink(value: PhoneRoute.profile) {
            HStack(spacing: Theme.Space.m) {
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text("Profil").font(.headline).foregroundStyle(.primary)
                    if !person.isEmpty {
                        Text(verbatim: person)
                            .font(.footnote)
                            .foregroundStyle(.secondaryInk)
                            .lineLimit(2)
                            .multilineTextAlignment(.leading)
                    }
                }
                Spacer(minLength: Theme.Space.xs)
                RXChevron()
            }
            .padding(.horizontal, Theme.Space.l)
            .padding(.vertical, Theme.Space.m)
            .contentShape(.rect)
        }
        .buttonStyle(RowHighlightButtonStyle())
        .phoneCard()
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("home.profile")
    }
}

/// À proximité: items saved with a place within the chosen radius, closest first, with the
/// distance. The position is asked for only while the card is open (folded by default, so nothing
/// is asked at launch). The map shows where you are and the radius.
private struct HomeNearbyCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage("onepass.home.nearbyOpen", store: AppModel.browseDefaults) private var isOpen = false
    @AppStorage("onepass.home.nearbyRadius", store: AppModel.browseDefaults) private var radius: Double = 2_000
    @AppStorage("onepass.home.nearbyMap", store: AppModel.browseDefaults) private var showsMap = false
    @State private var nearby = NearbyLoader()

    static let radii: [Double] = [500, 1_000, 2_000, 5_000, 10_000]

    var body: some View {
        VStack(spacing: 0) {
            HomeCardHeader(title: "À proximité", measure: measure, isOpen: $isOpen, id: "home.nearby") {
                if isOpen {
                    Menu {
                        Picker("app.radius", selection: $radius) {
                            ForEach(Self.radii, id: \.self) { Text(verbatim: Self.label($0)).tag($0) }
                        }
                        Toggle("browse.showMap", systemImage: "map", isOn: $showsMap.animation(Motion.fold(reduceMotion: reduceMotion)))
                            .accessibilityIdentifier("home.nearby.map")
                    } label: {
                        HStack(spacing: Theme.Space.xxs) {
                            Text(verbatim: Self.label(radius))
                            Image(systemName: "chevron.up.chevron.down").font(.caption2.weight(.semibold))
                        }
                        .font(.subheadline)
                        .foregroundStyle(.secondaryInk)
                        .frame(minHeight: 44)
                        .contentShape(.rect)
                    }
                    .accessibilityLabel(Text("app.radius"))
                    .accessibilityValue(Text(verbatim: Self.label(radius)))
                    .accessibilityIdentifier("home.nearby.radius")
                }
            }
            if isOpen {
                VStack(spacing: 0) {
                    if showsMap, let origin = nearby.origin {
                        Map(initialPosition: .region(MKCoordinateRegion(
                            center: origin, latitudinalMeters: radius * 2.4, longitudinalMeters: radius * 2.4))) {
                            UserAnnotation()
                            MapCircle(center: origin, radius: radius)
                                .foregroundStyle(Theme.accent.opacity(0.12))
                                .stroke(Theme.accent.opacity(0.6), lineWidth: 1.5)
                        }
                        .id(radius)
                        .frame(height: 170)
                        .clipShape(.rect(cornerRadius: Theme.Radius.control, style: .continuous))
                        .padding(.horizontal, Theme.Space.l)
                        .padding(.bottom, Theme.Space.m)
                        .allowsHitTesting(false)
                        .transition(Motion.reveal(reduceMotion: reduceMotion))
                    }
                    content
                }
                .transition(Motion.reveal(reduceMotion: reduceMotion))
            }
        }
        .phoneCard()
        .task(id: NearbyKey(open: isOpen, radius: radius, revision: model.session.summariesRevision)) {
            guard isOpen else { return }
            await nearby.load(model.session, within: radius)
        }
        #if DEBUG
        // Captures: `-OnePassDemoNearby YES` opens the card.
        .onAppear { if UserDefaults.standard.bool(forKey: "OnePassDemoNearby") { isOpen = true } }
        #endif
    }

    private struct NearbyKey: Equatable {
        let open: Bool
        let radius: Double
        let revision: Int
    }

    /// Only when there is no row to show: the radius is on its own control.
    private var measure: String? {
        guard isOpen, nearby.phase == .ready, nearby.items.isEmpty else { return nil }
        return String(localized: "browse.nothingWithin \(Self.label(radius))")
    }

    @ViewBuilder private var content: some View {
        switch nearby.phase {
        case .ready:
            if !nearby.items.isEmpty {
                PhoneItemRows(
                    items: nearby.items.map(\.summary), vaultName: { _ in nil },
                    measure: { summary in
                        nearby.items.first { $0.summary.id == summary.id }.map { Self.distance($0.distance) }
                    })
            }
        case .idle, .locating:
            ProgressView()
                .controlSize(.small)
                .accessibilityLabel(Text("browse.findingLocation"))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Space.l)
                .padding(.bottom, Theme.Space.l)
        case .failed(.denied):
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                Text("browse.allowOnepassToUse")
                    .font(.subheadline)
                    .foregroundStyle(.secondaryInk)
                Button("app.openSettings") { LocationAccess.openSettings() }
                    .font(.subheadline.weight(.semibold))
                    .accessibilityIdentifier("home.nearby.openSettings")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Space.l)
            .padding(.bottom, Theme.Space.l)
        case .failed(.unavailable):
            HStack {
                Text("browse.cantTellWhereRight").font(.subheadline).foregroundStyle(.secondaryInk)
                Spacer()
                Button("Réessayer") { Task { await nearby.load(model.session, within: radius) } }
                    .font(.subheadline.weight(.semibold))
            }
            .padding(.horizontal, Theme.Space.l)
            .padding(.bottom, Theme.Space.l)
        }
    }

    /// "500 m", "2 km": the radius, the same in French and English.
    static func label(_ meters: Double) -> String {
        meters < 1_000 ? "\(Int(meters)) m" : "\(Int(meters / 1_000)) km"
    }

    /// The distance of a row: "350 m", "1,2 km" (the list's label without its "à").
    static func distance(_ meters: Double) -> String {
        let label = LocationIndex.distanceLabel(meters)
        return label.hasPrefix("à ") ? String(label.dropFirst(2)) : label
    }
}

/// Item rows of a home card: the list rows of the Mac, a chevron, hairlines between rows. The card
/// around them belongs to the caller.
struct PhoneItemRows: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let items: [FfiItemSummary]
    let vaultName: (String) -> String?
    /// A short figure before the chevron (À proximité: the distance).
    var measure: (FfiItemSummary) -> String? = { _ in nil }

    /// Where a row's title starts: the side padding, the row's icon, the spacing.
    static let textInset: CGFloat = Theme.Space.l + ItemListRow.iconSize + ItemListRow.iconSpacing

    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, summary in
                PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
                    HStack(spacing: Theme.Space.s) {
                        ItemListRow(summary: summary, vaultName: vaultName(summary.vaultId))
                        if let measure = measure(summary) {
                            Text(verbatim: measure)
                                .font(.footnote)
                                .monospacedDigit()
                                .foregroundStyle(.secondaryInk)
                        }
                        Image(systemName: "chevron.forward")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                    .padding(.horizontal, Theme.Space.l)
                    .padding(.vertical, Theme.Space.s)
                    .contentShape(Rectangle())
                }
                .itemZoomSource(ItemRef(vaultID: summary.vaultId, itemID: summary.id))
                .buttonStyle(RowHighlightButtonStyle())
                // The hairline belongs to the row below it, so a row leaving takes its own line along.
                .overlay(alignment: .top) {
                    // Starts at the row title: padding, the row's icon, spacing.
                    if index > 0 { Divider().padding(.leading, PhoneItemRows.textInset) }
                }
                .transition(.opacity)
            }
        }
        // A favorite added or removed elsewhere: the rows around it slide to their new place.
        .animation(Motion.list(reduceMotion: reduceMotion), value: items.map(\.id))
    }
}

#endif

// The card surface is shared with the Mac Profil page (spec 2026-11-14-profile-account-security).
/// The surface of the iPhone cards, rounded as the Mac cards.
enum PhoneCard {
    static let radius: CGFloat = Theme.Radius.card
}

extension View {
    func phoneCard() -> some View {
        modifier(PhoneCardSurface())
    }
}

/// The card's surface: the cell color, clipped to the card radius. The page around it holds the edge.
private struct PhoneCardSurface: ViewModifier {
    /// RX look: the card token.
    @Environment(\.rxCards) private var rxCards

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: PhoneCard.radius, style: .continuous)
        content
            .background(rxCards ? Theme.RX.Palette.cardBackground.color : Theme.card, in: shape)
            .clipShape(shape)
    }
}

#if os(iOS)
/// The screen behind the iPhone cards: the grouped background, plain.
struct PhoneBackground: View {
    var body: some View {
        Theme.page
            .ignoresSafeArea()
    }
}

extension View {
    /// Grows the touch area of a small control (a fold header, a glyph) to 44 pt high without
    /// moving anything on screen.
    func tapTarget(height: CGFloat = 44) -> some View {
        frame(minHeight: height)
            .contentShape(.rect)
            .padding(.vertical, -max(0, height - 24) / 2)
    }
}

/// Small lowercase section label (the Mac's field and card labels).
struct PhoneSectionLabel: View {
    let text: Text

    init(_ text: LocalizedStringKey) { self.text = Text(text) }
    init(verbatim text: String) { self.text = Text(verbatim: text) }

    var body: some View {
        text
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
    }
}

/// iPhone: a sync refusal (spec 8, "Données refusées") at the top of Accueil and Éléments. The data on
/// screen is local and stays readable, but the refused vault's changes no longer sync: the Mac has
/// its sidebar chip, the iPhone this banner.
struct SyncRefusalSection: View {
    @Environment(AppModel.self) private var model
    @State private var safeExitKind: String?

    var body: some View {
        if case .refused(let kind) = model.syncStatus {
            Section {
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    IntegrityBanner(kind: kind)
                    Text("browse.dataReceivedFromIcloud")
                        .font(.footnote)
                        .foregroundStyle(.secondaryInk)
                    Button("app.seeSolutions") { safeExitKind = kind }
                        .font(.footnote.weight(.semibold))
                        .accessibilityIdentifier("sync.refused.safeExits")
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
                .accessibilityIdentifier("sync.refused.banner")
            }
            .sheet(item: Binding(get: { safeExitKind.map(RefusedKind.init) }, set: { safeExitKind = $0?.kind })) {
                SafeExitChooserSheet(kind: $0.kind)
            }
        }
    }
}
/// iPhone: sync offline or failing, at the top of Accueil and Éléments. The Mac and the iPad have the
/// sidebar chip; on the iPhone this was only a line in Profil, so a failed sync went unseen. Offline
/// is calm (orange, the changes wait on the phone); a failure says what happened, with Réessayer and
/// "Signaler le problème". Hidden while the iCloud account changed or data was refused: those have
/// their own cards.
///
/// Restraint (OP-35, `SyncNoticePolicy`): the full card shows once per kind and per app session, on
/// the one screen in front when the problem starts, and can be closed. After that, and on the other
/// tab, the problem is one quiet line (`ProblemStatusLine`) for as long as it lasts.
struct SyncProblemSection: View {
    let surface: SyncNoticePolicy.Surface

    @Environment(AppModel.self) private var model
    @State private var retrying = false
    @State private var reporting = false

    var body: some View {
        if let kind = SyncNoticePolicy.kind(of: model.syncStatus) {
            let presentation = model.syncNotice.presentation(on: surface)
            if presentation != .none {
                Section {
                    Group {
                        if presentation == .card { card(kind) } else { line(kind) }
                    }
                    .transition(.opacity)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
                }
                .animation(Motion.fade, value: presentation)
                .sheet(isPresented: $reporting) { FeatureRequestSheet(kind: .bug) }
            }
        }
    }

    private var retryAction: (() -> Void)? { model.router == nil || retrying ? nil : { retry() } }

    private func card(_ kind: SyncNoticePolicy.Kind) -> ProblemCard {
        let dismiss = { withAnimation(Motion.fade) { model.syncNotice.dismiss() } }
        switch kind {
        case .offline:
            return ProblemCard(
                title: String(localized: "browse.sync.offline.title"),
                message: String(localized: "browse.sync.offline.message"),
                systemImage: "wifi.slash", tone: .warning, identifier: "sync.offline.banner",
                retry: retryAction, dismiss: dismiss)
        case .failed:
            return ProblemCard(
                title: String(localized: "browse.sync.failed.title"), message: model.syncStatus.label,
                systemImage: "exclamationmark.arrow.triangle.2.circlepath", tone: .error,
                identifier: "sync.error.banner", retry: retryAction, support: { reporting = true }, dismiss: dismiss)
        }
    }

    /// Offline fixes itself: no button. A failure keeps Réessayer.
    private func line(_ kind: SyncNoticePolicy.Kind) -> ProblemStatusLine {
        switch kind {
        case .offline:
            ProblemStatusLine(
                text: String(localized: "browse.sync.offline.line"), systemImage: "wifi.slash", tone: .warning,
                identifier: "sync.offline.line")
        case .failed:
            ProblemStatusLine(
                text: String(localized: "browse.sync.failed.line"),
                systemImage: "exclamationmark.arrow.triangle.2.circlepath", tone: .error,
                identifier: "sync.error.line", retry: retryAction)
        }
    }

    private func retry() {
        guard let router = model.router, !retrying else { return }
        retrying = true
        Task {
            await router.syncNow()
            retrying = false
        }
    }
}

extension View {
    /// Tells `SyncNoticePolicy` this tab is on screen, so the sync card shows on the tab in front
    /// and is spent when the person leaves it.
    func syncNoticeSurface(_ surface: SyncNoticePolicy.Surface) -> some View {
        modifier(SyncNoticeSurface(surface: surface))
    }
}

private struct SyncNoticeSurface: ViewModifier {
    let surface: SyncNoticePolicy.Surface
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        content
            .onAppear { model.syncNotice.appear(surface) }
            .onDisappear { model.syncNotice.disappear(surface) }
    }
}

/// Accueil's way to the Crypto screen: the cached total (no request from here) and its change.
/// Hidden until a crypto wallet carries an address or an xpub, and while the watch is off.
private struct HomeCryptoCard: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let watch = model.cryptoWatch
        let watched = watch.isEnabled && watch.wallets.contains { !$0.addresses.isEmpty || $0.xpub != nil }
        if watched {
            NavigationLink(value: PhoneRoute.crypto) {
                let layout = typeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xs))
                    : AnyLayout(HStackLayout(spacing: Theme.Space.m))
                HStack(spacing: Theme.Space.m) {
                    layout {
                        Text("crypto.title")
                            .font(.headline)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if let p = watch.portfolio(), !p.holdings.isEmpty {
                            VStack(alignment: typeSize.isAccessibilitySize ? .leading : .trailing, spacing: Theme.Space.xxs) {
                                Text(verbatim: CryptoFormat.money(p.total, currency: p.currency))
                                    .font(.headline)
                                    .monospacedDigit()
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.7)
                                ChangeLabel(change: p.changePercent)
                            }
                        }
                    }
                    RXChevron()
                }
                .padding(Theme.Space.l)
                .phoneCard()
                .contentShape(.rect(cornerRadius: PhoneCard.radius))
            }
            .buttonStyle(PressableButtonStyle())
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("home.crypto")
        }
    }
}

/// One of the four tiles of the classic Accueil: the symbol, the figure on the right, the name below.
private struct HomeTile<Value: View>: View {
    let title: LocalizedStringKey
    let symbol: String
    @ViewBuilder var value: Value

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            HStack(alignment: .center) {
                SymbolTile(symbol: symbol, color: RXInk.disc, size: 34)
                Spacer(minLength: 4)
                value
                    .font(.title2.weight(.bold))
                    .monospacedDigit()
            }
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.secondaryInk)
                .lineLimit(2)
                .minimumScaleFactor(0.85)
        }
        .padding(Theme.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .phoneCard()
        .contentShape(.rect(cornerRadius: PhoneCard.radius))
        .accessibilityElement(children: .combine)
    }
}

#endif
