#if os(macOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Navigation and search sit over the wallpaper; the library is one continuous surface.
struct RXMacHome: View {
    /// "Urgence" (OP-40), presented over the home.
    @State private var showsEmergency = false
    @Environment(AppModel.self) private var model
    /// The Home search: memory only, emptied when the page goes away.
    @PlaceSearch(\.homeSearch) private var query
    @State private var narrow = false
    @State private var showAllRecents = false
    /// The result Return opens: the first one until the arrows move it.
    @State private var cursor = 0
    @State private var position = ScrollPosition(edge: .top)
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @FocusState private var searchFocused: Bool
    @AppStorage(RXWallpaper.storageKey, store: AppModel.browseDefaults) private var wallpaperID = RXWallpaper.platformDefault
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.macSidebarShown) private var sidebarShown

    private typealias RX = Theme.RX

    var body: some View {
        let session = model.session
        let counts = session.counts()
        let searching = !ItemSearch.words(query).isEmpty
        let matches = searching
            ? ItemSearch.ranked(session.items(filter: .all, query: "", sort: .title), query: query) : []
        ScrollView {
            VStack(alignment: .leading, spacing: RX.Space.xl) {
                header(itemCount: counts.all, matches: matches)
                if searching {
                    resultsCard(matches)
                } else {
                    let favorites = session.items(filter: .favorites, query: "", sort: .title)
                    let recents = session.recentlyUsed(limit: showAllRecents ? counts.all : Self.recentLimit + 1)
                    if !favorites.isEmpty {
                        MacFavoritesCard(favorites: favorites, open: open)
                    }
                    if narrow {
                        securityRow
                        recentCard(recents)
                        vaultsCard(counts)
                    } else {
                        HStack(alignment: .top, spacing: RX.Space.xxl) {
                            recentCard(recents)
                            VStack(alignment: .leading, spacing: RX.Space.xl) {
                                securityRow
                                vaultsCard(counts)
                            }
                            .frame(maxWidth: 324)
                        }
                    }
                    ProOfferCard {
                        $0.padding(RX.Space.l)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary, in: MacGlass.card)
                    }
                }
            }
            .frame(maxWidth: 960)
            .padding(.horizontal, (narrow ? RX.Space.xl : RX.Space.xxl) + MacGlass.inset)
            .padding(.top, RX.Space.xl)
            .padding(.bottom, RX.Space.xxl + MacGlass.inset)
            .frame(maxWidth: .infinity)
        }
        .scrollPosition($position)
        .onGeometryChange(for: Bool.self) { $0.size.width < 800 } action: { narrow = $0 }
        .background {
            let surface = Color(nsColor: .textBackgroundColor)
            surface.overlay(alignment: .top) {
                AlpineBackdrop(wallpaper: RXWallpaper.resolve(wallpaperID, colorScheme: colorScheme),
                               height: 236, surface: surface)
                    .opacity(searching ? 0.35 : 1)
            }
            .ignoresSafeArea()
        }
        .environment(\.rxCards, true)
        .task(id: session.summariesRevision) { model.watchtower.refreshIfNeeded(session) }
        .onChange(of: query) { cursor = 0 }
        // ⌘F (Édition > Rechercher) on Home focuses this field instead of opening the list.
        .onChange(of: model.searchFocusRequest) {
            position.scrollTo(edge: .top)
            searchFocused = true
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.home")
    }

    private static let recentLimit = 5

    private func header(itemCount: Int, matches: [FfiItemSummary]) -> some View {
        VStack(alignment: .leading, spacing: RX.Space.l) {
            HStack(spacing: RX.Space.m) {
                Text("rx.mac.home")
                    .font(.largeTitle.bold())
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                if !narrow, !sidebarShown {
                    Text(ItemListColumn.countLabel(itemCount))
                        .font(.body.monospacedDigit())
                        .foregroundStyle(RX.Palette.textSecondary.color)
                }
                Spacer(minLength: 0)
                GlassEffectContainer(spacing: RX.Space.xs) {
                    HStack(spacing: RX.Space.s) {
                        Button { model.showGenerator = true } label: {
                            actionLabel("Générer", symbol: "key.horizontal", primary: false)
                        }
                        .help("Générer")
                        .accessibilityIdentifier("rx.mac.generate")
                        Button { model.showNewItemPicker = true } label: {
                            actionLabel("Nouvel élément", symbol: "plus", primary: true)
                        }
                        .help("browse.newItemN")
                        .accessibilityIdentifier("items.new")
                    }
                    .buttonStyle(.plain)
                }
            }
            searchField(matches)
        }
    }

    private func actionLabel(_ title: LocalizedStringKey, symbol: String, primary: Bool) -> some View {
        ViewThatFits(in: .horizontal) {
            Label(title, systemImage: symbol).labelStyle(.titleAndIcon).fixedSize()
            Label(title, systemImage: symbol).labelStyle(.iconOnly)
        }
        .font(.body.weight(.semibold))
        .foregroundStyle(primary ? Color.white : RX.Palette.textPrimary.color)
        .padding(.horizontal, RX.Space.l)
        .frame(minHeight: 36)
        .background(primary ? Theme.accent : RX.Palette.cardBackground.color.opacity(solidControls ? 1 : 0.85), in: Capsule())
        .rxGlass(in: Capsule())
    }

    private var solidControls: Bool { reduceTransparency || contrast == .increased }

    /// The Home search field, with the ⌘F hint while empty and idle. The arrows go through the
    /// results, Return opens the marked one (the best at first), Escape clears the search. Circular
    /// ends: the stroke of a continuous capsule draws a tick at each end on a 1x display.
    private func searchField(_ matches: [FfiItemSummary]) -> some View {
        let shape = Capsule(style: .circular)
        return HStack(spacing: RX.Space.s) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(RX.Palette.textSecondary.color)
                .accessibilityHidden(true)
            TextField("common.search", text: $query,
                      prompt: Text("browse.searchItems").foregroundStyle(RX.Palette.textSecondary.color))
                .textFieldStyle(.plain)
                .foregroundStyle(RX.Palette.textPrimary.color)
                .focused($searchFocused)
                .onSubmit { if matches.indices.contains(cursor) { open(matches[cursor]) } }
                .onKeyPress(.downArrow) { moveCursor(1, count: matches.count) }
                .onKeyPress(.upArrow) { moveCursor(-1, count: matches.count) }
                .onExitCommand { query = ""; searchFocused = false }
                .accessibilityLabel(Text("browse.searchItems"))
                .accessibilityIdentifier("rx.mac.home.search")
            if !query.isEmpty {
                Button { query = ""; searchFocused = true } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .frame(width: RX.Metrics.minTapTarget, height: RX.Metrics.minTapTarget)
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("browse.clearSearch"))
                .accessibilityIdentifier("rx.mac.home.search.clear")
            } else if !searchFocused {
                Text(verbatim: "⌘F")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(RX.Palette.textSecondary.color)
                    .padding(.horizontal, RX.Space.s)
                    .padding(.vertical, RX.Space.xs)
                    .background(Color.primary.opacity(0.08), in: .rect(cornerRadius: RX.Space.s))
                    .accessibilityHidden(true)
            }
        }
        .font(.title3)
        .padding(.horizontal, RX.Space.l)
        .frame(minHeight: 48)
        .background(RX.Palette.cardBackground.color.opacity(solidControls ? 1 : 0.9), in: shape)
        .overlay {
            shape.strokeBorder(searchFocused ? RX.Palette.accentText.color : Color.primary.opacity(solidControls ? 0.3 : 0.10),
                               lineWidth: searchFocused ? 2 : 1)
        }
        .contentShape(shape)
        .onTapGesture { searchFocused = true }
    }

    /// Up or down one result; the arrows stay the field's own without a result.
    private func moveCursor(_ step: Int, count: Int) -> KeyPress.Result {
        guard count > 0 else { return .ignored }
        cursor = min(max(cursor + step, 0), count - 1)
        return .handled
    }

    /// Show every match in the same order as Return, rendering only the visible rows.
    private func resultsCard(_ matches: [FfiItemSummary]) -> some View {
        homeSection {
            cardHeader(Text("item.results")) {
                Group {
                    if matches.count == 1 { Text("browse.n1Result") } else { Text("browse.results \(matches.count)") }
                }
                .rxFont(.footnote)
                .monospacedDigit()
                .foregroundStyle(RX.Palette.textSecondary.color)
                .accessibilityIdentifier("rx.mac.home.results.count")
            }
            if matches.isEmpty {
                ContentUnavailableView.search(text: query.trimmingCharacters(in: .whitespacesAndNewlines))
            } else {
                LazyVStack(spacing: 0) {
                    ForEach(Array(matches.enumerated()), id: \.element.id) { index, summary in
                        itemButton(summary, id: "rx.mac.home.results", marked: searchFocused && index == cursor)
                    }
                }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.home.results")
    }

    /// `marked`: the result Return opens, on the sidebar's selection pill.
    private func itemButton(_ summary: FfiItemSummary, id: String, marked: Bool = false, date: Text? = nil) -> some View {
        Button { open(summary) } label: {
            MacHomeRow(
                title: Text(summary.title), subtitle: summary.secondLine.map { Text($0) },
                trailing: marked ? Text(Image(systemName: "return")) : date, marked: marked
            ) {
                RXSummaryIcon(summary: summary, size: macHomeLead)
                    .accessibilityHidden(true)
            }
        }
        .rxPress()
        .accessibilityIdentifier("\(id).\(summary.id)")
    }

    private var securityRow: some View {
        let status = RXScoreStatus.of(model.watchtower)
        return VStack(alignment: .leading, spacing: RX.Space.m) {
            HStack(spacing: RX.Space.s) {
                Text("Watchtower")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                if status.canRetry {
                    Button {
                        model.watchtower.refresh(model.session)
                    } label: {
                        Label(DBStrings.tryAgain, systemImage: "arrow.clockwise")
                    }
                    .accessibilityIdentifier("rx.mac.score.retry")
                } else if let score = status.score {
                    ShareLink(item: String(localized: "browse.myOnepassSecurityScore \(score)")) {
                        Label("browse.shareMyScore", systemImage: "square.and.arrow.up")
                            .labelStyle(.iconOnly)
                            .foregroundStyle(RX.Palette.textSecondary.color)
                            .frame(width: RX.Metrics.minTapTarget, height: RX.Metrics.minTapTarget)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .help("browse.shareMyScore")
                    .accessibilityIdentifier("rx.mac.share")
                }
            }
            Button { model.perform(.page(.watchtower)) } label: {
                HStack(spacing: RX.Space.m) {
                    Image(systemName: status.symbol)
                        .font(.title2.weight(.medium))
                        .foregroundStyle(status.tint)
                        .frame(width: macHomeLead, height: macHomeLead)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: RX.Space.xs) {
                        (alertSentence(status) ?? Text(status.headline))
                            .font(.body.weight(.semibold))
                            .fixedSize(horizontal: false, vertical: true)
                        if let score = status.score, !status.canRetry {
                            HStack(spacing: RX.Space.xs) {
                                Text("rx.home.score")
                                Text(verbatim: "\(score)/100").monospacedDigit()
                            }
                            .font(.subheadline)
                            .foregroundStyle(RX.Palette.textSecondary.color)
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel(Text("rx.home.score.a11y \(score)"))
                        }
                    }
                    Spacer(minLength: 0)
                    RXChevron()
                }
                .multilineTextAlignment(.leading)
                .padding(RX.Space.l)
                .background(Color.primary.opacity(0.05), in: MacGlass.card)
                .contentShape(MacGlass.card)
            }
            .rxPress()
            .accessibilityHint(Text("rx.home.score.hint"))
            .accessibilityIdentifier("rx.mac.score")
        }
    }

    /// The words of the Watchtower page, where the row leads, when its alert is about one item.
    private func alertSentence(_ status: RXScoreStatus) -> Text? {
        guard case .alert = status, let report = model.watchtower.report else { return nil }
        return WatchtowerCard.namedAlert(in: report, of: model.session.summaries)
    }

    private func recentCard(_ recents: [FfiItemSummary]) -> some View {
        homeSection {
            if recents.count > Self.recentLimit {
                // The title itself unfolds the list: no "see all" beside it.
                Button {
                    withAnimation(Motion.layout(reduceMotion: reduceMotion)) { showAllRecents.toggle() }
                } label: {
                    cardHeader(Text("Récents"), fold: showAllRecents) { EmptyView() }
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityValue(Text(showAllRecents ? "Ouvert" : "Fermé"))
                .accessibilityIdentifier("rx.mac.seeAll")
            } else {
                cardHeader(Text("Récents")) { EmptyView() }
            }
            if recents.isEmpty {
                RXCardMessage(Text("browse.itemsUsedAppearHere"))
            } else {
                LazyVStack(spacing: 0) {
                    ForEach(recents.prefix(showAllRecents ? recents.count : Self.recentLimit), id: \.id) { summary in
                        itemButton(summary, id: "rx.mac.recents", date: summary.lastUsedAt.map(RXSummaryRow.usedLabel))
                    }
                }
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.recents")
    }

    /// The vaults, while the sidebar that lists them is hidden, then "Urgence".
    private func vaultsCard(_ counts: ItemCounts) -> some View {
        let emergency = model.session.summaries.filter { $0.emergency && $0.trashedAt == nil && !$0.archived }.count
        return homeSection {
            if !sidebarShown {
                cardHeader(Text("Coffres")) { EmptyView() }
                ForEach(model.session.vaults, id: \.id) { vault in
                    let count = counts.byVault[vault.id] ?? 0
                    Button { model.showItems(.vault(vault.id)) } label: {
                        MacHomeRow(title: Text(vault.meta.name), subtitle: Text(ItemListColumn.countLabel(count)), chevron: true) {
                            VaultIconTile(icon: vault.meta.icon, colorName: vault.meta.color, size: macHomeLead)
                        }
                    }
                    .rxPress()
                    .accessibilityIdentifier("rx.mac.vaults.\(vault.id)")
                }
            }
            if emergency > 0 {
                Button { showsEmergency = true } label: {
                    MacHomeRow(title: Text("emergency.title"), subtitle: Text(ItemListColumn.countLabel(emergency)), chevron: true) {
                        Image(systemName: "cross.case")
                            .font(.title3)
                            .foregroundStyle(RX.Palette.textSecondary.color)
                            .frame(width: macHomeLead, height: macHomeLead)
                    }
                }
                .rxPress()
                .accessibilityIdentifier("rx.mac.emergency")
            }
        }
        .sheet(isPresented: $showsEmergency) {
            NavigationStack {
                EmergencySheetView()
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) {
                            Button("common.done") { showsEmergency = false }
                        }
                    }
            }
            .frame(minWidth: 420, minHeight: 480)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.vaults")
    }

    /// Section headings and inset separators replace the old stack of rounded panels.
    private func homeSection<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    /// Align each section action with its heading above the divider. `fold`: a title that unfolds its
    /// list, open or not (nil: a plain title).
    private func cardHeader<Action: View>(
        _ title: Text, fold: Bool? = nil, @ViewBuilder action: () -> Action
    ) -> some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: RX.Space.s) {
                title
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                if let fold {
                    Image(systemName: "chevron.down")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .rotationEffect(.degrees(fold ? 180 : 0))
                        .accessibilityHidden(true)
                }
                Spacer(minLength: RX.Space.s)
                action()
            }
            // The height of the headings with a button: side by side, they share a line.
            .frame(minHeight: RX.Metrics.minTapTarget)
            .padding(.bottom, RX.Space.m)
            Divider().padding(.bottom, RX.Space.xs)
        }
    }

    /// The item in the list of all items. From a search the list keeps the words typed, so the item
    /// stays among the results it was picked from.
    private func open(_ summary: FfiItemSummary) {
        let typed = query
        model.perform(.open(ItemRef(vaultID: summary.vaultId, itemID: summary.id)))
        guard model.page == .items, !ItemSearch.words(typed).isEmpty,
            model.session.items(filter: .all, query: typed, sort: .title).contains(where: { $0.id == summary.id })
        else { return }
        model.listSearch = typed
    }
}

/// Favorites expand to use the shelf, then scroll with the trackpad or Shift and the wheel. No scroll
/// bar; the edge where more tiles wait fades out, and two small chevrons at the header's right
/// page left and right (for a mouse without sideways scroll), shown only when the row overflows.
private struct MacFavoritesCard: View {
    let favorites: [FfiItemSummary]
    let open: (FfiItemSummary) -> Void
    @State private var position = ScrollPosition(idType: String.self)
    @State private var geometry = RowGeometry()
    @State private var hovered: String?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private typealias RX = Theme.RX
    private static let minimumWidth: CGFloat = 120
    private var tileWidth: CGFloat {
        let room = max(0, geometry.container)
        let count = min(max(favorites.count, 1), max(1, Int(room / Self.minimumWidth)))
        return min(200, max(Self.minimumWidth, room / CGFloat(count)))
    }
    private static let fade: CGFloat = 12

    struct RowGeometry: Equatable {
        var offset: CGFloat = 0
        var content: CGFloat = 0
        var container: CGFloat = 0
        var overflows: Bool { content > container + 1 }
        var atStart: Bool { offset <= 1 }
        var atEnd: Bool { offset + container >= content - 1 }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Text("Favoris")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: RX.Space.s)
                if geometry.overflows {
                    HStack(spacing: RX.Space.xs) {
                        pager("chevron.left", label: Text("rx.mac.favorites.previous"), disabled: geometry.atStart) { page(-1) }
                        pager("chevron.right", label: Text("rx.mac.favorites.next"), disabled: geometry.atEnd) { page(1) }
                    }
                }
            }
            .padding(.bottom, RX.Space.m)
            ScrollView(.horizontal) {
                LazyHStack(alignment: .top, spacing: 0) {
                    ForEach(favorites, id: \.id) { summary in
                        Button { open(summary) } label: { tile(summary) }
                            .rxPress()
                            .accessibilityIdentifier("rx.mac.favorites.\(summary.id)")
                            .id(summary.id)
                    }
                }
                .scrollTargetLayout()
            }
            .scrollIndicators(.never)
            .scrollTargetBehavior(.viewAligned)
            .scrollPosition($position)
            .onScrollGeometryChange(for: RowGeometry.self) { scroll in
                RowGeometry(offset: scroll.contentOffset.x, content: scroll.contentSize.width,
                            container: scroll.containerSize.width)
            } action: { _, new in
                geometry = new
            }
            .mask { edgeFade }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("rx.mac.favorites")
    }

    private func tile(_ summary: FfiItemSummary) -> some View {
        VStack(spacing: RX.Space.s) {
            RXSummaryIcon(summary: summary, size: 48)
                .frame(width: 52, height: 52)
                .accessibilityHidden(true)
            Text(summary.title)
                .font(.body.weight(.medium))
                .foregroundStyle(RX.Palette.textPrimary.color)
                .multilineTextAlignment(.center)
                .lineLimit(2, reservesSpace: true)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, RX.Space.s)
        }
        .frame(width: tileWidth)
        .padding(.vertical, RX.Space.s)
        .background(Color.primary.opacity(hovered == summary.id ? 0.055 : 0), in: MacGlass.card)
        .contentShape(MacGlass.card)
        .contentShape(.focusEffect, MacGlass.card)
        .help(summary.title)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: hovered)
        .onHover { inside in
            if inside { hovered = summary.id } else if hovered == summary.id { hovered = nil }
        }
    }

    /// Opaque in the middle; a fade on each side where more tiles wait.
    private var edgeFade: some View {
        HStack(spacing: 0) {
            LinearGradient(colors: [geometry.atStart ? .black : .clear, .black], startPoint: .leading, endPoint: .trailing)
                .frame(width: Self.fade)
            Rectangle()
            LinearGradient(colors: [.black, geometry.atEnd ? .black : .clear], startPoint: .leading, endPoint: .trailing)
                .frame(width: Self.fade)
        }
    }

    private func pager(_ symbol: String, label: Text, disabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(RX.Glyph.font(RX.Glyph.macSmall, weight: .bold))
                .foregroundStyle(RX.Palette.textSecondary.color)
                .frame(width: RX.Metrics.minTapTarget, height: RX.Metrics.minTapTarget)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.4 : 1)
        .accessibilityLabel(label)
    }

    /// One page: the row's width less one tile, so a tile of the last page stays in view.
    private func page(_ direction: CGFloat) {
        let step = max(geometry.container - tileWidth, tileWidth)
        let target = min(max(geometry.offset + direction * step, 0), max(geometry.content - geometry.container, 0))
        withAnimation(reduceMotion ? nil : .snappy) { position.scrollTo(x: target) }
    }
}

/// The lead (icon, vault tile) of a Home card row on the Mac.
private let macHomeLead: CGFloat = 32

/// The Home lists share a text baseline; only Recents needs space for a date.
private struct MacHomeRow<Lead: View>: View {
    let title: Text
    let subtitle: Text?
    var trailing: Text?
    var chevron = false
    var marked = false
    @ViewBuilder var leadView: Lead
    @State private var hovering = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(
        title: Text, subtitle: Text?, trailing: Text? = nil, chevron: Bool = false, marked: Bool = false,
        @ViewBuilder lead: () -> Lead
    ) {
        self.title = title
        self.subtitle = subtitle
        self.trailing = trailing
        self.chevron = chevron
        self.marked = marked
        self.leadView = lead()
    }

    private typealias RX = Theme.RX

    var body: some View {
        HStack(spacing: RX.Space.m) {
            leadView
                .frame(width: macHomeLead, height: macHomeLead)
            VStack(alignment: .leading, spacing: RX.Space.xs) {
                title
                    .font(.body.weight(.semibold))
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .lineLimit(2)
                if let subtitle {
                    subtitle
                        .font(.callout)
                        .foregroundStyle(RX.Palette.textSecondary.color)
                        .lineLimit(2)
                }
            }
            .multilineTextAlignment(.leading)
            Spacer(minLength: RX.Space.s)
            if chevron {
                RXChevron()
            } else if let trailing {
                trailing
                    .rxFont(.footnote)
                    .monospacedDigit()
                    .foregroundStyle(RX.Palette.textSecondary.color)
                    .lineLimit(1)
                    .fixedSize()
            }
        }
        .padding(.horizontal, RX.Space.s)
        .frame(minHeight: 56)
        // Hover: a soft rounded highlight, inset from the card's edge, as in a Mac source list.
        .background(marked ? RX.Palette.accentSoft.color : RX.Palette.field.color.opacity(hovering ? 1 : 0),
                    in: MacGlass.row)
        .contentShape(.focusEffect, MacGlass.row)
        .padding(.horizontal, -RX.Space.s)
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.12), value: hovering)
        .accessibilityElement(children: .combine)
    }
}
#endif
