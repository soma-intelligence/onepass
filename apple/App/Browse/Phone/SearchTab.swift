#if os(iOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// Rechercher (spec 6.2, mockup `PhoneSearch`): the search tab (role `.search`) searches every
/// active item. The search field is set on this tab's stack (`PhoneTabsView`): iOS 26 draws it at
/// the bottom, beside the tab bar, when the tab is chosen.
///
/// Before anything is typed the screen helps start: the recent searches of this session (memory
/// only, gone on lock), the items opened lately, and the categories to browse. Once a word is typed
/// the results come at every key, best answers first (`ItemSearch.ranked`), with scope chips (the
/// categories among the results, and their counts) to narrow them. Nothing found says what to try.
struct SearchTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var typeSize
    @Binding var query: String
    @Binding var isSearching: Bool
    @State private var category: FfiItemType?
    /// The RX look: its spacing tokens. The classic look keeps `Theme.Space`.
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    private var session: VaultSession { model.session }

    /// Spacing steps of the look in use.
    private var space: SearchSpacing { rxDesign ? .rx : .classic }
    private var trimmed: String { query.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        let all = session.items(filter: .all, query: "", sort: .title)
        let matches = ItemSearch.ranked(all, query: trimmed)
        let results = category.map { type in matches.filter { $0.itemType == type } } ?? matches
        let showVault = session.vaults.count > 1
        List {
            if all.isEmpty {
                emptyVault
            } else if trimmed.isEmpty, category == nil {
                start(all: all)
            } else {
                let present = scopes(in: trimmed.isEmpty ? all : matches)
                if present.count > 1 || category != nil {
                    Section {
                        chips(present, total: trimmed.isEmpty ? all.count : matches.count)
                            .listRowInsets(EdgeInsets())
                            .listRowBackground(Color.clear)
                    }
                    .listSectionSpacing(8)
                }
                if results.isEmpty {
                    noResults
                } else {
                    Section {
                        ForEach(results, id: \.id) { summary in
                            resultRow(summary, vaultName: showVault ? vaultName(summary.vaultId) : nil)
                        }
                    } header: {
                        PhoneSectionLabel(verbatim: resultsTitle(count: results.count))
                            .textCase(nil)
                            .contentTransition(.numericText())
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.immediately)
        .background(PhoneBackground())
        .animation(Motion.list(reduceMotion: reduceMotion), value: results.map(\.id))
        .animation(Motion.fold(reduceMotion: reduceMotion), value: trimmed.isEmpty)
        .navigationTitle("common.search")
        // RX: inline. A large title showed first, then folded as the search opened, moving the
        // grid twice for one tap (jank audit J06).
        .navigationBarTitleDisplayMode(rxDesign ? .inline : .automatic)
        // A category chosen for another search would hide what the next one finds.
        .onChange(of: trimmed.isEmpty) { _, empty in if empty { category = nil } }
        // Opening a result keeps the search that found it for next time.
        .onChange(of: model.selectedItem) { _, opened in
            if opened != nil, isSearching, !trimmed.isEmpty { session.noteSearch(trimmed) }
        }
    }

    // MARK: Before typing

    @ViewBuilder private func start(all: [FfiItemSummary]) -> some View {
        let searches = session.recentSearches
        if !searches.isEmpty {
            Section {
                ForEach(searches, id: \.self) { text in
                    Button {
                        query = text
                        isSearching = true
                    } label: {
                        HStack(spacing: space.m) {
                            Image(systemName: "clock.arrow.circlepath")
                                .font(.body)
                                .foregroundStyle(.secondary)
                                .frame(width: 30)
                            Text(verbatim: text)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            Image(systemName: "arrow.up.left")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("browse.searchFor \(text)"))
                }
            } header: {
                HStack(alignment: .firstTextBaseline) {
                    PhoneSectionLabel("Recherches récentes")
                    Spacer()
                    Button("browse.clear") { clearRecentSearches() }
                    .font(.subheadline)
                    .accessibilityIdentifier("search.recent.clear")
                }
                .textCase(nil)
            }
            .accessibilityIdentifier("search.recent")
        }
        let opened = recentlyOpened(all)
        if !opened.isEmpty {
            Section {
                ForEach(opened, id: \.id) { summary in
                    resultRow(summary, vaultName: nil)
                }
            } header: {
                PhoneSectionLabel("Ouverts récemment").textCase(nil)
            }
        }
        Section {
            browseGrid(all)
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
        } header: {
            PhoneSectionLabel("Parcourir").textCase(nil)
        }
    }

    /// "Effacer": the list goes at once, Undo in the toast brings it back in the same order.
    private func clearRecentSearches() {
        let cleared = session.recentSearches
        let session = session, reduceMotion = reduceMotion
        withAnimation(Motion.list(reduceMotion: reduceMotion)) { session.clearRecentSearches() }
        model.showToast(String(localized: "search.recentCleared"), action: .undo {
            withAnimation(Motion.list(reduceMotion: reduceMotion)) {
                // Oldest first: each one added goes to the top.
                for text in cleared.reversed() { session.noteSearch(text) }
            }
        })
    }

    /// Items opened during the session, newest first (at most five).
    private func recentlyOpened(_ all: [FfiItemSummary]) -> [FfiItemSummary] {
        let byID = Dictionary(all.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return Array(session.recents.compactMap { byID[$0] }.prefix(5))
    }

    /// The categories present, two to a row: the type's artwork, its name and its count. A tile
    /// shows that category; typing then searches inside it. At accessibility text sizes one to a
    /// row, so a name such as "Connexions" is never cut inside a word.
    private func browseGrid(_ all: [FfiItemSummary]) -> some View {
        let present = scopes(in: all)
        let columns = Array(
            repeating: GridItem(.flexible(), spacing: space.m), count: typeSize.isAccessibilitySize ? 1 : 2)
        return LazyVGrid(columns: columns, spacing: space.m) {
            ForEach(present, id: \.type) { scope in
                Button {
                    withAnimation(Motion.fold(reduceMotion: reduceMotion)) { category = scope.type }
                } label: {
                    HStack(spacing: space.m) {
                        CategoryArtwork(type: scope.type, size: 30)
                        VStack(alignment: .leading, spacing: space.xxs) {
                            // One line when the name fits, two when it does not ("Cartes
                            // bancaires", "Bases de données"), never cut with "…".
                            ViewThatFits(in: .horizontal) {
                                categoryName(scope.type).lineLimit(1)
                                categoryName(scope.type).lineLimit(2)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Text(scope.count, format: .number)
                                .font(.caption)
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, space.m)
                    .padding(.vertical, space.s)
                    // Both tiles of a row take the taller one's height.
                    .frame(maxWidth: .infinity, minHeight: 56, maxHeight: .infinity, alignment: .leading)
                    .phoneCard()
                    .contentShape(.rect(cornerRadius: PhoneCard.radius))
                }
                .buttonStyle(PressableButtonStyle())
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("search.browse.\(NewItemMenu.key(scope.type))")
            }
        }
    }

    private func categoryName(_ type: FfiItemType) -> some View {
        Text(ItemCategory.of(type).plural)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.primary)
    }

    // MARK: Results

    private func resultRow(_ summary: FfiItemSummary, vaultName: String?) -> some View {
        // No gesture on the link: a simultaneous tap gesture on a NavigationLink in a List swallowed
        // the tap on iOS 27 and the result never opened. The search is noted when the selection
        // moves to the opened result (`onChange(of: model.selectedItem)` above).
        PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
            ItemListRow(summary: summary, vaultName: vaultName)
        }
        .itemZoomSource(ItemRef(vaultID: summary.vaultId, itemID: summary.id))
    }

    private struct Scope: Equatable {
        let type: FfiItemType
        let count: Int
    }

    /// The categories among `items`, in the house order, with their counts.
    private func scopes(in items: [FfiItemSummary]) -> [Scope] {
        var counts: [FfiItemType: Int] = [:]
        for item in items { counts[item.itemType, default: 0] += 1 }
        return ItemCategory.all.compactMap { category in
            counts[category.type].map { Scope(type: category.type, count: $0) }
        }
    }

    private func chips(_ scopes: [Scope], total: Int) -> some View {
        ScrollView(.horizontal) {
            HStack(spacing: space.s) {
                chip(String(localized: "browse.all"), type: nil, count: total, selected: category == nil, id: "search.category.all") {
                    category = nil
                }
                // A category chosen keeps its chip even when the search no longer finds it.
                let shown = category.flatMap { chosen in scopes.contains { $0.type == chosen } ? nil : Scope(type: chosen, count: 0) }
                ForEach(scopes + (shown.map { [$0] } ?? []), id: \.type) { scope in
                    chip(ItemCategory.of(scope.type).plural, type: scope.type, count: scope.count,
                        selected: category == scope.type, id: "search.category.\(NewItemMenu.key(scope.type))") {
                        category = category == scope.type ? nil : scope.type
                    }
                }
            }
            // The inset grouped list's row inset: the chips line up with the rows below.
            .padding(.horizontal, 20)
            .padding(.vertical, space.xxs)
        }
        .scrollIndicators(.hidden)
        .dbHaptic(.selection, trigger: category)
    }

    /// A scope chip: the type's artwork, its name and its count; the chosen one in the accent.
    private func chip(
        _ label: String, type: FfiItemType?, count: Int, selected: Bool, id: String, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: space.s) {
                if let type { CategoryArtwork(type: type, size: 20) }
                Text(label).font(.subheadline.weight(.semibold))
                Text(count, format: .number)
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundStyle(selected ? AnyShapeStyle(.white.opacity(0.8)) : AnyShapeStyle(.tertiary))
                    .contentTransition(.numericText())
            }
            .padding(.leading, type == nil ? space.l : space.s)
            .padding(.trailing, space.l)
            .frame(height: 34)
            .foregroundStyle(selected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
            .background(selected ? Theme.accent : Color(uiColor: .secondarySystemGroupedBackground), in: Capsule())
            .overlay { Capsule().strokeBorder(Color.primary.opacity(selected ? 0 : 0.06)) }
            .animation(.easeOut(duration: 0.15), value: selected)
            // 34 pt chip, 44 pt target.
            .contentShape(Rectangle().inset(by: -5))
        }
        .buttonStyle(PressableButtonStyle())
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier(id)
    }

    private func resultsTitle(count: Int) -> String {
        if trimmed.isEmpty, let category { return ItemCategory.of(category).plural }
        return count == 1 ? String(localized: "browse.n1Result") : String(localized: "browse.results \(count)")
    }

    // MARK: Empty states

    /// Nothing found: what was searched, what to try, and the way out of a category.
    private var noResults: some View {
        Section {
            VStack(spacing: space.m) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 34, weight: .regular))
                    .foregroundStyle(.tertiary)
                    .padding(.bottom, space.xxs)
                Text(trimmed.isEmpty ? String(localized: "browse.nothingInCategory")
                    : String(localized: "browse.noResultsFor \(trimmed)"))
                    .font(.headline)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("search.empty")
                Text(category == nil
                    ? String(localized: "browse.searchForTitleWebsite")
                    : String(localized: "browse.searchLooksInOne"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if category != nil {
                    Button("browse.searchEverywhere") {
                        withAnimation(Motion.fold(reduceMotion: reduceMotion)) { category = nil }
                    }
                    .buttonStyle(.glass)
                    .padding(.top, space.xs)
                    .accessibilityIdentifier("search.everywhere")
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 28)
            .listRowBackground(Color.clear)
        }
    }

    private var emptyVault: some View {
        Section {
            ItemListEmptyState(reason: .emptyLibrary) { model.showNewItemPicker = true }
                .padding(.vertical, 40)
                .listRowBackground(Color.clear)
                .accessibilityIdentifier("search.empty")
        }
    }

    private func vaultName(_ id: String) -> String? {
        session.allVaults.first { $0.id == id }?.meta.name
    }
}

/// The spacing steps the search tab uses, from `Theme.RX.Space` or the classic `Theme.Space`.
struct SearchSpacing {
    let xxs, xs, s, m, l: CGFloat

    static let classic = SearchSpacing(
        xxs: Theme.Space.xxs, xs: Theme.Space.xs, s: Theme.Space.s, m: Theme.Space.m, l: Theme.Space.l)
    static let rx = SearchSpacing(
        xxs: Theme.RX.Space.xxs, xs: Theme.RX.Space.xs, s: Theme.RX.Space.s, m: Theme.RX.Space.m, l: Theme.RX.Space.l)
}
#endif
