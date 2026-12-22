#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// Rechercher (spec 6.2, mockup `PhoneSearch`): the search tab (role `.search`) searches every
/// active item. The search field is set on this tab's stack (`PhoneTabsView`): iOS 26 draws it at
/// the bottom, beside the tab bar, when the tab is chosen.
///
/// Before anything is typed the screen helps start: the recent searches of this session (memory
/// only, gone on lock), the items opened lately, and the categories to browse. Once a word is typed
/// the results come at every key, grouped by type: best answers first (`ItemSearch.ranked`), the type
/// of the best one first. Nothing here animates while typing.
struct SearchTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var typeSize
    @Binding var query: String
    @Binding var isSearching: Bool
    /// The category picked under Parcourir: the search looks in it alone.
    @State private var category: FfiItemType?
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    private var session: VaultSession { model.session }
    private var trimmed: String { query.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        let all = session.items(filter: .all, query: "", sort: .title)
        List {
            if all.isEmpty {
                emptyVault
            } else if trimmed.isEmpty, category == nil {
                start(all: all)
            } else {
                results(ItemSearch.ranked(all, query: trimmed).filter { category == nil || $0.itemType == category })
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.immediately)
        .background(PhoneBackground())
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
                        Text(verbatim: text)
                            .foregroundStyle(.primary)
                            .lineLimit(typeSize.isAccessibilitySize ? 3 : 1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("browse.searchFor \(text)"))
                }
            } header: {
                HStack(alignment: .firstTextBaseline) {
                    PhoneSectionLabel("Recherches récentes")
                    Spacer()
                    Button { clearRecentSearches() } label: {
                        Text("browse.clear").font(.subheadline).tapTarget()
                    }
                    .accessibilityIdentifier("search.recent.clear")
                }
                .textCase(nil)
            }
            .accessibilityIdentifier("search.recent")
        }
        let opened = recentlyOpened(all)
        if !opened.isEmpty {
            Section {
                ForEach(opened, id: \.id) { row($0) }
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

    /// "Vider": the list goes at once, Undo in the toast brings it back in the same order.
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

    /// The categories present, two to a row: the type's artwork and its name. A tile shows that
    /// category; typing then searches inside it. At accessibility text sizes one to a row, so a name
    /// such as "Connexions" is never cut inside a word.
    private func browseGrid(_ all: [FfiItemSummary]) -> some View {
        let present = Set(all.map(\.itemType))
        let columns = Array(
            repeating: GridItem(.flexible(), spacing: Theme.Space.m), count: typeSize.isAccessibilitySize ? 1 : 2)
        return LazyVGrid(columns: columns, spacing: Theme.Space.m) {
            ForEach(ItemCategory.all.map(\.type).filter(present.contains), id: \.self) { type in
                Button { category = type } label: {
                    HStack(spacing: Theme.Space.m) {
                        CategoryArtwork(type: type, size: 30)
                        Text(ItemCategory.of(type).plural)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                            .multilineTextAlignment(.leading)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.horizontal, Theme.Space.m)
                    .padding(.vertical, Theme.Space.s)
                    // Both tiles of a row take the taller one's height.
                    .frame(maxWidth: .infinity, minHeight: 56, maxHeight: .infinity, alignment: .leading)
                    .phoneCard()
                    .contentShape(.rect(cornerRadius: PhoneCard.radius))
                }
                .buttonStyle(PressableButtonStyle())
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("search.browse.\(NewItemMenu.key(type))")
            }
        }
    }

    // MARK: Results

    @ViewBuilder private func results(_ matches: [FfiItemSummary]) -> some View {
        if let category {
            Section { scopeChip(category) }
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
                .listSectionSpacing(Theme.Space.s)
        }
        if matches.isEmpty {
            noResults
        } else {
            // One card, the best answer first: a card and a title per category pushed the login
            // under the keyboard. The icon says the category.
            Section { ForEach(matches, id: \.id) { row($0) } }
        }
    }

    /// The category the search is kept to; a tap lets go of it.
    private func scopeChip(_ type: FfiItemType) -> some View {
        Button { category = nil } label: {
            RXChip(Text(ItemCategory.of(type).plural), selected: true) {
                Image(systemName: "xmark").font(.footnote.weight(.bold)).accessibilityHidden(true)
            }
        }
        .rxPress()
        .accessibilityLabel(Text("browse.searchEverywhere"))
        .accessibilityValue(Text(ItemCategory.of(type).plural))
        .accessibilityIdentifier("search.everywhere")
    }

    private func row(_ summary: FfiItemSummary) -> some View {
        // No gesture on the link: a simultaneous tap gesture on a NavigationLink in a List swallowed
        // the tap on iOS 27 and the result never opened. The search is noted when the selection
        // moves to the opened result (`onChange(of: model.selectedItem)` above).
        PhoneItemLink(ref: ItemRef(vaultID: summary.vaultId, itemID: summary.id)) {
            RXListRow(summary: summary, value: nil, vaultName: vaultName(summary.vaultId))
        }
        // The row has its own margins; the list keeps the chevron's.
        .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: Theme.Space.l))
        // A result's code or password without opening it: the shortest way from a search to Safari.
        .swipeActions(edge: .leading) { ItemCopyButtons(summary: summary) }
        .itemCopyMenu(summary)
    }

    // MARK: Empty states

    /// Nothing found: what was searched. A category still picked shows above, with its way out.
    private var noResults: some View {
        Section {
            Text(trimmed.isEmpty ? String(localized: "browse.nothingInCategory")
                : String(localized: "browse.noResultsFor \(trimmed)"))
                .font(.headline)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)
                .padding(.vertical, Theme.Space.xxl)
                .listRowBackground(Color.clear)
                .accessibilityIdentifier("search.empty")
        }
    }

    private var emptyVault: some View {
        Section {
            ItemListEmptyState(reason: .emptyLibrary) { model.showNewItemPicker = true }
                .padding(.vertical, Theme.Space.xxl)
                .listRowBackground(Color.clear)
                .accessibilityIdentifier("search.empty")
        }
    }

    /// Read by VoiceOver when there are several vaults.
    private func vaultName(_ id: String) -> String? {
        session.vaults.count > 1 ? session.allVaults.first { $0.id == id }?.meta.name : nil
    }
}
#endif
