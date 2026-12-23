#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// Éléments (spec 6.2, mockup `PhoneItems`): "Tous les éléments" and the passkeys, then foldable
/// blocks with large headers: Coffres (and "Nouveau coffre"), Catégories (types present only,
/// illustrated artwork) and Tags (colored dots), then À proximité, Archive and Supprimés récemment.
/// Each row opens its filtered list. The options button of the navigation bar picks the blocks shown.
struct ItemsTab: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var creatingVault = false
    @AppStorage("onepass.items.vaultsOpen", store: AppModel.browseDefaults) private var vaultsOpen = true
    @AppStorage("onepass.items.categoriesOpen", store: AppModel.browseDefaults) private var categoriesOpen = true
    @AppStorage("onepass.items.tagsOpen", store: AppModel.browseDefaults) private var tagsOpen = true
    @AppStorage("onepass.items.showsCategories", store: AppModel.browseDefaults) private var showsCategories = true
    @AppStorage("onepass.items.showsTags", store: AppModel.browseDefaults) private var showsTags = true
    @AppStorage("onepass.items.showsOthers", store: AppModel.browseDefaults) private var showsOthers = true

    private var session: VaultSession { model.session }

    var body: some View {
        let counts = session.counts()
        let categories = ItemCategory.all.filter { (counts.byType[$0.type] ?? 0) > 0 }
        let tags = counts.byTag.keys.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
        List {
            Section {
                row(.all, id: "items.all") {
                    SymbolTile(symbol: "square.grid.2x2.fill", color: RXInk.disc, size: 30)
                } label: {
                    Text("Tous les éléments")
                } count: {
                    Text(counts.all, format: .number)
                }
                // Always listed, even empty: its empty state says how a passkey arrives.
                row(.passkeys, id: "items.passkeys") {
                    SymbolTile(symbol: "person.badge.key.fill", color: RXInk.disc, size: 30)
                } label: {
                    Text("Passkeys")
                } count: {
                    Text(counts.passkeys, format: .number)
                }
            }
            SyncRefusalSection()
            AccountChangedSection()
            SyncProblemSection(surface: .items)
            Section {
                if vaultsOpen {
                    ForEach(session.vaults, id: \.id) { vault in
                        row(.vault(vault.id), id: "items.vaults.\(vault.id)") {
                            VaultIconTile(icon: vault.meta.icon, colorName: vault.meta.color, size: 30)
                        } label: {
                            Text(vault.meta.name)
                        } count: {
                            Text(counts.byVault[vault.id] ?? 0, format: .number)
                        }
                    }
                    Button {
                        creatingVault = true
                    } label: {
                        HStack(spacing: Theme.Space.m) {
                            Image(systemName: "plus")
                                .font(.system(size: 15, weight: .semibold))
                                .frame(width: 30, height: 30)
                            Text("Nouveau coffre")
                        }
                        .foregroundStyle(.accentInk)
                    }
                    .accessibilityIdentifier("items.vaults.new")
                }
            } header: {
                FoldHeader(title: "Coffres", isOpen: $vaultsOpen, id: "items.vaults")
            }
            if showsCategories, !categories.isEmpty {
                Section {
                    if categoriesOpen {
                        ForEach(categories) { category in
                            row(.category(category.type), id: "items.categories.\(NewItemMenu.key(category.type))") {
                                CategoryTile(category: category, size: 30)
                            } label: {
                                Text(category.plural)
                            } count: {
                                Text(counts.byType[category.type] ?? 0, format: .number)
                            }
                        }
                    }
                } header: {
                    FoldHeader(title: "Catégories", isOpen: $categoriesOpen, id: "items.categories")
                }
            }
            if showsTags, !tags.isEmpty {
                Section {
                    if tagsOpen {
                        ForEach(tags, id: \.self) { tag in
                            row(.tag(tag), id: "items.tags.\(tag)") {
                                Circle()
                                    .fill(TagColor.of(tag))
                                    .frame(width: 12, height: 12)
                                    .frame(width: 30, height: 30)
                                    .accessibilityHidden(true)
                            } label: {
                                Text(tag)
                            } count: {
                                Text(counts.byTag[tag] ?? 0, format: .number)
                            }
                        }
                    }
                } header: {
                    FoldHeader(title: "Tags", isOpen: $tagsOpen, id: "items.tags")
                }
            }
            if showsOthers {
                Section {
                    row(.nearby, id: "items.nearby") {
                        NearbyTile(size: 30)
                    } label: {
                        Text("À proximité")
                    }
                    row(.archive, id: "items.archive") {
                        SymbolTile(symbol: "archivebox.fill", color: RXInk.disc, size: 30)
                    } label: {
                        Text("Archive")
                    } count: {
                        Text(counts.archive, format: .number)
                    }
                    row(.trash, id: "items.trash") {
                        SymbolTile(symbol: "trash.fill", color: RXInk.disc, size: 30)
                    } label: {
                        Text("Supprimés récemment")
                    } count: {
                        Text(counts.trash, format: .number)
                    }
                } footer: {
                    SettingsFootnote("items.trash.footer")
                }
            }
        }
        .listStyle(.insetGrouped)
        .listSectionSpacing(Theme.Space.l)
        .scrollContentBackground(.hidden)
        .background(PhoneBackground())
        .navigationTitle("Éléments")
        .navigationBarTitleDisplayMode(.large)
        .syncNoticeSurface(.items)
        .toolbar {
            PhoneRootToolbar {
                Section("common.show") {
                    Toggle("Catégories", systemImage: "square.grid.2x2", isOn: $showsCategories)
                    Toggle("Tags", systemImage: "tag", isOn: $showsTags)
                    Toggle("browse.nearbyArchiveAndRecently", systemImage: "archivebox", isOn: $showsOthers)
                }
            }
        }
        .sheet(isPresented: $creatingVault) {
            VaultEditorView(vault: nil) { creatingVault = false }
        }
    }

    private func row(
        _ filter: ItemFilter, id: String, @ViewBuilder icon: () -> some View, @ViewBuilder label: () -> Text,
        count: () -> Text? = { nil }
    ) -> some View {
        NavigationLink(value: PhoneRoute.list(filter)) {
            HStack(spacing: Theme.Space.m) {
                icon()
                label()
                    .lineLimit(typeSize.isAccessibilitySize ? 3 : 1)
                Spacer(minLength: Theme.Space.s)
                if let count = count() {
                    // Secondary, the system's value color: tertiary fell near 2:1 on the light card.
                    count
                        .font(.subheadline)
                        .foregroundStyle(.secondaryInk)
                        .monospacedDigit()
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier(id)
    }
}

/// Section title of the Éléments tab: a large title and a chevron that folds the block.
struct FoldHeader: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let title: LocalizedStringKey
    @Binding var isOpen: Bool
    let id: String

    var body: some View {
        Button {
            withAnimation(Motion.fold(reduceMotion: reduceMotion)) { isOpen.toggle() }
        } label: {
            HStack {
                Text(title)
                    .font(.title3.weight(.semibold))
                    // The token: a list header turns `.primary` into the system grey (3.3:1 in light).
                    .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                Spacer()
                Image(systemName: "chevron.down")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.secondaryInk)
                    .rotationEffect(.degrees(isOpen ? 0 : -90))
            }
            .tapTarget()
        }
        .buttonStyle(.plain)
        .textCase(nil)
        .accessibilityAddTraits(.isHeader)
        .accessibilityValue(isOpen ? Text("browse.expanded") : Text("browse.collapsed"))
        .accessibilityIdentifier(id)
    }
}
#endif
