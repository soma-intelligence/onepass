import DesignKit
import SwiftUI
import VaultKit

/// The 26 item types grouped as in the architecture spec 5.4 (Accès, Finance, Identité, Biens et
/// contrats, Autres). Menu content: works inside a `Menu` (toolbar "Nouvel élément") and inside a
/// `List` (the ⌘N sheet, the iPhone sheet).
struct NewItemMenu: View {
    private let onPick: (FfiItemType) -> Void

    init(onPick: @escaping (FfiItemType) -> Void) {
        self.onPick = onPick
    }

    struct TypeGroup: Identifiable, Sendable {
        let title: LocalizedStringResource
        let types: [FfiItemType]
        var id: String { String(localized: title) }
    }

    static let groups: [TypeGroup] = [
        TypeGroup(title: "Accès", types: [.login, .password, .email, .server, .database, .router, .apiCredential, .sshKey]),
        TypeGroup(title: "Finance", types: [.creditCard, .bankAccount, .cryptoWallet, .subscription]),
        TypeGroup(title: "Identité", types: [
            .identity, .idCard, .passport, .driverLicense, .socialSecurityNumber, .medicalRecord, .membership,
            .rewardProgram,
        ]),
        TypeGroup(title: "Biens et contrats", types: [.insurance, .vehicle, .accessCode]),
        TypeGroup(title: "Autres", types: [.secureNote, .document, .softwareLicense]),
    ]

    /// Stable name of a type for accessibility identifiers: `newItem.login`, `newItem.creditCard`.
    static func key(_ type: FfiItemType) -> String { String(describing: type) }

    var body: some View {
        ForEach(Self.groups) { group in
            Section {
                ForEach(group.types, id: \.self) { type in
                    let category = ItemCategory.of(type)
                    Button {
                        onPick(type)
                    } label: {
                        Label(category.singular, systemImage: category.symbol)
                    }
                    .accessibilityIdentifier("newItem.\(Self.key(type))")
                }
            } header: {
                Text(group.title)
            }
        }
    }
}

/// ⌘N and the "+" button: "Nouvel élément". The six common types as large tiles, the
/// others behind "Autres catégories", a search over the types that also offers a login for a
/// typed website, and the way in to the import. Return picks the first result.
struct NewItemSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var query = ""
    @State private var showAll = false
    @State private var hoveringMore = false
    @FocusState private var searchFocused: Bool
    /// iPhone: height of the floating header, where the scrolled tiles fade out.
    @State private var headerHeight: CGFloat = 160
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// iPhone: the sheet stays up after a pick, the editor takes its place (`PhoneNewItemSheet`).
    private let inPhoneSheet: Bool

    init(inPhoneSheet: Bool = false) {
        self.inPhoneSheet = inPhoneSheet
        // iPhone: the full-height sheet lists the other categories under the six tiles.
        _showAll = State(initialValue: inPhoneSheet)
    }

    /// Closes the type picker: the whole sheet, or on iPhone only the picker (the editor follows).
    private func close() {
        if inPhoneSheet { model.showNewItemPicker = false } else { dismiss() }
    }

    #if os(iOS)
    private static let sideInset: CGFloat = 16
    private static let searchFont = Font.body
    #else
    private static let sideInset: CGFloat = 28
    private static let searchFont = Font.title3
    #endif

    static let featured: [FfiItemType] = [.login, .secureNote, .creditCard, .identity, .apiCredential, .document]

    private var trimmed: String { query.trimmingCharacters(in: .whitespaces) }

    /// The types a search finds, or without a search those that have no tile above.
    private var groups: [NewItemMenu.TypeGroup] {
        guard !trimmed.isEmpty else {
            return NewItemMenu.groups.compactMap { group in
                let types = group.types.filter { !Self.featured.contains($0) }
                return types.isEmpty ? nil : NewItemMenu.TypeGroup(title: group.title, types: types)
            }
        }
        return NewItemMenu.groups.compactMap { group in
            let types = group.types.filter {
                ItemCategory.of($0).singular.localizedStandardContains(trimmed)
                    || ItemCategory.of($0).plural.localizedStandardContains(trimmed)
            }
            return types.isEmpty ? nil : NewItemMenu.TypeGroup(title: group.title, types: types)
        }
    }

    /// "github", "github.com", "https://github.com/login": a website to make a login for.
    private var website: (title: String, url: String)? {
        let text = trimmed.lowercased()
        guard text.count >= 2, !text.contains(" ") else { return nil }
        let host = URL(string: text.contains("://") ? text : "https://\(text)")?.host() ?? text
        let name = host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
        let label = name.split(separator: ".").first.map { $0.prefix(1).uppercased() + $0.dropFirst() } ?? name
        return (label, host.contains(".") ? "https://\(host)" : "")
    }

    var body: some View {
        VStack(spacing: 0) {
            #if os(iOS)
            // iPhone: the title and the search field float over the tiles, which scroll up under them
            // and fade out there as under every other header of the app.
            // The fade goes on the tiles, under the bar: the title and the field stay sharp on top.
            scrollContent
                .headerFade(color: Color(uiColor: .systemBackground), header: headerHeight)
                .safeAreaBar(edge: .top, spacing: 0) {
                    header
                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { headerHeight = $0 }
                }
            #else
            header
            scrollContent
            #endif

            Divider().padding(.horizontal, Self.sideInset)
            Button {
                close()
                if inPhoneSheet {
                    // The import sheet comes once this one has gone.
                    Task {
                        try? await Task.sleep(for: .milliseconds(450))
                        model.showImport = true
                    }
                } else {
                    model.showImport = true
                }
            } label: {
                Label("browse.importFromAnotherPassword", systemImage: "square.and.arrow.down")
                    .font(.body.weight(.medium))
            }
            .buttonStyle(.borderless)
            .padding(.horizontal, Self.sideInset)
            .padding(.vertical, Theme.Space.l)
            .accessibilityIdentifier("newItem.import")
        }
        #if os(macOS)
        .frame(width: 600, height: 620)
        #endif
        // iPhone: the grid first, the keyboard only once the field is touched.
        .onAppear { if !inPhoneSheet { searchFocused = true } }
    }

    /// "Nouvel élément", its buttons and the search field.
    private var header: some View {
        VStack(spacing: 0) {
            if inPhoneSheet {
                // The title on the line of the buttons, under them when the text is too large.
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Space.s) {
                        title.lineLimit(1)
                        Spacer(minLength: 0)
                        scanButton
                        closeButton
                    }
                    VStack(alignment: .leading, spacing: Theme.Space.s) {
                        HStack {
                            scanButton
                            Spacer(minLength: 0)
                            closeButton
                        }
                        title.fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, Self.sideInset)
                .padding(.top, 14)
                .padding(.bottom, Theme.Space.l)
            } else {
                HStack {
                    Spacer()
                    closeButton
                }
                .padding([.top, .horizontal], 14)
                title
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, Self.sideInset)
                    .padding(.bottom, Theme.Space.l)
            }

            searchField
                .padding(.horizontal, Self.sideInset)
                .padding(.bottom, Theme.Space.xl)
        }
    }

    private var title: some View {
        Text("Nouvel élément")
            .font(inPhoneSheet ? .title2.weight(.bold) : .title.weight(.bold))
            .accessibilityAddTraits(.isHeader)
    }

    /// iPhone: a passport's chip read (NFC documents spec 6.1).
    @ViewBuilder private var scanButton: some View {
        #if os(iOS)
        if UIDevice.current.userInterfaceIdiom == .phone {
            Button {
                model.perform(.scanDocument)
            } label: {
                Label("scan.newItem.scan", systemImage: "viewfinder")
                    .font(.body.weight(.semibold))
                    .padding(.horizontal, 4)
                    .frame(height: 30)
            }
            .neutralGlass()
            .accessibilityIdentifier("newItem.scan")
        }
        #endif
    }

    private var closeButton: some View {
        Button {
            close()
        } label: {
            Image(systemName: "xmark").font(.body.weight(.semibold))
                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                #if os(iOS)
                // A 44 pt Liquid Glass circle, like the system close buttons.
                .frame(width: 30, height: 30)
                #else
                .frame(width: 20, height: 20)
                #endif
        }
        .neutralGlass()
        .buttonBorderShape(.circle)
        .keyboardShortcut(.cancelAction)
        .accessibilityLabel(Text("Fermer"))
        .accessibilityIdentifier("newItem.close")
    }

    /// The tiles, the categories, or what the search found.
    private var scrollContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.m) {
                if trimmed.isEmpty {
                    LazyVGrid(columns: Self.columns(for: dynamicTypeSize), spacing: Theme.Space.m) {
                        ForEach(Self.featured, id: \.self) { type in
                            BigTypeTile(type: type) { pick(type) }
                        }
                    }
                    // The iPhone's sheet always lists them, each group under its own title.
                    if !inPhoneSheet { moreCategories }
                    if showAll {
                        allCategories
                            .transition(revealTransition)
                    }
                } else {
                    if let website {
                        WebsiteTile(title: website.title, host: website.url) { pickWebsite(website) }
                        signInChips(website)
                    }
                    if groups.isEmpty, website == nil {
                        ContentUnavailableView.search(text: query).padding(.top, 20)
                    } else {
                        allCategories
                    }
                }
            }
            .padding(.horizontal, Self.sideInset)
            .padding(.bottom, Theme.Space.l)
        }
        #if !os(visionOS)
        .scrollDismissesKeyboard(.immediately)
        #endif
        // No scroll bar flashing and resizing while the categories unfold: the sheet scrolls
        // with the trackpad or wheel, the bar stays out of the animation.
        .scrollIndicators(.hidden)
        .scrollBounceBehavior(.basedOnSize)
    }

    /// Three tiles a row; two from the largest standard text size, one at the accessibility sizes,
    /// so a type name always breaks between words ("Connexion" never splits).
    static func columnCount(for size: DynamicTypeSize) -> Int {
        if size.isAccessibilitySize { return 1 }
        return size >= .xxLarge ? 2 : 3
    }

    private static func columns(for size: DynamicTypeSize) -> [GridItem] {
        Array(repeating: GridItem(.flexible(), spacing: Theme.Space.m), count: columnCount(for: size))
    }

    private var searchField: some View {
        HStack(spacing: Theme.Space.s) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondaryInk)
                .accessibilityHidden(true)
            TextField("browse.searchForSiteOr", text: $query,
                      // The long prompt shrank to fit at the accessibility sizes.
                      prompt: Text(dynamicTypeSize.isAccessibilitySize ? "common.search" : "browse.searchForSiteOr").font(Self.searchFont).foregroundStyle(Color.secondaryInk))
                .textFieldStyle(.plain)
                .font(Self.searchFont)
                .focused($searchFocused)
                .onSubmit(submit)
                .accessibilityIdentifier("newItem.search")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(.fill.quaternary, in: .capsule)
        .overlay {
            Capsule()
                .strokeBorder(Color.accentInk, lineWidth: searchFocused ? 2 : 0)
        }
    }

    /// "Autres catégories": folds the types that have no tile above.
    private var moreCategories: some View {
        Button {
            withAnimation(foldAnimation) { showAll.toggle() }
        } label: {
            HStack {
                Text("browse.otherCategories")
                    .font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Theme.Space.s)
                Image(systemName: "chevron.down")
                    .font(.body.weight(.semibold))
                    .rotationEffect(.degrees(showAll ? 180 : 0))
                    .foregroundStyle(.secondaryInk)
                    .accessibilityHidden(true)
            }
            .padding(Theme.Space.l)
            .frame(maxWidth: .infinity)
            .background(hoveringMore ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.fill.quaternary),
                in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
            .contentShape(.rect(cornerRadius: Theme.Radius.card, style: .continuous))
        }
        .tileButtonStyle()
        .onHover { hovering in hoveringMore = hovering }
        .accessibilityValue(Text(showAll ? "Ouvert" : "Fermé"))
        .accessibilityIdentifier("newItem.more")
    }

    /// The house fold (as DesignKit's iPhone `Motion.fold`, which the Mac target does not get):
    /// a short critically damped spring, a plain ease with Reduce Motion.
    private var foldAnimation: Animation {
        reduceMotion ? .easeOut(duration: 0.2) : .spring(duration: 0.34, bounce: 0)
    }

    /// The categories unfolding: they fade in while settling a few points down from under the row.
    private var revealTransition: AnyTransition {
        reduceMotion ? .opacity : .asymmetric(insertion: .opacity.combined(with: .offset(y: -8)), removal: .opacity)
    }

    private var allCategories: some View {
        let columns = dynamicTypeSize.isAccessibilitySize
            ? [GridItem(.flexible())] : [GridItem(.adaptive(minimum: 168), spacing: Theme.Space.s)]
        return VStack(alignment: .leading, spacing: Theme.Space.xl) {
            ForEach(groups) { group in
                VStack(alignment: .leading, spacing: Theme.Space.s) {
                    Text(group.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondaryInk)
                        .padding(.leading, Theme.Space.xs)
                        .accessibilityAddTraits(.isHeader)
                    LazyVGrid(columns: columns, spacing: Theme.Space.s) {
                        ForEach(group.types, id: \.self) { type in
                            NewItemTile(type: type) { pick(type) }
                        }
                    }
                }
            }
        }
        .padding(.top, Theme.Space.s)
    }

    private func submit() {
        if trimmed.isEmpty { pick(.login) }
        else if let first = groups.first?.types.first { pick(first) }
        else if let website { pickWebsite(website) }
    }

    private func pick(_ type: FfiItemType) {
        close()
        model.perform(.newItem(type))
    }

    /// "Se connecte avec Google / Apple / GitHub / Microsoft" under the website tile.
    private func signInChips(_ site: (title: String, url: String)) -> some View {
        ChipFlow(spacing: Theme.Space.s) {
            ForEach(LoginProvider.primary) { provider in
                Button {
                    pickWebsite(site, provider: provider)
                } label: {
                    HStack(spacing: 7) {
                        ProviderMark(provider: provider, size: 20)
                        Text("browse.signsInWith \(provider.name)").font(.callout.weight(.medium))
                    }
                    .padding(.leading, 5)
                    .padding(.trailing, 11)
                    .padding(.vertical, 5)
                    .background(.fill.tertiary, in: Capsule())
                    .contentShape(Capsule())
                }
                .tileButtonStyle()
                .accessibilityIdentifier("newItem.website.\(provider.rawValue)")
            }
        }
        .padding(.leading, Theme.Space.xs)
    }

    /// A login named after the site, its address filled in, and its sign-in provider when one was
    /// chosen: its account item right away when only one login looks like it, else the editor asks.
    private func pickWebsite(_ site: (title: String, url: String), provider: LoginProvider? = nil) {
        close()
        model.perform(.newItem(.login))
        guard var draft = model.newItemDraft else { return }
        draft.item.title = site.title
        if !site.url.isEmpty {
            draft.addURL()
            if let last = draft.item.urls.indices.last { draft.item.urls[last].url = site.url }
        }
        if let provider {
            let accounts = provider.accounts(in: model.session, excluding: draft.item.id)
            if accounts.count == 1 {
                draft.item.setSignInProvider(provider.rawValue, accountItemID: accounts[0].id)
            } else {
                PendingSignInProvider.value = (draft.item.id, provider)
            }
        }
        model.newItemDraft = draft
    }
}

/// A large tile of the common types: the type's artwork and its name.
private struct BigTypeTile: View {
    let type: FfiItemType
    let action: () -> Void
    @State private var hovering = false

    // iPhone: three narrow tiles a row, the name on up to two lines.
    #if os(iOS)
    private static let art: CGFloat = 32
    private static let spacing: CGFloat = 8
    private static let font = Font.subheadline.weight(.semibold)
    private static let lines = 2
    private static let padding: CGFloat = 10
    private static let height: CGFloat = 84
    #else
    private static let art: CGFloat = 44
    private static let spacing: CGFloat = 18
    private static let font = Font.title3.weight(.medium)
    private static let lines = 1
    private static let padding: CGFloat = 16
    private static let height: CGFloat = 118
    #endif

    var body: some View {
        let category = ItemCategory.of(type)
        Button(action: action) {
            VStack(alignment: .leading, spacing: Self.spacing) {
                CategoryTile(category: category, size: Self.art)
                Text(category.singular)
                    .font(Self.font)
                    .foregroundStyle(.primary)
                    // Every tile reserves the same lines: a name on two lines ("API credential")
                    // no longer makes its tile taller than its neighbours.
                    .lineLimit(Self.lines, reservesSpace: true)
                    .minimumScaleFactor(0.8)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(Self.padding)
            .frame(maxWidth: .infinity, minHeight: Self.height, alignment: .topLeading)
            .background(hovering ? AnyShapeStyle(.fill.tertiary) : AnyShapeStyle(.fill.quaternary),
                in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
            .contentShape(.rect(cornerRadius: Theme.Radius.card, style: .continuous))
        }
        .tileButtonStyle()
        .onHover { hovering = $0 }
        .animation(.easeOut(duration: 0.12), value: hovering)
        .accessibilityIdentifier("newItem.\(NewItemMenu.key(type))")
    }
}

/// "Nouvelle connexion pour GitHub": the typed text read as a website.
private struct WebsiteTile: View {
    let title: String
    let host: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Space.m) {
                CategoryTile(category: ItemCategory.of(.login), size: 34)
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text("browse.newLoginFor \(title)").font(.body.weight(.medium))
                    if !host.isEmpty {
                        Text(host).font(.callout).foregroundStyle(.secondaryInk)
                    }
                }
                Spacer()
                Image(systemName: "return").foregroundStyle(.tertiary).accessibilityHidden(true)
            }
            .padding(14)
            .background(Theme.accent.opacity(0.14), in: .rect(cornerRadius: Theme.Radius.control, style: .continuous))
            .contentShape(.rect(cornerRadius: Theme.Radius.control, style: .continuous))
        }
        .tileButtonStyle()
        .accessibilityIdentifier("newItem.website")
    }
}

/// One type in the ⌘N grid: its artwork and its name, highlighted on hover.
private struct NewItemTile: View {
    let type: FfiItemType
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        let category = ItemCategory.of(type)
        Button(action: action) {
            HStack(spacing: 10) {
                CategoryTile(category: category, size: 28)
                Text(category.singular)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                    .foregroundStyle(.primary)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, Theme.Space.s)
            .padding(.vertical, 7)
            .contentShape(.rect(cornerRadius: Theme.Radius.chip))
            .background(hovering ? AnyShapeStyle(.fill.quaternary) : AnyShapeStyle(.clear),
                in: .rect(cornerRadius: Theme.Radius.chip, style: .continuous))
        }
        .tileButtonStyle()
        .onHover { hovering = $0 }
        .help(category.singular)
        .accessibilityIdentifier("newItem.\(NewItemMenu.key(type))")
    }
}

extension View {
    /// The tiles of "Nouvel élément": plain on the Mac (hover does the work), pressed in on
    /// iPhone the moment the finger lands.
    @ViewBuilder fileprivate func tileButtonStyle() -> some View {
        #if os(iOS)
        buttonStyle(PressableButtonStyle())
        #else
        buttonStyle(.plain)
        #endif
    }
}
