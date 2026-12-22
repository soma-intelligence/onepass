#if os(macOS)
import DesignBridgeKit
import DesignKit
import SwiftUI
import VaultKit

/// What the Réglages page of the main window shows on its right (RX look, Mac).
enum RXMacSettingsSelection: Hashable {
    /// Profil: the account's name and photo.
    case profile
    case page(SettingsPage)
}

extension EnvironmentValues {
    /// Set by the Réglages page of the main window: shows another category in place (the plan
    /// page's rows, the perk tiles). Nil elsewhere, where those push by value.
    @Entry var rxMacSettingsSelect: ((RXMacSettingsSelection) -> Void)? = nil
    /// True inside the Réglages popup of the main window: the settings forms draw as RX cards.
    @Entry var rxMacSettingsPage = false
    /// The settings forms on screen in the popup's current stack: a form that appears over
    /// another one was pushed, and shows a back button.
    @Entry var rxMacSettingsDepth: RXMacSettingsDepth? = nil
}

/// Counts the settings forms on screen per navigation stack of the Réglages popup (each category
/// gets a fresh stack, `generation`).
struct RXMacSettingsDepth {
    final class Counts { var byGeneration: [Int: Int] = [:] }
    let counts: Counts
    let generation: Int

    var current: Int { counts.byGeneration[generation] ?? 0 }
    func appeared() { counts.byGeneration[generation] = current + 1 }
    func disappeared() { counts.byGeneration[generation] = max(current - 1, 0) }
}

/// Hosts Réglages of the RX look on the Mac as a popup inside the main window: while
/// `AppModel.showSettings` is on, the window dims (no blur) under a centred panel. The window's
/// toolbar hides meanwhile, so nothing stays bright above the dimmed backdrop, and the page behind
/// is inert: neither the pointer nor VoiceOver reaches it.
struct RXMacSettingsPopupHost: ViewModifier {
    @Environment(AppModel.self) private var model
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let shown = rxDesign && model.showSettings && model.session.state == .unlocked
        content
            .toolbar(shown ? .hidden : .automatic, for: .windowToolbar)
            .allowsHitTesting(!shown)
            .accessibilityHidden(shown)
            .overlay {
                if shown {
                    // A fade alone: a scale leaves the scroll views inside a few points down, with
                    // the first row cut.
                    RXMacSettingsPopup { model.showSettings = false }
                        .transition(.opacity)
                }
            }
            .animation(Motion.layout(reduceMotion: reduceMotion), value: shown)
            // Another page reached while it is up (a menu command, a link, assistive access) takes the
            // place. A page restored by the unlock that opens Réglages does not.
            .onChange(of: Place(page: model.page, list: model.selection, settings: shown)) { old, new in
                guard old.settings, new.settings else { return }
                // The list behind falls back to "all" when its vault leaves: nobody went anywhere.
                if old.page == new.page, case .vault(let id) = old.list,
                    !model.session.vaults.contains(where: { $0.id == id })
                {
                    return
                }
                model.showSettings = false
            }
            #if DEBUG
            // Captures: `-OnePassDemoSettings YES [-OnePassDemoSettingsPage developer]` opens the
            // popup once the demo account is unlocked, as the iPhone opens its sheet (DemoData).
            .task(id: model.session.state == .unlocked) {
                guard model.session.state == .unlocked, !Self.demoShown,
                    UserDefaults.standard.bool(forKey: "OnePassDemoSettings") else { return }
                Self.demoShown = true
                model.showSettings = true
            }
            #endif
    }

    private struct Place: Equatable {
        let page: BrowsePage
        let list: ItemFilter
        let settings: Bool
    }

    #if DEBUG
    /// The demo popup opens once per launch, so closing it sticks.
    @MainActor private static var demoShown = false
    #endif
}

/// Réglages on the Mac in the RX look: a popup inside the main window (never a separate window).
/// The window dims, the page still visible behind; in the middle, one rounded RX panel, `panelSize` at most and smaller
/// with the window. On its left the categories (Profil, then the pages in three groups,
/// Verrouiller at the bottom), the selected one on a soft accent pill; on its right the selected
/// page under its title, its sections drawn as RX cards (`RXMacFormStyle`). It opens on Général.
/// The close button, Escape or a click on the backdrop close it. A page's own pushes ("Coffres
/// visibles") stay inside the panel, with a back chevron beside the title.
struct RXMacSettingsPopup: View {
    let close: () -> Void
    @Environment(AppModel.self) private var model
    @State private var selection: RXMacSettingsSelection = RXMacSettingsPopup.initialSelection
    /// A fresh navigation stack per category.
    @State private var stackID = 0
    @State private var depthCounts = RXMacSettingsDepth.Counts()

    private typealias RX = Theme.RX

    /// The widest the cards get inside the panel.
    static let readableWidth: CGFloat = 600
    /// The categories column.
    static let columnWidth: CGFloat = 248
    static let panelSize = CGSize(width: 900, height: 640)
    /// The panel under the cards.
    static let surface = Theme.page

    private static var initialSelection: RXMacSettingsSelection {
        #if DEBUG
        if let name = UserDefaults.standard.string(forKey: "OnePassDemoSettingsPage"), let page = SettingsPage(rawValue: name) {
            return .page(page)
        }
        #endif
        return .page(.general)
    }

    var body: some View {
        GeometryReader { proxy in
            let width = min(Self.panelSize.width, proxy.size.width - 2 * RX.Space.xl)
            let height = min(Self.panelSize.height, proxy.size.height - 2 * RX.Space.xl)
            ZStack {
                backdrop
                panel
                    .frame(width: max(width, 0), height: max(height, 0))
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
        }
        .ignoresSafeArea()
        .onAppear(perform: takeRequest)
        .onChange(of: model.settingsPageRequest) { takeRequest() }
        // Opening another category counts as activity, as a push in Réglages does.
        .onChange(of: selection) {
            model.session.noteActivity()
            stackID &+= 1
        }
        .background { CancelKeyReader(action: close) }
        // A container: without it the identifier replaces those of the close button and the column.
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .accessibilityIdentifier("rx.settings")
    }

    /// The window under the panel, lightly dimmed and never blurred, so the page stays readable
    /// behind the popup; a click on it closes.
    private var backdrop: some View {
        Color.black.opacity(0.3)
        .contentShape(Rectangle())
        // swiftlint:disable:next db_on_tap_gesture - the dismiss scrim of the popup, not an action
        .onTapGesture(perform: close)
        .accessibilityHidden(true)
    }

    private var panel: some View {
        let shape = MacGlass.panel
        return HStack(spacing: 0) {
            RXMacSettingsColumn(selection: $selection)
                .frame(width: Self.columnWidth)
                .background(RX.Palette.cardBackground.color)
            Divider()
            detail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Self.surface)
        .clipShape(shape)
        .overlay(shape.strokeBorder(RX.Palette.separator.color, lineWidth: 1))
        .environment(\.rxCards, true)
        .environment(\.rxMacSettingsSelect) { selection = $0 }
        .overlay(alignment: .topTrailing) {
            GlassButton(Text("Fermer"), systemImage: "xmark", diameter: RX.Metrics.minTapTarget, action: close)
                .help(Text("Fermer"))
                .accessibilityIdentifier("rx.settings.close")
                .padding(RX.Space.m)
        }
    }

    private var detail: some View {
        NavigationStack {
            Group {
                switch selection {
                case .profile:
                    ProfileSettings()
                case .page(let page):
                    page.content
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) { header }
            .navigationDestination(for: SettingsRoute.self) { route in
                switch route {
                case .page(let page): page.content
                // Nothing pushes the plan page outside store builds (`RXPlus.offered`).
                case .plan: if RXPlus.offered { RXPlanPage() }
                }
            }
        }
        // On the stack, so its pushed pages draw as RX cards too (each shows its back button).
        .environment(\.rxMacSettingsPage, true)
        .environment(\.rxMacSettingsDepth, RXMacSettingsDepth(counts: depthCounts, generation: stackID))
        .id(stackID)
        .toolbar(.hidden, for: .windowToolbar)
    }

    /// The category's title over its cards, on the readable width.
    private var header: some View {
        Group {
            switch selection {
            case .profile: Text("Profil")
            case .page(let page): Text(page.title)
            }
        }
        .rxFont(.title)
        .foregroundStyle(RX.Palette.textPrimary.color)
        .dbText(maxLines: 1)
        .accessibilityAddTraits(.isHeader)
        .frame(maxWidth: Self.readableWidth, alignment: .leading)
        .padding(.horizontal, RX.Space.xl)
        .padding(.top, RX.Space.l)
        .padding(.bottom, RX.Space.s)
        .frame(maxWidth: .infinity)
        .background(Self.surface)
    }

    /// A page asked by another screen (Profil, Développeur, the browser pairing).
    private func takeRequest() {
        guard let request = model.settingsPageRequest else { return }
        selection = .page(request)
        model.settingsPageRequest = nil
    }
}

/// Escape and ⌘. close the popup whatever holds the keyboard. A `.cancelAction` button is not
/// enough: a list or a search field of the page behind takes the key first.
private struct CancelKeyReader: NSViewRepresentable {
    let action: () -> Void

    func makeNSView(context: Context) -> Reader { Reader() }
    func updateNSView(_ view: Reader, context: Context) { view.action = action }

    final class Reader: NSView {
        var action: () -> Void = {}
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            guard let window else { return }
            // The page behind keeps the focus otherwise, and what is typed goes there.
            window.makeFirstResponder(nil)
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                let taken = MainActor.assumeIsolated { self?.take(event) ?? false }
                return taken ? nil : event
            }
        }

        /// A sheet or a popover over the panel keeps its own Escape, and so do a composed character
        /// and the shortcut recorder of Remplir partout.
        private func take(_ event: NSEvent) -> Bool {
            guard let window, event.window === window, window.attachedSheet == nil, !HotkeyRecording.isActive,
                (window.firstResponder as? NSTextView)?.hasMarkedText() != true
            else { return false }
            let modifiers = event.modifierFlags.intersection([.command, .option, .control, .shift])
            let escape = event.keyCode == 53 && modifiers.isEmpty
            guard escape || (modifiers == .command && event.charactersIgnoringModifiers == ".") else { return false }
            action()
            return true
        }
    }
}

/// True while Remplir partout records a shortcut: Escape cancels the recording then.
@MainActor
enum HotkeyRecording {
    static var isActive = false
}

/// The back button of a page pushed inside the Réglages popup, above its cards on the
/// readable width.
struct RXMacSettingsBackBar: View {
    let back: () -> Void

    private typealias RX = Theme.RX

    var body: some View {
        Button(action: back) {
            Label("common.back", systemImage: "chevron.left")
        }
        .accessibilityIdentifier("rx.settings.back")
        .buttonStyle(RXMacPillButtonStyle())
        .frame(maxWidth: RXMacSettingsPopup.readableWidth, alignment: .leading)
        .padding(.horizontal, RX.Space.xl)
        .padding(.top, RX.Space.l)
        .padding(.bottom, RX.Space.s)
        .frame(maxWidth: .infinity)
        .background(RXMacSettingsPopup.surface)
    }
}

/// The left pane of Réglages: Profil (the account's photo and name), then the categories. Rows as the RX sidebar's: a 20 pt glyph, Callout, 34 pt high, the selected one in
/// the accent on a soft pill.
///
/// The same groups, order, names and glyphs as the iPhone's frosted Réglages (`RXSettingsHome`),
/// so a person who knows one finds the other: the app's own settings; then what the account holds
/// and the places it reaches (Appareils with them, as on the iPhone; Développeur in the slot of
/// the iPhone's Apple Watch and Agents, the Mac side of the same agents); then À propos and
/// Suggérer une idée. No Verrouiller here: the account menu, the menu bar and Sécurité have it.
/// The iPhone's Personnaliser l'accueil, Apple Watch and Agents have no Mac page. Coffres and Appareils show their count, as
/// on the iPhone.
private struct RXMacSettingsColumn: View {
    @Environment(AppModel.self) private var model
    @Binding var selection: RXMacSettingsSelection
    @State private var showsFeatureRequest = false

    private typealias RX = Theme.RX

    var body: some View {
        let _ = model.settingsRevision
        let name = model.settings.displayName.isEmpty ? String(localized: "Profil") : model.settings.displayName
        ScrollView {
            VStack(alignment: .leading, spacing: RX.Space.xxs) {
                if RXPlus.offered { planRow }
                // Profil: one plain row, the avatar in place of the glyph.
                row(Text(verbatim: name), selected: selection == .profile, id: "settings.account") {
                    selection = .profile
                } glyph: {
                    RXAvatar(initials: model.initials, photo: model.profileImage, size: RX.Metrics.macRowGlyph, ring: false)
                }
                group([.general, .security, .autofill, .sync])
                group([.accounts, .vaults, .contacts, .family, .organisation, .devices, .travel, .crypto, .developer])
                group([.about])
                row(Text("featureRequest.title", tableName: FeatureRequestSheet.table), selected: false,
                    id: "settings.featureRequest") {
                    showsFeatureRequest = true
                } glyph: {
                    symbol("lightbulb")
                }
                #if DEBUG
                pageRow(.iconCheck)
                #endif
            }
            .padding(.horizontal, RX.Space.m)
            .padding(.top, RX.Space.l)
            .padding(.bottom, RX.Space.xl)
        }
        .scrollIndicators(.never)
        // Rows that go on below fade out instead of being cut sharp, as in the sidebar.
        .mask {
            VStack(spacing: 0) {
                Rectangle()
                LinearGradient(colors: [.black, .clear], startPoint: .top, endPoint: .bottom)
                    .frame(height: RX.Space.xl)
            }
            .ignoresSafeArea(.container, edges: .top)
        }
        .accessibilityIdentifier("rx.settings.categories")
        .sheet(isPresented: $showsFeatureRequest) { FeatureRequestSheet() }
    }

    /// The plan: free opens the Cleon Pro paywall; a plan opens the App Store's subscriptions page
    /// (the plan page itself is not pushed from this column).
    @ViewBuilder private var planRow: some View {
        let plan = model.planSummary
        if plan.tier == .free {
            row(plan.title, selected: false, id: "settings.plan") {
                model.paywall = PaywallRequest(feature: nil)
            } glyph: {
                symbol(Self.planSymbol)
            }
        } else if plan.managedByStore {
            ManageSubscriptionButton {
                planRowLabel(plan.title)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("settings.plan")
        } else {
            planRowLabel(plan.title)
                .accessibilityIdentifier("settings.plan")
        }
    }

    private static let planSymbol = "creditcard.fill"

    private func planRowLabel(_ title: Text) -> some View {
        HStack(spacing: RX.Space.m) {
            symbol(Self.planSymbol)
                .frame(width: RX.Metrics.macRowGlyph, height: RX.Metrics.macRowGlyph)
                .accessibilityHidden(true)
            title.dbText(maxLines: 2)
            Spacer(minLength: 0)
        }
        .rxFont(.callout)
        .foregroundStyle(RX.Palette.textPrimary.color)
        .padding(.horizontal, RX.Space.s)
        .padding(.vertical, RX.Space.s)
        .contentShape(Rectangle())
    }

    @ViewBuilder private func group(_ pages: [SettingsPage]) -> some View {
        separator
        ForEach(pages) { page in
            pageRow(page)
        }
    }

    private var separator: some View {
        Rectangle()
            .fill(RX.Palette.separator.color)
            .frame(height: 1)
            .padding(.horizontal, RX.Space.s)
            .padding(.vertical, RX.Space.s)
            .accessibilityHidden(true)
    }

    private func pageRow(_ page: SettingsPage) -> some View {
        row(Text(page.title), selected: selection == .page(page), id: "settings.\(page.rawValue)",
            value: count(of: page)) {
            selection = .page(page)
        } glyph: {
            symbol(page.symbol)
        }
    }

    /// The count a row shows on its trailing edge, as the iPhone's rows do.
    private func count(of page: SettingsPage) -> Int? {
        switch page {
        case .vaults: model.session.vaults.count
        case .devices: model.session.devices.isEmpty ? nil : model.session.devices.count
        default: nil
        }
    }

    private func symbol(_ name: String) -> some View {
        Image(systemName: name)
            .font(RX.Glyph.font(RX.Glyph.macRow, weight: .semibold))
    }

    private func row<Glyph: View>(
        _ title: Text, selected: Bool, id: String, value: Int? = nil, action: @escaping () -> Void,
        @ViewBuilder glyph: () -> Glyph
    ) -> some View {
        Button(action: action) {
            HStack(spacing: RX.Space.m) {
                glyph()
                    .frame(width: RX.Metrics.macRowGlyph, height: RX.Metrics.macRowGlyph)
                    .accessibilityHidden(true)
                // Two lines at the larger text sizes and in the longer languages, never cut.
                title
                    .dbText(maxLines: 2)
                Spacer(minLength: 0)
                if let value {
                    Text(value, format: .number)
                        .rxFont(.callout)
                        .monospacedDigit()
                        .foregroundStyle(RX.Palette.textSecondary.color)
                }
            }
            .rxFont(selected ? .calloutMedium : .callout)
            .foregroundStyle(selected ? RX.Palette.accentText.color : RX.Palette.textPrimary.color)
            .padding(.horizontal, RX.Space.s)
            .frame(minHeight: RX.Metrics.macRowHeight)
            .background {
                if selected {
                    MacGlass.row.fill(RX.Palette.accentSoft.color)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
        // The Mac does not expose the trait of a plain button.
        .accessibilityValue(selected ? Text("settings.selected.a11y") : Text(verbatim: ""))
        .accessibilityIdentifier(id)
    }
}

/// The `Settings` window while the RX look is on: Réglages live in the main window, so the window
/// (opened by the app menu's Réglages… or ⌘,) hands over to that page and closes at once.
struct RXSettingsWindowRedirect: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Color.clear
            .frame(width: 1, height: 1)
            .background(WindowCloser())
            .onAppear { model.openSettingsInWindow(bringWindow: true) }
    }

    private struct WindowCloser: NSViewRepresentable {
        func makeNSView(context: Context) -> NSView {
            let view = NSView()
            DispatchQueue.main.async { view.window?.close() }
            return view
        }

        func updateNSView(_ nsView: NSView, context: Context) {
            DispatchQueue.main.async { nsView.window?.close() }
        }
    }
}

// MARK: - The forms of Réglages as RX cards

/// The settings forms inside the Réglages page of the main window (RX look, Mac). Every page keeps
/// its `Form` (settings, sheets and identifiers stay); this style draws it: a scroll view on the
/// page colour, the readable width centred, each section a card (card token, tile radius, 1 pt
/// separators inset by the row padding) with its header above it (Headline) and its footer under
/// it (Footnote, secondary). Rows are Callout, 44 pt at least; switches, values and pickers sit on
/// the trailing edge; buttons are soft field-coloured pills.
struct RXMacFormStyle: FormStyle {
    private typealias RX = Theme.RX

    func makeBody(configuration: Configuration) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: RX.Space.xl) {
                Group(sections: configuration.content) { sections in
                    ForEach(sections) { section in
                        RXMacFormSection(section: section)
                    }
                }
            }
            .frame(maxWidth: RXMacSettingsPopup.readableWidth, alignment: .leading)
            .padding(.horizontal, RX.Space.xl)
            .padding(.top, RX.Space.m)
            .padding(.bottom, RX.Space.xxl)
            .frame(maxWidth: .infinity)
        }
        // A sheet that uses a settings form sizes to this (a page gets the pane's size).
        .frame(minWidth: 380, idealWidth: 600, minHeight: 260, idealHeight: 560)
        .background(RXMacSettingsPopup.surface)
        .rxFont(.callout)
        .foregroundStyle(RX.Palette.textPrimary.color)
        .tint(Theme.controlTint)
        .toggleStyle(RXMacSwitchStyle())
        .labeledContentStyle(RXMacLabeledContentStyle())
        .buttonStyle(RXMacPillButtonStyle())
        .pickerStyle(.menu)
    }
}

private struct RXMacFormSection: View {
    let section: SectionConfiguration

    private typealias RX = Theme.RX

    var body: some View {
        VStack(alignment: .leading, spacing: RX.Space.s) {
            if !section.header.isEmpty {
                section.header
                    .rxFont(.headline)
                    .foregroundStyle(RX.Palette.textPrimary.color)
                    .textCase(nil)
                    .accessibilityAddTraits(.isHeader)
            }
            if !section.content.isEmpty {
                let firstID = section.content.first?.id
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(section.content) { row in
                        if row.id != firstID {
                            Rectangle()
                                .fill(RX.Palette.separator.color)
                                .frame(height: 1)
                                .padding(.horizontal, RX.Space.l)
                                .accessibilityHidden(true)
                        }
                        row
                            .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
                            .padding(.horizontal, RX.Space.l)
                            .padding(.vertical, RX.Space.s)
                            .frame(minHeight: 44)
                    }
                }
                .padding(.vertical, RX.Space.xxs)
                .background(RX.Palette.cardBackground.color, in: MacGlass.card)
            }
            if !section.footer.isEmpty {
                section.footer
                    .rxFont(.footnote)
                    .foregroundStyle(RX.Palette.textSecondary.color)
                    .textCase(nil)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// A switch on the trailing edge, the label taking the rest. The switch itself carries the name, so
/// the label beside it is not read a second time.
private struct RXMacSwitchStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Theme.RX.Space.m) {
            configuration.label
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityHidden(true)
            Toggle(isOn: configuration.$isOn) { configuration.label }
                .toggleStyle(.switch)
                .labelsHidden()
                .controlSize(.small)
        }
    }
}

/// A label on the leading edge, its value (secondary) or control on the trailing edge. A menu there
/// takes the ink back with `settingsMenu()`.
private struct RXMacLabeledContentStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Theme.RX.Space.m) {
            configuration.label
                .frame(maxWidth: .infinity, alignment: .leading)
            configuration.content
                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                .multilineTextAlignment(.trailing)
        }
    }
}

/// A button of a settings card: a soft pill in the field token, Callout medium, in the primary
/// text colour (the negative token for a destructive one), a little darker while pressed.
struct RXMacPillButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    private typealias RX = Theme.RX

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .rxFont(.calloutMedium)
            .foregroundStyle(configuration.role == .destructive ? RX.Palette.negative.color : RX.Palette.textPrimary.color)
            .labelStyle(RXMacPillLabelStyle())
            .padding(.horizontal, RX.Space.m)
            .frame(minHeight: 30)
            .background(RX.Palette.field.color.opacity(configuration.isPressed ? 0.6 : 1), in: MacGlass.row)
            .contentShape(MacGlass.row)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// The glyph and title of a pill, 6 pt apart.
private struct RXMacPillLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 6) {
            configuration.icon
                .font(Theme.RX.Glyph.font(Theme.RX.Glyph.macSmall, weight: .semibold))
                .accessibilityHidden(true)
            configuration.title
        }
    }
}
#endif
