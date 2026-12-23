import DesignKit
import SwiftUI
import VaultKit
import os

/// How long Réglages takes to show after the tap that asks for it (Debug builds log it under the
/// `settings` category, so a slow opening can be measured on a large vault).
@MainActor
enum SettingsTiming {
    static let log = Logger(subsystem: "me.somalabs.onepass", category: "settings")
    private static var requestedAt: ContinuousClock.Instant?

    /// The tap on "Réglages".
    static func requested(_ step: String) {
        #if DEBUG
        requestedAt = .now
        log.notice("settings: requested (\(step, privacy: .public))")
        #endif
    }

    /// A step after the tap: logs the time since it.
    static func mark(_ step: String) {
        #if DEBUG
        guard let requestedAt else { return }
        let ms = Int((ContinuousClock.now - requestedAt) / .milliseconds(1))
        log.notice("settings: \(step, privacy: .public) after \(ms, privacy: .public) ms")
        #endif
    }
}

/// The pages of the settings (spec 6.1, plus Remplissage automatique from milestone 3, Appareils
/// from milestone 2b, Travel Mode and, on the Mac, Développeur from milestone 7): a grouped list on
/// iPhone and iPad, tabs in the Mac `Settings` window.
enum SettingsPage: String, CaseIterable, Identifiable {
    case general, security, autofill, sync, accounts, vaults, contacts, family, organisation, devices, travel, crypto,
        developer, about
    #if DEBUG
    case iconCheck
    #endif

    var id: String { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .general: "Général"
        case .security: "Sécurité"
        case .autofill: "term.autofill"
        case .sync: "settings.sync.title"
        case .accounts: "accounts.title"
        case .vaults: "Coffres"
        case .contacts: "settings.contacts.title"
        case .family: "settings.family.title"
        case .organisation: "org.title"
        case .devices: "Appareils"
        case .travel: "Travel Mode"
        case .crypto: "crypto.title"
        case .developer: "Développeur"
        case .about: "À propos"
        #if DEBUG
        case .iconCheck: "Icônes à vérifier"
        #endif
        }
    }

    var symbol: String {
        switch self {
        case .general: "gearshape.fill"
        case .security: "lock.shield.fill"
        case .autofill: "key.viewfinder"
        case .sync: "arrow.triangle.2.circlepath.icloud"
        case .accounts: "person.2.fill"
        case .vaults: "lock.rectangle.stack.fill"
        case .contacts: "person.crop.circle.badge.checkmark"
        case .family: "figure.2.and.child.holdinghands"
        case .organisation: "building.2.fill"
        case .devices: "laptopcomputer.and.iphone"
        case .travel: "airplane"
        case .crypto: "bitcoinsign.circle"
        case .developer: "chevron.left.forwardslash.chevron.right"
        case .about: "info.circle"
        #if DEBUG
        case .iconCheck: "photo.badge.checkmark"
        #endif
        }
    }

    /// The page's icon in Assets (Settings/settings-<page>), in the glass style of the categories.
    var artwork: String? {
        #if DEBUG
        if self == .iconCheck { return nil }
        #endif
        return "settings-\(rawValue)"
    }

    /// The page's content, without its own navigation container.
    @MainActor @ViewBuilder var content: some View {
        switch self {
        case .general: GeneralSettings()
        case .security: SecuritySettings()
        case .autofill: AutoFillSettings()
        case .sync: SyncSettings()
        case .accounts: AccountsSettings()
        case .vaults: VaultsSettings()
        case .contacts: ContactsView()
        case .family: FamilyView()
        case .organisation: OrganisationSettings()
        case .devices: DevicesSettings()
        case .travel: TravelSettings()
        case .crypto: CryptoSettingsView()
        case .developer:
            #if os(macOS)
            DeveloperSettingsPage()
            #else
            EmptyView()
            #endif
        case .about: AboutSettings()
        #if DEBUG
        case .iconCheck: IconCheckSettings()
        #endif
        }
    }
}

/// Where Réglages pushes, by value, through the stack's path: a page of `SettingsPage`, or a page
/// outside that list (the plan page; on iPhone Profil, Apple Watch, Agents, Personnaliser
/// l'accueil and the profile QR code). Each stack draws them with one
/// `navigationDestination(for:)`, so the path holds every pushed page and the demo launch
/// arguments open a page by setting the path.
enum SettingsRoute: Hashable {
    case page(SettingsPage)
    /// RX: the page of the Plus card.
    case plan
    #if os(iOS)
    case profile, homeCards, watch, agents
    /// RX: the profile QR code, pushed in Réglages (the Mac shows it in a sheet).
    case profileQR
    #endif
}

#if os(iOS) || os(visionOS)
/// iPhone, iPad and Vision Pro: Réglages, a sheet opened from the account panel. The account on
/// top (it opens Profil), then the pages in grouped cards, each with its drawn icon as in the
/// Mac sidebar, on the app's page color.
struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var path: [SettingsRoute] = SettingsView.initialPath
    /// RX (iPhone): the zoom from a row of Réglages into its page.
    @Namespace private var settingsZoom
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    @State private var showsFeatureRequest = false

    /// Screenshots (Debug): `-OnePassDemoSettingsPage <page>` opens that page; in the RX look,
    /// `-OnePassDemoRXSettings plan|profileQR|agents` opens the plan page, the profile QR code or
    /// Agents (the iPhone's developer page).
    private static var initialPath: [SettingsRoute] {
        var path: [SettingsRoute] = []
        #if DEBUG
        let defaults = UserDefaults.standard
        if let name = defaults.string(forKey: "OnePassDemoSettingsPage"), let page = SettingsPage(rawValue: name) {
            path = [.page(page)]
        }
        #if os(iOS)
        let rx = AppModel.browseDefaults.object(forKey: RXDesign.storageKey) as? Bool ?? RXDesign.launchDefault
        switch rx ? defaults.string(forKey: "OnePassDemoRXSettings") : nil {
        case "plan": path.append(.plan)
        case "profileQR": path.append(.profileQR)
        case "agents": path.append(.agents)
        default: break
        }
        #endif
        #endif
        return path
    }

    var body: some View {
        NavigationStack(path: $path) {
            root
                // The one destination of the stack: every row and card pushes by value.
                .navigationDestination(for: SettingsRoute.self) { route in
                    destination(route)
                        #if os(iOS)
                        // The pushed page needs the namespace too, or its zoom has no source.
                        .environment(\.itemZoomNamespace, rxDesign ? settingsZoom : nil)
                        #endif
                }
                #if os(iOS)
                // RX: rows and the plan card zoom into the page they open; the classic list has no
                // namespace, so its pages push as usual.
                .environment(\.itemZoomNamespace, rxDesign ? settingsZoom : nil)
                #endif
        }
        #if os(iOS)
        // RX: Réglages are a full screen cover, which has no drag to dismiss; every frosted page
        // closes them when pulled down past its top (RXPullDownToDismiss).
        .environment(\.rxPullDownDismiss, rxDesign ? { dismiss() } : nil)
        #endif
        // Not a tap gesture on the stack or the pages: on iOS 27 it swallows the taps of the
        // navigation rows and pickers below it. Opening or leaving a page counts as activity.
        .onChange(of: path) { model.session.noteActivity() }
        // Réglages is a sheet: the paywall must present from here, not from under it.
        .paywallHost()
        .onAppear {
            SettingsTiming.mark("shown")
            // A page asked by another screen (Profil > Synchronisation, Sécurité): opened on top.
            if let request = model.settingsPageRequest {
                model.settingsPageRequest = nil
                path = [.page(request)]
            }
        }
    }

    /// The classic grouped list (the RX look off).
    private var classicList: some View {
        List {
            Section {
                NavigationLink {
                    ProfileSettings()
                } label: {
                    SettingsAccountHeader()
                }
                .accessibilityIdentifier("settings.account")
            }
            if RXPlus.offered {
                Section { planRows }
            }
            Section {
                row(.general)
                row(.security)
                row(.autofill)
                row(.sync)
            }
            Section {
                row(.accounts)
                row(.vaults)
                row(.contacts)
                row(.family)
                row(.organisation)
                row(.devices)
                row(.travel)
                row(.crypto)
                #if os(iOS)
                watchRow
                agentsRow
                #endif
            }
            Section {
                row(.about)
                featureRequestRow
                #if DEBUG
                row(.iconCheck)
                #endif
            }
        }
        .settingsPage("Réglages")
        .toolbar { doneItem }
        .sheet(isPresented: $showsFeatureRequest) { FeatureRequestSheet() }
    }

    /// The plan of the classic list: free offers Cleon Pro, a plan names itself and, when the store
    /// holds it, offers to manage it.
    @ViewBuilder private var planRows: some View {
        let plan = model.planSummary
        if plan.tier == .free {
            Button {
                model.paywall = PaywallRequest(feature: nil)
            } label: {
                SettingsRowLabel(title: plan.title, artwork: "settings-plan")
                    .foregroundStyle(.primary)
            }
            .accessibilityIdentifier("settings.plan")
        } else {
            SettingsRowLabel(title: plan.title, artwork: "settings-plan")
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("settings.plan")
            if plan.managedByStore {
                ManageSubscriptionButton {
                    SettingsRowLabel(title: Text("pro.settings.manage"), artwork: "category-creditCard")
                        .foregroundStyle(.primary)
                }
                .accessibilityIdentifier("settings.plan.manage")
            }
        }
    }

    /// "Suggérer une idée": a sheet over Réglages, the row drawn like the others.
    private var featureRequestRow: some View {
        Button {
            showsFeatureRequest = true
        } label: {
            SettingsRowLabel(title: Text("featureRequest.title", tableName: FeatureRequestSheet.table),
                             artwork: "settings-featureRequest")
                .foregroundStyle(.primary)
        }
        .accessibilityIdentifier("settings.featureRequest")
    }

    /// The root: the RX Réglages while the look is on (iPhone), else the classic list.
    @ViewBuilder private var root: some View {
        #if os(iOS)
        if rxDesign {
            RXSettingsHome()
        } else {
            classicList
        }
        #else
        classicList
        #endif
    }

    /// The page of a route. "OK" on every page of `SettingsPage`: opened straight on one, it still
    /// closes the sheet. In the RX look each page zooms out of the row or card that opened it
    /// (nothing without the namespace, so the classic list pushes as usual).
    @ViewBuilder private func destination(_ route: SettingsRoute) -> some View {
        switch route {
        case .page(let page):
            #if os(iOS)
            page.content
                .toolbar { doneItem }
                .zoomDestination(page)
            #else
            page.content
                .toolbar { doneItem }
            #endif
        case .plan:
            #if os(iOS)
            RXPlanPage()
                .toolbar { doneItem }
                .zoomDestination(RXSettingsHome.planZoomID)
            #else
            RXPlanPage()
            #endif
        #if os(iOS)
        // Every list page of Réglages closes from its trailing corner, as the `.page` ones do.
        case .profile:
            ProfileSettings()
                .toolbar { doneItem }
                .zoomDestination("settings.account")
        case .homeCards:
            RXHomeCardsSettings()
                .toolbar { doneItem }
                .zoomDestination("rx.settings.homeCards")
        case .watch:
            WatchSettings()
                .toolbar { doneItem }
                .zoomDestination("settings.watch")
        case .agents:
            AgentsSettings()
                .toolbar { doneItem }
                .zoomDestination("settings.agents")
        case .profileQR:
            RXProfileQRPage()
                .toolbar { doneItem }
                .zoomDestination(RXSettingsHome.profileQRZoomID)
        #endif
        }
    }

    /// The system close button of the sheet, on the root and on every page (the same role and
    /// identifier as the RX root's).
    private var doneItem: some ToolbarContent {
        ToolbarItem(placement: .topBarTrailing) {
            // Monochrome in the frosted Réglages, as on the root.
            Button(role: .close) { dismiss() }
                .tint(rxDesign ? Theme.RX.Palette.textPrimary.color : nil)
                .accessibilityIdentifier("settings.done")
        }
    }

    #if os(iOS)
    /// "Apple Watch": iOS only, so not a `SettingsPage` (the Mac window iterates over those).
    /// An iPad has no pairing and the page says so.
    private var watchRow: some View {
        NavigationLink {
            WatchSettings()
        } label: {
            SettingsRowLabel(title: Text("Apple Watch"), artwork: "settings-watch")
        }
        .accessibilityIdentifier("settings.watch")
    }

    /// "Agents": the requests of the Mac's agents answered on this iPhone (agent-ready spec 7).
    /// iOS only, like the watch.
    private var agentsRow: some View {
        NavigationLink {
            AgentsSettings()
        } label: {
            SettingsRowLabel(title: Text("Agents"), artwork: "settings-agents")
        }
        .accessibilityIdentifier("settings.agents")
    }
    #endif

    private func row(_ page: SettingsPage) -> some View {
        NavigationLink(value: SettingsRoute.page(page)) {
            SettingsRowLabel(title: Text(page.title), artwork: page.artwork)
        }
        .accessibilityIdentifier("settings.\(page.rawValue)")
    }
}

/// The account at the top of Réglages: the photo or initials, the name, and "Appareil partagé" when
/// it is one.
private struct SettingsAccountHeader: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let _ = model.settingsRevision
        HStack(spacing: Theme.Space.l) {
            AccountAvatar(initials: model.initials, photo: model.profileImage, size: 56)
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(model.settings.displayName.isEmpty ? String(localized: "app.myAccount") : model.settings.displayName)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if model.settings.deviceMode == .shared {
                    Text("Appareil partagé")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, Theme.Space.s)
        .accessibilityElement(children: .combine)
    }
}

/// A settings row: the page's drawn icon and its name.
private struct SettingsRowLabel: View {
    let title: Text
    /// Nil on the debug page only.
    let artwork: String?

    var body: some View {
        Label {
            title
        } icon: {
            if let artwork {
                Image(artwork)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 29, height: 29)
                    .accessibilityHidden(true)
            }
        }
    }
}
#endif

extension View {
    /// Every settings page, iPhone, iPad and Mac: grouped cards and the page's title. iPhone and
    /// iPad: an inline title over the app's page color, content fading under the bar with the
    /// shared header fade.
    func settingsPage(_ title: LocalizedStringKey) -> some View {
        modifier(SettingsFormStyle())
            .navigationTitle(title)
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            #if os(iOS)
            .scrollContentBackground(.hidden)
            .modifier(ClassicSettingsBackground())
            // Buttons and values in the accent keep 4.5:1 on the dark cards too.
            .tint(Theme.readableAccent)
            .headerFade()
            #endif
    }

    /// A menu at the end of a row: the row says its name, the menu its value. In ink, as a value in
    /// secondary is too pale on the menu's own grey.
    func settingsMenu() -> some View {
        labelsHidden()
            .fixedSize()
            #if os(macOS)
            .foregroundStyle(Theme.RX.Palette.textPrimary.color)
            #endif
    }

    /// The red of a destructive row: the system's is 3.6:1 on a light card. Right after the button,
    /// before `disabled`, which fades it.
    func destructiveInk() -> some View {
        modifier(DestructiveInk())
    }
}

private struct DestructiveInk: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        content.foregroundStyle(
            isEnabled ? Theme.RX.Palette.negative.color : Theme.RX.Palette.textTertiary.color)
    }
}

/// The grouped form everywhere, except inside the Réglages page of the Mac main window (RX look),
/// where the form draws as RX cards (`RXMacFormStyle`).
private struct SettingsFormStyle: ViewModifier {
    #if os(macOS)
    @Environment(\.rxMacSettingsPage) private var inRXPage
    @Environment(\.rxMacSettingsDepth) private var depth
    @Environment(\.dismiss) private var dismiss
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    /// Pushed over another settings form of the popup: a back button above the cards.
    @State private var pushed = false
    #endif

    func body(content: Content) -> some View {
        #if os(macOS)
        if inRXPage, rxDesign {
            content
                .formStyle(RXMacFormStyle())
                .environment(\.rxSettings, true)
                .safeAreaInset(edge: .top, spacing: 0) {
                    if pushed { RXMacSettingsBackBar { dismiss() } }
                }
                .onAppear {
                    guard let depth else { return }
                    pushed = depth.current > 0
                    depth.appeared()
                }
                .onDisappear { depth?.disappeared() }
        } else {
            content.formStyle(.grouped)
        }
        #else
        content.formStyle(.grouped)
        #endif
    }
}

#if os(iOS)
/// The background of a settings page: the page colour, or in the RX look the screen under
/// Réglages blurred (RXFrostedBackdrop), with no colour from the navigation stack.
private struct ClassicSettingsBackground: ViewModifier {
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault

    func body(content: Content) -> some View {
        if rxDesign {
            content
                .modifier(RXPullDownToDismiss())
                .background(RXFrostedBackdrop().ignoresSafeArea())
                .containerBackground(Color.clear, for: .navigation)
        } else {
            content.background(Theme.page.ignoresSafeArea())
        }
    }
}
#endif

#if os(macOS)
/// The Mac `Settings` window (⌘,): pages in a sidebar of drawn icons, the page on the right.
/// Nothing is shown while the vault is locked.
struct MacSettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var page: SettingsPage? = .general
    @AppStorage(RXDesign.storageKey, store: AppModel.browseDefaults) private var rxDesign = RXDesign.launchDefault
    @State private var showsFeatureRequest = false

    var body: some View {
        Group {
            if model.session.state == .unlocked, rxDesign {
                // The RX look opens Réglages in the main window: this window hands over and closes.
                RXSettingsWindowRedirect()
            } else if model.session.state == .unlocked {
                NavigationSplitView {
                    List(selection: $page) {
                        if RXPlus.offered {
                            Section { planRows }
                        }
                        Section {
                            ForEach([SettingsPage.general, .security, .autofill, .sync], id: \.self) { row($0) }
                        }
                        Section {
                            row(.accounts)
                            row(.vaults)
                            row(.contacts)
                            row(.family)
                            row(.organisation)
                            row(.devices)
                            row(.travel)
                            row(.crypto)
                            row(.developer)
                        }
                        Section {
                            row(.about)
                            #if DEBUG
                            row(.iconCheck)
                            #endif
                            featureRequestRow
                        }
                    }
                    .listStyle(.sidebar)
                    .navigationSplitViewColumnWidth(min: 250, ideal: 260, max: 300)
                    .toolbar(removing: .sidebarToggle)
                } detail: {
                    // A stack per page, so pushed pages ("Coffres visibles") work.
                    NavigationStack {
                        (page ?? .general).content
                    }
                    .id(page)
                }
                .navigationTitle(page.map { Text($0.title) } ?? Text("Réglages"))
            } else {
                ContentUnavailableView(
                    "Réglages verrouillés", systemImage: "lock",
                    description: Text("settings.unlockOnepassToOpen"))
            }
        }
        .frame(minWidth: 760, idealWidth: 820, minHeight: 540, idealHeight: 600)
        .onAppear(perform: takeRequest)
        .onChange(of: model.settingsPageRequest) { takeRequest() }
        .simultaneousGesture(TapGesture().onEnded { model.session.noteActivity() })
        .sheet(isPresented: $showsFeatureRequest) { FeatureRequestSheet() }
        // The Réglages window is its own scene: the paywall opens here, not in a window behind.
        .paywallHost()
    }

    /// The plan, in the sidebar's look: free offers Cleon Pro, a plan names itself and, when the
    /// store holds it, offers to manage it (the App Store's subscriptions page).
    @ViewBuilder private var planRows: some View {
        let plan = model.planSummary
        if plan.tier == .free {
            Button {
                model.paywall = PaywallRequest(feature: nil)
            } label: {
                rowLabel(plan.title, artwork: "settings-plan")
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("settings.plan")
        } else {
            rowLabel(plan.title, artwork: "settings-plan")
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("settings.plan")
            if plan.managedByStore {
                ManageSubscriptionButton { rowLabel(Text("pro.settings.manage"), artwork: "category-creditCard") }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("settings.plan.manage")
            }
        }
    }

    /// A drawn icon and a name; no icon on the debug page only.
    private func rowLabel(_ title: Text, artwork: String?) -> some View {
        Label {
            title
        } icon: {
            if let artwork {
                Image(artwork)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 26, height: 26)
                    .accessibilityHidden(true)
            }
        }
        .padding(.vertical, Theme.Space.xs)
        .contentShape(Rectangle())
    }

    /// "Suggérer une idée": opens its sheet, nothing selected (the sidebar rows' look).
    private var featureRequestRow: some View {
        Button {
            showsFeatureRequest = true
        } label: {
            rowLabel(Text("featureRequest.title", tableName: FeatureRequestSheet.table), artwork: "settings-featureRequest")
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("settings.featureRequest")
    }

    /// A page asked by another screen (Développeur page cards).
    private func takeRequest() {
        guard let request = model.settingsPageRequest else { return }
        // The RX page takes the request itself.
        guard !rxDesign else { return }
        page = request
        model.settingsPageRequest = nil
    }

    private func row(_ page: SettingsPage) -> some View {
        rowLabel(Text(page.title), artwork: page.artwork)
            .tag(page)
            .accessibilityIdentifier("settings.\(page.rawValue)")
    }
}
#endif
