import DesignKit
import SwiftUI

#if os(iOS)
/// Account button of the iPhone navigation bars: the account's photo or initials in a 36 pt circle,
/// alone, as the account button of the App Store, Music or Photos (no chevron, owner polish
/// 2026-12-02). It opens the account panel.
///
/// In the iPhone tabs the panel is a glass panel of their own (`AccountPanelHost`), dropping from
/// this button: a popover always drew its arrow and clipped the panel's corner, and its dimming
/// took the system's slow fade to go. Elsewhere (no host) it stays a popover.
struct AccountMenu: View {
    @Environment(AppModel.self) private var model
    @Environment(\.pushPhoneRoute) private var push
    @Environment(\.accountPanelPresenter) private var presenter
    @State private var isOpen = false
    /// Where the button is on screen: the hosted panel drops from it.
    @State private var frame: CGRect = .zero
    /// Popover only: what the panel asked for, run once the popover is gone, so a sheet never
    /// fights it. "Gone" is the panel's `onDisappear`, at the end of the popover's dismissal: run
    /// as soon as `isOpen` turns false, a sheet of the root (Réglages, Ajouter un compte) was
    /// refused by UIKit ("already presenting" the popover) and only showed up at a later redraw, up
    /// to a minute on device. The hosted panel keeps the same rule: it runs the action once its
    /// own fade has ended.
    @State private var pending: AccountPanelAction?

    /// The button's height (the tap target), so a page can keep its room when it is pinned.
    static let height: CGFloat = 44
    /// The picture inside the tap target.
    static let avatar: CGFloat = 36

    var body: some View {
        Button(action: open) {
            AccountBadgeAvatar(
                initials: model.initials, photo: model.profileImage, color: AccountPanel.tint(model),
                badge: model.accountBadge, size: Self.avatar, circle: true)
            .frame(minWidth: Self.height, minHeight: Self.height)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("browse.accountMenu"))
        .accessibilityIdentifier("account.menu")
        .onGeometryChange(for: CGRect.self) { $0.frame(in: .global) } action: { frame = $0 }
        // Anchored at the button's trailing edge, not its middle: the arrow then clears the
        // panel's corner, so the top-left corner keeps the same radius as the other three.
        .popover(isPresented: $isOpen, attachmentAnchor: .point(.trailing), arrowEdge: .top) {
            AccountPanel { action in
                if case .settings = action { SettingsTiming.requested("account panel") }
                pending = action
                // Closed without its fade: the panel's action (a sheet, mostly) follows at once.
                var instant = Transaction()
                instant.disablesAnimations = true
                withTransaction(instant) { isOpen = false }
            }
            .presentationCompactAdaptation(.popover)
            .onDisappear(perform: runPending)
        }
        .onChange(of: isOpen) { _, open in
            model.accountPanelsOpen = max(0, model.accountPanelsOpen + (open ? 1 : -1))
        }
        .onDisappear {
            if isOpen { model.accountPanelsOpen = max(0, model.accountPanelsOpen - 1) }
        }
        #if DEBUG
        // Screenshots: `-OnePassDemoAccountPanel YES` opens the panel once the screen is there.
        .task {
            guard UserDefaults.standard.bool(forKey: "OnePassDemoAccountPanel") else { return }
            try? await Task.sleep(for: .milliseconds(600))
            open()
        }
        #endif
    }

    private func open() {
        if let presenter {
            presenter.open(from: frame) { run($0) }
        } else {
            isOpen = true
        }
    }

    private func runPending() {
        guard let action = pending else { return }
        pending = nil
        run(action)
    }

    private func run(_ action: AccountPanelAction) {
        switch action {
        case .settings:
            SettingsTiming.mark("account panel closed")
            model.showSettings = true
        case .profile: push(.profile)
        case .scanCode: model.showOtpScanner = true
        case .setUpDevice: model.showDeviceSetup = true
        case .lock: model.perform(.lock)
        case .account(let action): model.runAccountAction(action)
        }
    }
}

extension EnvironmentValues {
    /// Shows the account panel over the iPhone tabs (`AccountPanelHost`). Nil outside them: the
    /// account button then opens a popover.
    @Entry var accountPanelPresenter: AccountPanelPresenter?
}

/// The open account panel of the iPhone tabs: which button it drops from, and what to run once it
/// is gone.
@MainActor @Observable
final class AccountPanelPresenter {
    fileprivate struct Request {
        /// The account button, in global coordinates.
        var anchor: CGRect
        var then: @MainActor (AccountPanelAction) -> Void
    }

    fileprivate var request: Request?
    fileprivate var shown = false
    /// Set by the host from the environment.
    fileprivate var reduceMotion = false

    /// The way out: quick, so a tap outside gives the screen back at once (the popover's dimming
    /// took about half a second), and a sheet chosen in the panel follows without a wait.
    fileprivate static let closeDuration: TimeInterval = 0.15

    func open(from anchor: CGRect, then: @escaping @MainActor (AccountPanelAction) -> Void) {
        request = Request(anchor: anchor, then: then)
        withAnimation(Motion.control(reduceMotion: reduceMotion)) {
            shown = true
        }
    }

    /// Closes the panel, then runs `action` once it is gone (a sheet never presents over it).
    fileprivate func close(running action: AccountPanelAction? = nil) {
        guard shown else { return }
        if case .settings = action { SettingsTiming.requested("account panel") }
        let then = request?.then
        withAnimation(.easeOut(duration: Self.closeDuration)) {
            shown = false
        } completion: { [weak self] in
            // Opened again during the fade: that request stays.
            if let self, !self.shown { self.request = nil }
            if let action { then?(action) }
        }
    }
}

/// The account panel of the iPhone tabs, over the whole screen (tab bar included): a light dim
/// that closes it on a tap, and the glass panel dropping from the account button, growing out of
/// the avatar. Applied once, on the tab view.
struct AccountPanelHost: ViewModifier {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var presenter = AccountPanelPresenter()
    /// The panel's natural height.
    @State private var panelHeight: CGFloat = 0

    /// Light enough that the page stays readable behind (the popover era's 0.4 read as a blackout).
    private static let dim = 0.18
    /// Between the button's bottom and the panel, and the panel and the screen's edges.
    private static let gap = Theme.Space.xs
    private static let margin = Theme.Space.s

    func body(content: Content) -> some View {
        content
            .environment(\.accountPanelPresenter, presenter)
            .overlay {
                GeometryReader { proxy in
                    layer(in: proxy)
                }
                .ignoresSafeArea()
            }
            .onChange(of: reduceMotion, initial: true) { _, reduce in presenter.reduceMotion = reduce }
            .onChange(of: presenter.shown) { _, shown in
                model.accountPanelsOpen = max(0, model.accountPanelsOpen + (shown ? 1 : -1))
            }
    }

    @ViewBuilder private func layer(in proxy: GeometryProxy) -> some View {
        ZStack(alignment: .topLeading) {
            if presenter.shown, let request = presenter.request {
                Color.black.opacity(Self.dim)
                    .contentShape(.rect)
                    .onTapGesture { presenter.close() }
                    .accessibilityHidden(true)
                    .transition(.opacity)
                panel(request, in: proxy)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func panel(_ request: AccountPanelPresenter.Request, in proxy: GeometryProxy) -> some View {
        let origin = proxy.frame(in: .global).origin
        let anchor = request.anchor.offsetBy(dx: -origin.x, dy: -origin.y)
        let width = AccountPanel.width
        // Its leading edge on the avatar's, kept inside the window's safe area. On the iPhone Duo
        // cover the time, Wi-Fi and battery sit in a column under the corner camera, outside the
        // safe area (right inset 84 pt) but level with the navigation bar: kept to the screen's
        // edge, the panel dropped onto them. The overlay ignores the safe area, so its own insets
        // read zero; the window's are the real ones.
        let safe = Self.windowSafeInsets
        let lo = safe.leading + Self.margin
        let hi = proxy.size.width - safe.trailing - width - Self.margin
        let x = min(max(anchor.minX, lo), max(lo, hi))
        let y = anchor.maxY + Self.gap
        // Room down to the home indicator: past it (large text sizes) the panel scrolls.
        let room = max(0, proxy.size.height - y - proxy.safeAreaInsets.bottom - Self.margin * 4)
        // It grows out of the avatar: the scale's anchor is the avatar's centre, on the top edge.
        let grow = UnitPoint(x: min(max((anchor.minX + 16 - x) / width, 0), 1), y: 0)
        return ScrollView {
            AccountPanel { presenter.close(running: $0) }
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { panelHeight = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollIndicators(.hidden)
        // Its own height, as long as it fits: past the room (large text sizes) it scrolls. Before
        // the first measure, the scroll view's ideal height (its content's) stands in.
        .frame(width: width, height: panelHeight > 0 ? min(panelHeight, room) : nil)
        .fixedSize(horizontal: false, vertical: panelHeight == 0)
        .glassEffect(.regular, in: .rect(cornerRadius: AccountPanel.panelRadius, style: .continuous))
        .accessibilityAddTraits(.isModal)
        .accessibilityAction(.escape) { presenter.close() }
        .padding(.leading, x)
        .padding(.top, y)
        .transition(reduceMotion ? .opacity : .scale(scale: 0.4, anchor: grow).combined(with: .opacity))
    }

    /// The key window's safe area insets (zero when there is no window yet).
    private static var windowSafeInsets: EdgeInsets {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
        guard let insets = scene?.keyWindow?.safeAreaInsets else { return EdgeInsets() }
        let rtl = scene?.keyWindow?.effectiveUserInterfaceLayoutDirection == .rightToLeft
        return EdgeInsets(top: insets.top, leading: rtl ? insets.right : insets.left,
                          bottom: insets.bottom, trailing: rtl ? insets.left : insets.right)
    }
}

#endif

/// What a row of the account panel does.
enum AccountPanelAction {
    case settings, scanCode, setUpDevice, lock
    /// Profil: the account row, or its own row with several accounts.
    case profile
    /// The accounts section: switch, add, search all, lock all (multi-account spec 7).
    case account(AccountsPanelAction)
}

/// The account panel: a glass panel under the account button (iPhone, `AccountPanelHost`), the same
/// panel in a popover under the sidebar's account row (Mac). The accounts on this device on top (with
/// several, each switches on tap), then the actions, and Verrouiller apart at the bottom. On the Mac
/// each action shows its shortcut, and Configurer un appareil takes the place of Scanner un code (no
/// camera scanner there). A new vault is in Éléments > Coffres (the sidebar on the Mac), the import
/// in the "Nouvel élément" sheet and Réglages > Général (and the Mac's File menu).
struct AccountPanel: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dynamicTypeSize) private var typeSize
    let perform: (AccountPanelAction) -> Void

    #if os(iOS)
    static let panelRadius: CGFloat = Theme.RX.Radius.sheet
    static let width: CGFloat = 296
    #else
    /// visionOS: the panel keeps the iPhone width (the Mac caps it at the sidebar column instead).
    static let width: CGFloat = 296
    #endif

    /// The initials' disc: ink with one account, the account's own color when it tells several apart.
    static func tint(_ model: AppModel) -> Color {
        model.accounts.hasSeveralAccounts ? model.accountTint : RXInk.disc
    }

    var body: some View {
        let _ = model.settingsRevision
        VStack(alignment: .leading, spacing: 0) {
            accounts
            Divider().padding(.horizontal, Theme.Space.l)
            VStack(spacing: 0) {
                if model.accounts.hasSeveralAccounts {
                    AccountPanelRow(title: "Profil", symbol: "person.crop.circle") {
                        perform(.profile)
                    }
                    .accessibilityIdentifier("account.profile")
                }
                AccountPanelRow(title: "accounts.add", symbol: "person.badge.plus") {
                    perform(.account(.add))
                }
                .accessibilityIdentifier("accounts.add")
                AccountPanelRow(title: "Réglages", symbol: "gearshape",
                    shortcut: "⌘,") {
                    perform(.settings)
                }
                .accessibilityIdentifier("account.settings")
                #if os(macOS)
                AccountPanelRow(title: "Configurer un appareil", symbol: "qrcode") {
                    perform(.setUpDevice)
                }
                .accessibilityIdentifier("account.setUpDevice")
                #elseif os(iOS)
                // Shown whenever the device can scan: the scanner sheet explains a denied camera.
                if SecretKeyScanner.isDeviceSupported {
                    AccountPanelRow(title: "account.panel.scanCode", symbol: "qrcode.viewfinder") {
                        perform(.scanCode)
                    }
                    .accessibilityIdentifier("account.scanOtp")
                }
                #endif
            }
            .padding(.vertical, Theme.Space.xs)
            Divider().padding(.horizontal, Theme.Space.l)
            VStack(spacing: 0) {
                AccountPanelRow(title: "Verrouiller", symbol: "lock",
                    shortcut: "⌘L") {
                    perform(.lock)
                }
                .accessibilityIdentifier("account.lock")
                if model.accounts.unlockedProfiles.count > 1 {
                    AccountPanelRow(title: "accounts.lockAll", symbol: "lock") {
                        perform(.account(.lockAll))
                    }
                    .accessibilityIdentifier("accounts.lockAll")
                }
            }
            .padding(.vertical, Theme.Space.xs)
        }
        #if os(macOS)
        // Never wider than the sidebar column (the panel was cut at its edge when it is narrow).
        .frame(maxWidth: 272)
        #else
        .frame(width: AccountPanel.width)
        #endif
    }

    /// The accounts of this device. One: the signed in account. Several: each
    /// with its color and kind, switching on tap, and the search over all of them when chosen.
    @ViewBuilder private var accounts: some View {
        if model.accounts.hasSeveralAccounts {
            AccountsPanelSection(showsAdd: false, showsLockAll: false) { perform(.account($0)) }
                .padding(.vertical, Theme.Space.xs)
        } else {
            currentAccount
        }
    }

    /// The account: opens the Profil. Only a shared device is said.
    private var currentAccount: some View {
        Button { perform(.profile) } label: {
            currentAccountLabel
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("account.current")
    }

    private var currentAccountLabel: some View {
        HStack(spacing: Theme.Space.m) {
            AccountBadgeAvatar(
                initials: model.initials, photo: model.profileImage, color: Self.tint(model),
                badge: model.accountBadge, size: AccountPanelRow.avatarSize)
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(name)
                    .font(.headline)
                    .lineLimit(typeSize.isAccessibilitySize ? 3 : 1)
                if model.settings.deviceMode == .shared {
                    Text("Appareil partagé")
                        .font(.subheadline)
                        .foregroundStyle(.secondaryInk)
                }
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
        }
        .padding(Theme.Space.l)
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
    }

    private var name: String {
        model.settings.displayName.isEmpty ? String(localized: "app.myAccount") : model.settings.displayName
    }
}

/// One action of the panel: its symbol, its short name, and on the Mac its shortcut on the right.
struct AccountPanelRow: View {
    #if os(macOS)
    // Mac rows are a menu's: shorter, smaller tiles, as the sidebar's density.
    static let tileSize: CGFloat = 24
    static let rowHeight: CGFloat = 38
    static let avatarSize: CGFloat = 38
    #else
    static let tileSize: CGFloat = 30
    static let rowHeight: CGFloat = 50
    static let avatarSize: CGFloat = 44
    #endif
    let title: LocalizedStringKey
    let symbol: String
    /// The menu bar shortcut, shown on the Mac only.
    var shortcut: String?
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: Theme.Space.m) {
                SymbolTile(symbol: symbol, color: RXInk.disc, size: Self.tileSize)
                Text(title)
                    .font(.body)
                    .foregroundStyle(.primary)
                Spacer(minLength: 0)
                #if os(macOS)
                if let shortcut {
                    Text(verbatim: shortcut)
                        .font(.callout)
                        .foregroundStyle(.secondaryInk)
                }
                #endif
            }
            // With the highlight's own inset, the text starts on the account's edge.
            .padding(.horizontal, Theme.Space.m)
            .frame(minHeight: Self.rowHeight)
            .contentShape(.rect)
        }
        .buttonStyle(AccountPanelRowStyle())
    }
}

/// A soft highlight while pressed, as a menu row; on the Mac also under the pointer.
private struct AccountPanelRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        HoverRow(configuration: configuration)
    }

    private struct HoverRow: View {
        let configuration: Configuration
        @State private var hovering = false

        var body: some View {
            configuration.label
                .background(Color.primary.opacity(configuration.isPressed ? 0.12 : hovering ? 0.07 : 0),
                    in: .rect(cornerRadius: Theme.Radius.control, style: .continuous))
                .padding(.horizontal, Theme.Space.xs)
                .onHover { hovering = $0 }
        }
    }
}

#if os(iOS)
/// The toolbar of the Accueil, Éléments and Watchtower roots: the account menu on the leading
/// side; on the trailing side, glass circles: the screen's display options when it has some, then
/// "Nouvel élément".
struct PhoneRootToolbar<Options: View>: ToolbarContent {
    @Environment(AppModel.self) private var model
    private let options: Options?

    init(@ViewBuilder options: () -> Options) {
        self.options = options()
    }

    var body: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            AccountMenu()
        }
        .sharedBackgroundVisibility(.hidden)
        if let options {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    options
                } label: {
                    Label("common.show", systemImage: "ellipsis")
                }
                .tint(.primary)
                .accessibilityIdentifier("root.options")
            }
        }
        ToolbarSpacer(.fixed, placement: .topBarTrailing)
        ToolbarItem(placement: .topBarTrailing) {
            Button("Nouvel élément", systemImage: "plus") { model.showNewItemPicker = true }
                .tint(.primary)
                .accessibilityIdentifier("items.new")
        }
    }
}

extension PhoneRootToolbar where Options == EmptyView {
    /// Watchtower: no display options, only "Nouvel élément".
    init() {
        options = nil
    }
}
#endif
