import DesignKit
import SwiftUI
import UserNotifications
import VaultKit
// The Mac App Store build (ONEPASS_APP_STORE) updates through the store: no Sparkle.
#if os(macOS) && !ONEPASS_APP_STORE
import UpdateKit
#endif

@main
struct OnePassApp: App {
    #if os(iOS) || os(visionOS)
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    #else
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    #endif
    @State private var model = AppModel()
    #if os(macOS) && !ONEPASS_APP_STORE
    /// Updates from GitHub Releases (Sparkle): `nil` in builds without the update key.
    @State private var updater = AppUpdater()
    #endif
    /// Aggregate phase of every scene: drives auto-lock and sync, once for the whole app.
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        // One window in milestone 2: navigation and editing state live in the process-wide
        // `AppModel` (spec 6.3). iPad: `UIApplicationSupportsMultipleScenes` is false.
        #if os(macOS)
        Window("Cleon", id: "main") {
            root
                .frame(minWidth: 820, minHeight: 600)
                // The copy commands of the Élément menu act only while this window is key.
                .focusedSceneValue(\.mainWindowFocused, true)
                // The app outlives its window (menu bar icon): a closed window ends a guest session,
                // as quitting does (ruling A7), but keeps the vault open for the browsers.
                .onDisappear {
                    model.mainWindowClosed()
                }
                // No window-wide material: the split view's sidebar keeps the system's blurred,
                // translucent material while the list and detail stay on the opaque window
                // background (a see-through detail let the desktop wash out labels and cards).
        }
        .defaultSize(width: 1280, height: 820)
        .windowToolbarStyle(.unified)
        // Links (`onepass://`, verification code links) go to the main window, reopened if closed.
        .handlesExternalEvents(matching: ["*"])
        .onChange(of: scenePhase) { _, phase in
            model.scenePhaseChanged(phase)
            // Decrypted chosen icons never stay in memory while the app is in the background.
            if phase == .background { model.purgeChosenIcons() }
        }
        .commands {
            BrowseCommands(model: model)
            // View > Show/Hide Sidebar (⌃⌘S), the same as the button of the title bar.
            SidebarCommands()
            #if !ONEPASS_APP_STORE
            // Cleon > Rechercher les mises à jour…, after À propos.
            CommandGroup(after: .appInfo) {
                if let updater {
                    CheckForUpdatesButton(updater: updater)
                }
            }
            #endif
        }
        // "Ouvrir dans une nouvelle fenêtre" of the item menu: one read-only detail per item.
        WindowGroup(id: ItemWindow.id, for: String.self) { $key in
            ItemWindowRoot(key: key).environment(model).tint(Theme.controlTint)
        }
        // Never opened by a link: an empty item window would appear.
        .handlesExternalEvents(matching: [])
        .defaultSize(width: 720, height: 780)
        Settings {
            MacSettingsView()
                .environment(model)
                #if !ONEPASS_APP_STORE
                .environment(updater)
                #endif
                .tint(Theme.controlTint)
        }
        // Menu bar icon: opens the window from anywhere, and the app stays there once the window is
        // closed (the vault stays open until the idle delay, sleep, the screen lock or quitting).
        MenuBarExtra {
            MenuBarMenu(model: model)
        } label: {
            MenuBarLabel(model: model)
        }
        #else
        WindowGroup {
            root
        }
        #if os(visionOS)
        .defaultSize(width: 1280, height: 820)
        #endif
        .onChange(of: scenePhase) { _, phase in
            model.scenePhaseChanged(phase)
            // Decrypted chosen icons never stay in memory while the app is in the background.
            if phase == .background { model.purgeChosenIcons() }
        }
        .commands {
            BrowseCommands(model: model)
        }
        #endif
    }

    private var root: some View {
        RootView()
            .environment(model)
            .tint(Theme.controlTint)
            #if os(macOS)
            // The system draws the smaller Mac buttons as rounded rectangles, the large ones and our
            // own as capsules: one shape for all, as on iPhone.
            .buttonBorderShape(.capsule)
            #endif
            // DesignBridgeKit: toast host and theme of the RX look, and the UI test launch
            // overrides (-DBColorScheme, -DBDynamicTypeSize, -DBReduceMotion; Debug only).
            .rxBridgeRoot()
            #if os(iOS)
            .modifier(AppearanceOverride())
            #endif
            .onAppear { appDelegate.model = model }
    }
}

#if os(iOS)
/// Réglages > Général > Apparence on iPhone and iPad: the choice is set on every window of the app
/// (`overrideUserInterfaceStyle`), so sheets, popovers, alerts and the keyboard follow it too.
/// Automatique gives the system's appearance back.
private struct AppearanceOverride: ViewModifier {
    @AppStorage(Appearance.storageKey, store: AppModel.browseDefaults) private var stored = Appearance.system.rawValue
    @Environment(\.scenePhase) private var scenePhase

    func body(content: Content) -> some View {
        content
            .onChange(of: stored, initial: true) { apply() }
            // A window created later (another scene, the privacy cover) picks the choice up here.
            .onChange(of: scenePhase) { apply() }
    }

    private func apply() {
        let style = Appearance(stored: stored).interfaceStyle
        for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
            for window in scene.windows where window.overrideUserInterfaceStyle != style {
                window.overrideUserInterfaceStyle = style
            }
        }
    }
}
#endif

/// Remote notifications (CloudKit database subscription) start a sync round.
/// Registration only happens in the CloudKit build: the unsigned build has no push entitlement.
/// iPhone: a tapped agent request notification opens the request screen (agent-ready spec 7); the
/// notification itself has no action.
#if os(iOS) || os(visionOS)
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    var model: AppModel?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // visionOS: no push registration (iOS only).
        #if ONEPASS_CLOUDKIT && os(iOS)
        application.registerForRemoteNotifications()
        UNUserNotificationCenter.current().delegate = self
        #endif
        return true
    }

    #if os(iOS)
    /// The app on screen reads the request itself: no banner.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        []
    }

    /// The request screen opens once the vault is unlocked (it may still be locked here).
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        // The CloudKit push of a request only (Watchtower's local alerts open the app as before).
        guard response.notification.request.trigger is UNPushNotificationTrigger else { return }
        await MainActor.run { self.model?.phoneAgents?.notificationTapped() }
    }
    #endif

    func application(
        _ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any]
    ) async -> UIBackgroundFetchResult {
        // A background wake past the auto-lock delay drops the keys before anything else runs.
        model?.session.checkAutoLock()
        guard let model else { return .noData }
        return await model.silentPush() ? .newData : .noData
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        model?.didRegisterPush(token: deviceToken)
    }

    /// Refused or unavailable: the sync still runs at each opening and in the foreground.
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {}
}
#else
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel?

    func applicationDidFinishLaunching(_ notification: Notification) {
        #if ONEPASS_CLOUDKIT
        NSApplication.shared.registerForRemoteNotifications()
        #endif
        // Lock on system sleep and when another user takes the screen (fast user switching), at once
        // and without a confirmation; on the screen lock, at once or a few minutes later (Réglages >
        // Général). With auto-lock on "Jamais" and the window closed, these are what locks an
        // always-on Mac.
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(lockNow), name: NSWorkspace.willSleepNotification, object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(lockNow), name: NSWorkspace.sessionDidResignActiveNotification, object: nil)
        // `deliverImmediately`: the default holds a notification back while the app is not in front.
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(screenDidLock), name: Self.screenLocked, object: nil,
            suspensionBehavior: .deliverImmediately)
        // No Touch ID prompt on a screen that is asleep or locked (`AppModel.screenAway`): a
        // sleeping display counts too, and each of these ends it.
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(screenAway), name: NSWorkspace.screensDidSleepNotification, object: nil)
        for name in [
            NSWorkspace.didWakeNotification, NSWorkspace.screensDidWakeNotification,
            NSWorkspace.sessionDidBecomeActiveNotification,
        ] {
            NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(screenBack), name: name, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(screenBack), name: Self.screenUnlocked, object: nil,
            suspensionBehavior: .deliverImmediately)
    }

    static let screenLocked = Notification.Name("com.apple.screenIsLocked")
    static let screenUnlocked = Notification.Name("com.apple.screenIsUnlocked")

    @objc private func screenAway() {
        returning?.cancel()
        model?.screenWentAway()
    }

    /// The system can say "locked" for a moment after its own unlock notification: asked again until
    /// it agrees, so the app does not wait for the next click to come back.
    @objc private func screenBack() {
        returning?.cancel()
        guard let model else { return }
        model.screenCameBack()
        guard model.screenAway else { return }
        returning = Task {
            for wait in [Duration.milliseconds(300), .seconds(1), .seconds(3)] {
                try? await Task.sleep(for: wait)
                guard !Task.isCancelled else { return }
                model.screenCameBack()
                if !model.screenAway { return }
            }
        }
    }

    private var returning: Task<Void, Never>?

    /// Delivered on the main thread (workspace and distributed notifications both), like the others.
    @objc private func screenDidLock() {
        returning?.cancel()
        model?.screenDidLock()
    }

    /// Every account, not only the one on screen: the browsers and the agents reach accounts that are
    /// not shown.
    @objc private func lockNow() {
        returning?.cancel()
        model?.screenTaken()
    }

    /// ⌘Q (and Quitter OnePass of the menu bar icon) while an edited item has unsaved changes: the
    /// app stays, and the main window asks "Enregistrer", "Abandonner" or "Continuer l'édition";
    /// the first two quit once done (`AppModel.GuardedAction.quit`).
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model else { return .terminateNow }
        // `.terminateLater`: the confirmation answers (`AppModel.answerQuit`), so a quit asked by
        // the system (log out, restart) is not dropped.
        return model.shouldQuitNow() ? .terminateNow : .terminateLater
    }

    /// Quit (the app outlives its window, which no longer locks): locking every account drops the
    /// keys and clears our clipboard value, which macOS would otherwise keep after the process is
    /// gone (no system expiration).
    func applicationWillTerminate(_ notification: Notification) {
        // Quitting or closing the window ends a guest session (ruling A7).
        model?.publicSession?.end()
        model?.lockAll(.user)
    }

    func application(_ application: NSApplication, didReceiveRemoteNotification userInfo: [String: Any]) {
        Task { @MainActor in
            _ = await self.model?.silentPush()
        }
    }

    func application(_ application: NSApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        model?.didRegisterPush(token: deviceToken)
    }

    /// The menu bar icon keeps the app running, the vault as it was (`AppModel.mainWindowClosed`).
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

#if !ONEPASS_APP_STORE
/// Cleon > Rechercher les mises à jour…: Sparkle's window shows what it finds. A view, so the menu
/// item follows `canCheckForUpdates` (disabled while a check or an install runs).
struct CheckForUpdatesButton: View {
    let updater: AppUpdater

    var body: some View {
        Button("menu.app.checkForUpdates") { updater.checkForUpdates() }
            .disabled(!updater.canCheckForUpdates)
    }
}
#endif

/// The menu bar icon. It lives while no window is open, so it reopens the main window when the
/// model asks (`mainWindowRequest`: "Déverrouiller dans Cleon" from an extension).
struct MenuBarLabel: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        Image(systemName: model.session.state == .unlocked ? "key.horizontal.fill" : "key.horizontal")
            // swiftlint:disable:next db_unlocalized_string - app name, the same in every language
            .accessibilityLabel(Text(verbatim: "Cléon"))
            .onChange(of: model.mainWindowRequest) {
                openWindow(id: "main")
                NSApp.activate()
            }
            .onChange(of: model.settingsWindowRequest) {
                openSettings()
                NSApp.activate()
            }
    }
}

/// The menu of the menu bar icon: open the window, search, lock, settings, quit.
struct MenuBarMenu: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        Button("app.openOnepass") { show() }
        Button("common.search") {
            show()
            model.searchFocusRequest &+= 1
        }
        Divider()
        // Never silent: unsaved changes bring the window and its confirmation forward.
        Button("Verrouiller") { model.lockFromMenuBar() }
            .disabled(model.session.state != .unlocked)
        Button("Réglages…") {
            NSApp.activate()
            // RX: the Réglages page of the main window; else the Settings window.
            if !model.openSettingsInWindow(bringWindow: true) { openSettings() }
        }
        Divider()
        Button("menu.quit") { NSApp.terminate(nil) }
    }

    private func show() {
        // Opened by hand: the user stays in the app after the unlock (MS-03).
        model.cancelReturnToBrowser()
        openWindow(id: "main")
        NSApp.activate()
    }
}
#endif
