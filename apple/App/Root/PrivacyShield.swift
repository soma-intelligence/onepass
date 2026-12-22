import DesignKit
import SwiftUI

/// Covers the whole window while the scene is not active (app switcher snapshot, Control Center,
/// system sheets), so no vault content is ever captured (spec 9). Opaque on purpose: a blur would
/// still let shapes and colors through.
struct PrivacyShield: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.background)
            AppGlyph(size: 88)
        }
        .ignoresSafeArea()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("root.onepassHidden"))
    }
}

#if os(iOS) || os(visionOS)
/// One shield window per window scene, at a level above alerts, so it also covers sheets and the
/// share sheet presented by the scene's windows. Shown while the scene is not active.
@MainActor
final class PrivacyShieldWindows {
    static let shared = PrivacyShieldWindows()
    private var windows: [ObjectIdentifier: UIWindow] = [:]

    func setVisible(_ visible: Bool, in scene: UIWindowScene) {
        let key = ObjectIdentifier(scene)
        // Drop windows of scenes that went away.
        windows = windows.filter { $0.value.windowScene != nil }
        if visible {
            let window = windows[key] ?? makeWindow(scene)
            windows[key] = window
            window.isHidden = false
        } else {
            windows[key]?.isHidden = true
        }
    }

    private func makeWindow(_ scene: UIWindowScene) -> UIWindow {
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        let host = UIHostingController(rootView: PrivacyShield())
        host.view.backgroundColor = .systemBackground
        window.rootViewController = host
        window.accessibilityViewIsModal = true
        return window
    }
}

/// Hands the hosting window's scene to SwiftUI.
struct WindowSceneReader: UIViewRepresentable {
    @Binding var scene: UIWindowScene?

    func makeUIView(context: Context) -> ReaderView {
        let view = ReaderView()
        view.onScene = { scene in
            if self.scene !== scene { self.scene = scene }
        }
        return view
    }

    func updateUIView(_ view: ReaderView, context: Context) {}

    final class ReaderView: UIView {
        var onScene: ((UIWindowScene?) -> Void)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            onScene?(window?.windowScene)
        }
    }
}
#endif

#if os(macOS)
/// The shield over every window of the app while the Mac's screen is locked: the main window, its
/// sheets and popovers, the item windows and the settings. Nothing of the vault is left in a picture of
/// a window, and what was on screen is still there underneath once the screen is open again.
/// Laid over the whole window, title bar included: its toolbar can name a search or an item.
@MainActor
final class ScreenLockCover {
    static let shared = ScreenLockCover()
    private var covers: [ObjectIdentifier: NSView] = [:]
    private var observers: [any NSObjectProtocol] = []

    func show() {
        guard observers.isEmpty else { return }
        // A window or a sheet that opens behind the locked screen is covered too.
        for name in [
            NSApplication.didUpdateNotification, NSWindow.willBeginSheetNotification,
            NSWindow.didBecomeKeyNotification,
        ] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { ScreenLockCover.shared.coverAll() }
            })
        }
        coverAll()
        // Drawn now: the picture of a window is taken from what it last drew.
        for window in NSApplication.shared.windows where covers[ObjectIdentifier(window)] != nil {
            window.displayIfNeeded()
        }
    }

    func hide() {
        for observer in observers { NotificationCenter.default.removeObserver(observer) }
        observers = []
        for cover in covers.values { cover.removeFromSuperview() }
        covers = [:]
    }

    private func coverAll() {
        for window in NSApplication.shared.windows {
            // Not the menu bar icon, which shows nothing of the vault.
            guard window.isVisible, window.level != .statusBar, let frame = window.contentView?.superview else { continue }
            if let cover = covers[ObjectIdentifier(window)], cover.superview === frame { continue }
            let cover = NSHostingView(rootView: PrivacyShield())
            cover.frame = frame.bounds
            cover.autoresizingMask = [.width, .height]
            frame.addSubview(cover, positioned: .above, relativeTo: nil)
            covers[ObjectIdentifier(window)] = cover
        }
    }
}
#endif

#Preview("PrivacyShield") {
    PrivacyShield()
}
