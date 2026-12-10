#if DEBUG && os(macOS)
import AppKit
import SwiftUI
import VaultKit

/// `-OnePassDesignTour YES` (Debug, Mac, with the demo data): walks the window through every Mac
/// screen (Accueil, list and detail, editor, Watchtower, Réglages, the sidebar hidden, then the lock
/// screen), light then dark, wide then narrow. At each step it posts the distributed notification
/// `me.somalabs.onepass.designTour` with `<step>|<pid>` as its object (a sandboxed app sends no
/// user info) and holds the screen for a moment, so a
/// script outside the app captures the real window (glass and vibrancy included, which
/// `Snapshot`'s `cacheDisplay` cannot draw). `scripts/mac-design-tour.sh` listens and captures.
/// Fictional data only.
@MainActor
enum DesignTour {
    static var requested: Bool { UserDefaults.standard.bool(forKey: "OnePassDesignTour") }

    /// `-OnePassDesignTourOnly home,item` keeps only those screens (names as in `screens`).
    private static var only: Set<String>? {
        UserDefaults.standard.string(forKey: "OnePassDesignTourOnly").map { Set($0.split(separator: ",").map(String.init)) }
    }

    static func run(model: AppModel) async {
        let login = model.session.summaries.first { $0.title == "Forge Atlas" }
        let ref = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
        try? await Task.sleep(for: .seconds(1))
        let sizes: [(String, CGFloat)] = [("wide", 1320), ("narrow", 940)]
        for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            for (size, width) in sizes {
                resize(width: width)
                if keep("home") {
                    model.editing = false
                    model.selectedItem = nil
                    model.page = .home
                    await step("home-\(size)-\(scheme)", settle: 2)
                }
                if keep("item") {
                    model.page = .items
                    model.showItems(.all)
                    model.selectedItem = ref
                    await step("item-\(size)-\(scheme)", settle: 2)
                }
                if keep("edit") {
                    model.page = .items
                    model.selectedItem = ref
                    model.editing = true
                    await step("edit-\(size)-\(scheme)", settle: 2)
                    model.editing = false
                }
                if keep("sidebarHidden") {
                    model.page = .items
                    model.selectedItem = ref
                    toggleSidebar()
                    await step("sidebar-hidden-\(size)-\(scheme)", settle: 2)
                    toggleSidebar()
                    try? await Task.sleep(for: .milliseconds(600))
                }
                if keep("watchtower") {
                    model.selectedItem = nil
                    model.page = .watchtower
                    await step("watchtower-\(size)-\(scheme)", settle: 3)
                }
                if keep("settings") {
                    model.page = .items
                    model.selectedItem = ref
                    model.openSettingsInWindow()
                    await step("settings-\(size)-\(scheme)", settle: 2)
                    model.showSettings = false
                    try? await Task.sleep(for: .milliseconds(600))
                }
            }
        }
        if keep("lock") {
            model.lock()
            for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                resize(width: 1320)
                await step("lock-wide-\(scheme)", settle: 2)
            }
        }
        post("done")
        try? await Task.sleep(for: .milliseconds(500))
        NSApp.terminate(nil)
    }

    private static func keep(_ screen: String) -> Bool { only?.contains(screen) ?? true }

    private static var mainWindow: NSWindow? {
        NSApp.windows.first { $0.isVisible && $0.contentView != nil && $0.canBecomeMain }
    }

    private static func resize(width: CGFloat) {
        guard let window = mainWindow else { return }
        var frame = window.frame
        frame.size = NSSize(width: width, height: 860)
        window.setFrame(frame, display: true)
    }

    /// The split view's own sidebar button, as a click on it would.
    private static func toggleSidebar() {
        guard let root = mainWindow?.contentView else { return }
        func find(_ view: NSView) -> NSSplitView? {
            if let split = view as? NSSplitView, split.delegate is NSSplitViewController { return split }
            for sub in view.subviews { if let found = find(sub) { return found } }
            return nil
        }
        (find(root)?.delegate as? NSSplitViewController)?.toggleSidebar(nil)
    }

    /// Lets the screen settle, names it to the capture script, then holds it while it captures.
    private static func step(_ name: String, settle: Double) async {
        try? await Task.sleep(for: .seconds(settle))
        post(name)
        try? await Task.sleep(for: .milliseconds(1400))
    }

    private static func post(_ name: String) {
        DistributedNotificationCenter.default().postNotificationName(
            Notification.Name("me.somalabs.onepass.designTour"),
            object: "\(name)|\(ProcessInfo.processInfo.processIdentifier)", userInfo: nil, deliverImmediately: true)
    }
}
#endif
