#if DEBUG && os(macOS)
import AppKit
import SwiftUI
import VaultKit

/// `-OnePassSnapshot <folder>` (Debug, Mac): with the demo data, renders the app's own window
/// (frame and toolbar included) into PNGs at 1280 x 820, light then dark, then quits. Uses
/// `cacheDisplay`, so no screen recording permission is needed. Fictional data only.
/// Screens: list and detail, edit, vault by date, trash, Watchtower, search, Bienvenue, Réglages (its own
/// window), then the lock screen last (`scripts/screenshots.sh`).
@MainActor
enum Snapshot {
    static func run(model: AppModel, directory: URL) async {
        let login = model.session.summaries.first { $0.title == "Forge Atlas" }
        // Optional compact-window pass for the same screenshots, including Home and Watchtower.
        let requestedWidth = UserDefaults.standard.integer(forKey: "OnePassSnapshotWidth")
        let width = (820...1920).contains(requestedWidth) ? CGFloat(requestedWidth) : 1280
        // `-OnePassSnapshotActive YES` takes the focus from the other apps, for the look of an active
        // window. Without it the window may stay inactive: greyed controls, a lighter sidebar.
        if UserDefaults.standard.bool(forKey: "OnePassSnapshotActive") {
            NSApp.activate(ignoringOtherApps: true)
        } else {
            NSApp.activate()
        }
        mainWindow?.setFrame(NSRect(x: -4000, y: 80, width: width, height: 820), display: true)
        mainWindow?.makeKeyAndOrderFront(nil)
        try? await Task.sleep(for: .milliseconds(800))
        logMenus()

        // `-OnePassSnapshotOnly developer`: Réglages > Développeur only, light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "developer" {
            await prepareDeveloper(model)
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.settingsPageRequest = .developer
                await captureSettings(directory, "mac-settings-developer-\(suffix)", height: 1500)
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly organisation` (with `-OnePassDemoOrg`): Réglages > Organisation, light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "organisation" {
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.settingsPageRequest = .organisation
                await captureSettings(directory, "mac-settings-organisation-\(suffix)", height: 1300)
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly rx` (with `-OnePassRX YES`): the RX look on the Mac, Accueil, an
        // item and Watchtower, light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "rx" {
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.selectedItem = nil
                model.page = .home
                try? await Task.sleep(for: .seconds(2))
                await capture(directory, "mac-rx-home-\(suffix)")
                model.showItems(.all)
                model.selectedItem = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
                await capture(directory, "mac-rx-item-\(suffix)")
                if let table = itemTable as? NSTableView {
                    let visible = table.rows(in: table.visibleRect)
                    DemoTrace.log("selected item visible: %@", NSLocationInRange(table.selectedRow, visible) ? "yes" : "no")
                }
                model.selectedItem = nil
                model.page = .watchtower
                try? await Task.sleep(for: .seconds(2))
                await capture(directory, "mac-rx-watchtower-\(suffix)")
                // RX Settings is an overlay in the main window. Dismiss it before the next
                // appearance, otherwise it obscures the dark Home and item captures.
                model.showSettings = true
                await capture(directory, "mac-rx-settings-\(suffix)")
                model.showSettings = false
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly rxpages` (with `-OnePassRX YES`): the RX look's other pages on the Mac,
        // light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "rxpages" {
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.selectedItem = nil
                for (name, page) in [("duplicates", BrowsePage.duplicates), ("crypto", .crypto), ("developer", .developer), ("profile", .profile)] {
                    model.page = page
                    try? await Task.sleep(for: .seconds(1))
                    await capture(directory, "mac-rx-\(name)-\(suffix)")
                }
                model.showItems(.passkeys)
                await capture(directory, "mac-rx-passkeys-\(suffix)")
                model.showItems(.all)
                await capture(directory, "mac-rx-list-\(suffix)")
                model.showNewItemPicker = true
                try? await Task.sleep(for: .milliseconds(1500))
                if let sheet = mainWindow?.attachedSheet { render(sheet, directory, "mac-rx-newitem-\(suffix)") }
                model.showNewItemPicker = false
                try? await Task.sleep(for: .milliseconds(600))
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly item`: the item list and Forge Atlas's detail, dark then light
        // (the Mac glass look is drawn for dark first).
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "item" {
            for (suffix, appearance) in [("dark", NSAppearance.Name.darkAqua), ("light", .aqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.editing = false
                model.showItems(.all)
                model.selectedItem = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
                try? await Task.sleep(for: .seconds(2))
                await capture(directory, "mac-item-\(suffix)")
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly toolbar`: the list's header row (search, filter, sort, the
        // "Nouvel élément" pill) wide then narrow, where the pill folds to its "+", light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "toolbar" {
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.editing = false
                model.selection = .all
                model.selectedItem = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
                for (size, width) in [("wide", CGFloat(1280)), ("medium", CGFloat(1000)), ("narrow", CGFloat(820))] {
                    mainWindow?.setFrame(NSRect(x: -4000, y: 80, width: width, height: 820), display: true)
                    await capture(directory, "mac-toolbar-\(size)-\(suffix)")
                }
            }
            // A click on another item, frame by frame: the old detail stays until the new one is
            // read, then they crossfade (no spinner frame, no bar items gone).
            mainWindow?.setFrame(NSRect(x: -4000, y: 80, width: 1280, height: 820), display: true)
            if let next = model.session.summaries.first(where: { $0.title == "Amex Platinum" }),
               let window = mainWindow {
                model.selectedItem = ItemRef(vaultID: next.vaultId, itemID: next.id)
                for frame in 0..<8 {
                    try? await Task.sleep(for: .milliseconds(40))
                    render(window, directory, "mac-toolbar-switch-\(frame)")
                }
            }
            NSApp.terminate(nil)
            return
        }

        // `-OnePassSnapshotOnly cards`: Cartes bancaires with the Amex selected, light then dark.
        if UserDefaults.standard.string(forKey: "OnePassSnapshotOnly") == "cards" {
            let amex = model.session.summaries.first { $0.title == "Amex Platinum" }
            for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                NSApp.appearance = NSAppearance(named: appearance)
                model.editing = false
                model.selection = .category(.creditCard)
                model.selectedItem = amex.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
                await capture(directory, "mac-cards-\(suffix)")
            }
            NSApp.terminate(nil)
            return
        }

        for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            model.editing = false
            model.selection = .all
            model.selectedItem = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
            await capture(directory, "mac-list-detail-\(suffix)")

            model.editing = true
            await capture(directory, "mac-edit-\(suffix)")
            model.editing = false

            if let atlas = model.session.vaults.first(where: { $0.meta.name == "Projet Atlas" }) {
                model.selection = .vault(atlas.id)
            }
            DemoData.defaults.set(true, forKey: "onepass.browse.sortByDate")
            await capture(directory, "mac-vault-by-date-\(suffix)")
            DemoData.defaults.set(false, forKey: "onepass.browse.sortByDate")

            model.selection = .trash
            model.selectedItem = nil
            await capture(directory, "mac-trash-\(suffix)")

            // Watchtower page: the analysis of the demo vault runs when the page opens.
            model.page = .watchtower
            model.selectedItem = nil
            try? await Task.sleep(for: .seconds(3))
            await capture(directory, "mac-watchtower-\(suffix)")
            model.page = .items

            model.selection = .all
            model.selectedItem = login.map { ItemRef(vaultID: $0.vaultId, itemID: $0.id) }
            model.searchFocusRequest &+= 1
            try? await Task.sleep(for: .milliseconds(600))
            DemoTrace.log("search: trash command enabled %@", trashEnabled ? "yes" : "no")
            DemoTrace.log("search: first responder %@", mainWindow?.firstResponder.map { String(describing: type(of: $0)) } ?? "nil")
            await capture(directory, "mac-search-\(suffix)")
            // As a click in the item list would: the list's table takes the focus, then ⌘F again.
            if let table = itemTable { mainWindow?.makeFirstResponder(table) }
            try? await Task.sleep(for: .milliseconds(300))
            DemoTrace.log("list focused: trash command enabled %@ (window key %@, app active %@)", trashEnabled ? "yes" : "no",
                mainWindow?.isKeyWindow == true ? "yes" : "no", NSApp.isActive ? "yes" : "no")
            DemoTrace.log("search left: first responder %@", mainWindow?.firstResponder.map { String(describing: type(of: $0)) } ?? "nil")
            model.searchFocusRequest &+= 1
            try? await Task.sleep(for: .milliseconds(600))
            DemoTrace.log("search again: first responder %@", mainWindow?.firstResponder.map { String(describing: type(of: $0)) } ?? "nil")
            if let table = itemTable { mainWindow?.makeFirstResponder(table) }

            // Bienvenue: the onboarding's first step, shown over the unlocked demo session.
            model.selectedItem = nil
            model.onboardingInProgress = true
            await capture(directory, "mac-welcome-\(suffix)")
            model.onboardingInProgress = false

            await captureSettings(directory, "mac-settings-\(suffix)")
        }
        // The lock screen last: the demo session is not unlocked again.
        model.lock()
        for (suffix, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            NSApp.appearance = NSAppearance(named: appearance)
            await capture(directory, "mac-locked-\(suffix)")
        }
        NSApp.terminate(nil)
    }

    /// Réglages > Développeur with fictional content: one iPhone, its approvals on, and the install
    /// preview of the demo runner (the real relay never runs here).
    private static func prepareDeveloper(_ model: AppModel) async {
        model.phoneApprovals.showDemo(
            phones: [PhoneApprovals.Phone(id: "demo-iphone", name: "iPhone de Camille")], unlockPhone: "demo-iphone")
        model.agentInstaller.client = .claudeCode
        await model.agentInstaller.previewInstall()
    }

    /// Opens the `Settings` window through its menu item (⌘,), renders it, then closes it. `height`:
    /// the window is made that tall first (a long page shown whole).
    private static func captureSettings(_ directory: URL, _ name: String, height: CGFloat? = nil) async {
        func find(_ menu: NSMenu) -> NSMenuItem? {
            for item in menu.items {
                if item.keyEquivalent == ",", item.keyEquivalentModifierMask.contains(.command) { return item }
                if let sub = item.submenu, let found = find(sub) { return found }
            }
            return nil
        }
        guard let main = NSApp.mainMenu, let item = find(main), let menu = item.menu else {
            DemoTrace.log("snapshot: no settings menu item")
            return
        }
        let index = menu.index(of: item)
        let appWindow = mainWindow
        menu.performActionForItem(at: index)
        try? await Task.sleep(for: .milliseconds(1500))
        // The settings window is created once, then reused (hidden) by the next ⌘,.
        // The largest other visible window: a small panel (the AutoFill tip's icon) may be visible too.
        guard let window = NSApp.windows
            .filter({ $0.isVisible && $0 !== appWindow && $0.contentView != nil })
            .max(by: { $0.frame.width * $0.frame.height < $1.frame.width * $1.frame.height })
        else {
            DemoTrace.log("snapshot: settings window not found")
            return
        }
        if let height {
            window.setFrame(NSRect(x: -4000, y: 40, width: max(window.frame.width, 900), height: height), display: true)
            try? await Task.sleep(for: .milliseconds(1200))
        }
        render(window, directory, name)
        window.close()
        try? await Task.sleep(for: .milliseconds(300))
    }

    /// Menu items bound to ⌘F, ⌘N, ⌘C, ⌘L and ⌘⌫, to check that each has one owner.
    private static func logMenus() {
        func walk(_ menu: NSMenu, _ path: String) {
            for item in menu.items {
                let key = item.keyEquivalent
                if item.keyEquivalentModifierMask.contains(.command), key == "f" || key == "\u{8}" || key == "l" || key == "n" || key == "c" {
                    DemoTrace.log("menu: %@ > %@ [cmd-%@]", path, item.title, key == "\u{8}" ? "delete" : key)
                }
                if let sub = item.submenu { walk(sub, path + " > " + item.title) }
            }
        }
        if let main = NSApp.mainMenu { walk(main, "") }
    }

    /// Whether the ⌘⌫ menu item is enabled right now.
    private static var trashEnabled: Bool {
        NSApp.mainMenu?.update()
        func walk(_ menu: NSMenu) -> NSMenuItem? {
            for item in menu.items {
                if item.keyEquivalent == "\u{8}", item.keyEquivalentModifierMask.contains(.command) { return item }
                if let sub = item.submenu, let found = walk(sub) { return found }
            }
            return nil
        }
        return NSApp.mainMenu.flatMap(walk)?.isEnabled ?? false
    }

    /// The item list's table (the one right of the sidebar).
    private static var itemTable: NSView? {
        guard let root = mainWindow?.contentView else { return nil }
        var found: [NSTableView] = []
        func walk(_ view: NSView) {
            if let table = view as? NSTableView { found.append(table) }
            view.subviews.forEach(walk)
        }
        walk(root)
        return found.max { $0.convert($0.bounds, to: nil).minX < $1.convert($1.bounds, to: nil).minX }
    }

    private static var mainWindow: NSWindow? {
        NSApp.windows.first { $0.isVisible && $0.contentView != nil && $0.canBecomeMain }
    }

    private static func capture(_ directory: URL, _ name: String) async {
        try? await Task.sleep(for: .milliseconds(1500))
        guard let window = mainWindow else {
            DemoTrace.log("snapshot: no window (%d windows)", NSApp.windows.count)
            return
        }
        render(window, directory, name)
    }

    /// Renders a window, frame and toolbar included, into `<directory>/<name>.png`.
    private static func render(_ window: NSWindow, _ directory: URL, _ name: String) {
        guard let frameView = window.contentView?.superview else { return }
        frameView.layoutSubtreeIfNeeded()
        frameView.displayIfNeeded()
        let bounds = frameView.bounds
        guard let rep = frameView.bitmapImageRepForCachingDisplay(in: bounds) else { return }
        frameView.cacheDisplay(in: bounds, to: rep)
        guard let data = rep.representation(using: .png, properties: [:]) else { return }
        try? data.write(to: directory.appendingPathComponent("\(name).png"))
        DemoTrace.log("snapshot: %@", name)
    }
}
#endif
