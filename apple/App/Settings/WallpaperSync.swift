#if ONEPASS_CLOUDKIT
import CloudKit
#endif
import Foundation
import OSLog
import SwiftUI
import VaultKit
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

#if canImport(UIKit)
typealias WallpaperImage = UIImage
#else
typealias WallpaperImage = NSImage
#endif

extension Image {
    init(wallpaper image: WallpaperImage) {
        #if canImport(UIKit)
        self.init(uiImage: image)
        #else
        self.init(nsImage: image)
        #endif
    }
}

/// The imported photo of the Accueil wallpaper on every platform: picked on iPhone and iPad
/// (`RXWallpaper.storeUpload`), written here too when another device's photo wins the sync.
@MainActor
enum WallpaperPhoto {
    /// Whether the photo's top half is light (dark words over it).
    static let lightKey = "rx.home.wallpaper.uploadLight"

    static var url: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("Wallpaper", isDirectory: true).appendingPathComponent("home.jpg")
    }

    static var exists: Bool { FileManager.default.fileExists(atPath: url.path) }

    static var isLight: Bool { AppModel.browseDefaults.bool(forKey: lightKey) }

    /// Stores a JPEG already scaled to the hero's width, and whether its top half is light.
    static func write(_ jpeg: Data, isLight: Bool) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(macOS)
        try jpeg.write(to: url, options: [.atomic])
        #else
        try jpeg.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #endif
        AppModel.browseDefaults.set(isLight, forKey: lightKey)
        cached = nil
    }

    private static var cached: WallpaperImage?

    /// The photo, decoded once per stored file.
    static func image() -> WallpaperImage? {
        if let cached { return cached }
        cached = WallpaperImage(contentsOfFile: url.path)
        return cached
    }

    static func resetCache() { cached = nil }
}

/// Keeps the Accueil wallpaper the same on every device of the iCloud account (OP-33): one record,
/// the last change wins. A change here stamps now; at each opening, return to the foreground and
/// CloudKit push, the newer side is kept. Silent and best effort: no iCloud account or an error
/// never touches the local choice, and an error is logged once per launch (never the image).
@MainActor
final class HomeWallpaperSync {
    static let shared = HomeWallpaperSync()

    /// When the stored choice was made, and which choice that stamp belongs to: a choice found
    /// without its stamp (written before OP-33, or outside the pickers) is stamped then.
    private static let stampKey = "rx.home.wallpaper.updatedAt"
    private static let stampChoiceKey = "rx.home.wallpaper.stampedChoice"
    private static let choiceKey = "rx.home.wallpaper"

    private let logger = Logger(subsystem: "me.somalabs.onepass", category: "wallpaper")
    private var loggedError = false
    private var running: Task<Void, Never>?
    private var again = false

    #if ONEPASS_CLOUDKIT
    private lazy var store: WallpaperCloudStore? = Self.syncAllowed
        ? WallpaperCloudStore(containerIdentifier: AppModel.cloudKitContainer) : nil
    #endif

    private var defaults: UserDefaults { AppModel.browseDefaults }

    /// Never in the demo store nor under UI tests: they must not read or write the user's iCloud.
    private static var syncAllowed: Bool {
        #if DEBUG
        if DemoData.requested || TestIsolation.isActive { return false }
        #endif
        return true
    }

    // MARK: Local changes

    /// The pickers call this when the choice changes. A value written by a sync round carries its
    /// own stamp already, so it is not sent back.
    func choiceChanged() {
        guard let choice = defaults.string(forKey: Self.choiceKey),
              defaults.string(forKey: Self.stampChoiceKey) != choice else { return }
        stamp(choice, at: .now)
        sync()
    }

    /// A new photo was imported: a new stamp even when the choice was already the photo.
    func photoChanged() {
        stamp(WallpaperSync.uploadedChoice, at: .now)
        sync()
    }

    private func stamp(_ choice: String, at date: Date) {
        defaults.set(date.timeIntervalSince1970, forKey: Self.stampKey)
        defaults.set(choice, forKey: Self.stampChoiceKey)
    }

    /// This device's choice, nil when nothing was ever chosen here. A choice without its stamp
    /// counts as the oldest, so a choice made on another device since OP-33 wins over it.
    private func localState() -> WallpaperState? {
        guard let choice = defaults.string(forKey: Self.choiceKey) else { return nil }
        if defaults.string(forKey: Self.stampChoiceKey) != choice {
            stamp(choice, at: Date(timeIntervalSince1970: 0))
        }
        let date = Date(timeIntervalSince1970: defaults.double(forKey: Self.stampKey))
        let isLight = choice == WallpaperSync.uploadedChoice && WallpaperPhoto.isLight
        return WallpaperState(choice: choice, updatedAt: date, isLight: isLight)
    }

    // MARK: Sync round

    /// One round at a time; a call during a round runs one more after it.
    func sync() {
        #if ONEPASS_CLOUDKIT
        guard store != nil else { return }
        if running != nil {
            again = true
            return
        }
        running = Task { [weak self] in
            guard let self else { return }
            repeat {
                again = false
                await round(retryOnConflict: true)
            } while again
            running = nil
        }
        #endif
    }

    #if ONEPASS_CLOUDKIT
    private func round(retryOnConflict: Bool) async {
        guard let store, await store.accountAvailable() else { return }
        do {
            let remote = try await store.fetch()
            let local = localState()
            switch WallpaperSync.resolve(local: local, remote: remote) {
            case .none:
                break
            case .local:
                guard let local else { return }
                var photo: URL?
                if local.choice == WallpaperSync.uploadedChoice {
                    // The photo itself is the point: never send the choice without it.
                    guard WallpaperPhoto.exists else { return }
                    photo = WallpaperPhoto.url
                }
                try await store.save(local, photo: photo)
            case .remote:
                guard let remote else { return }
                try await apply(remote, from: store)
            }
        } catch let error as CKError where error.code == .serverRecordChanged && retryOnConflict {
            // Another device wrote between the read and the write: read again and decide again.
            await round(retryOnConflict: false)
        } catch {
            logOnce(error)
        }
    }

    private func apply(_ remote: WallpaperState, from store: WallpaperCloudStore) async throws {
        if remote.choice == WallpaperSync.uploadedChoice {
            // Without its photo the choice would show nothing new: keep the local one.
            guard let jpeg = try await store.photo() else { return }
            try WallpaperPhoto.write(jpeg, isLight: remote.isLight)
        }
        // The stamp first, so the pickers' change handler sees a choice already synced.
        stamp(remote.choice, at: remote.updatedAt)
        if defaults.string(forKey: Self.choiceKey) == remote.choice {
            // Same name, new photo: the screens showing it only redraw when the key changes.
            defaults.removeObject(forKey: Self.choiceKey)
        }
        defaults.set(remote.choice, forKey: Self.choiceKey)
    }
    #endif

    private func logOnce(_ error: any Error) {
        guard !loggedError else { return }
        loggedError = true
        logger.error("Wallpaper sync failed: \(error.localizedDescription, privacy: .public)")
    }
}

