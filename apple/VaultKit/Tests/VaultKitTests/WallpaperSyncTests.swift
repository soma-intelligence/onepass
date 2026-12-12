import Foundation
import Testing

@testable import VaultKit

@Suite("Wallpaper sync")
struct WallpaperSyncTests {
    static let early = Date(timeIntervalSince1970: 1_800_000_000)
    static let late = early.addingTimeInterval(60)

    static func state(_ choice: String, _ date: Date, light: Bool = false) -> WallpaperState {
        WallpaperState(choice: choice, updatedAt: date, isLight: light)
    }

    @Test func nothingAnywhereDoesNothing() {
        #expect(WallpaperSync.resolve(local: nil, remote: nil) == .none)
    }

    @Test func aChoiceOnOneSideOnlyWins() {
        #expect(WallpaperSync.resolve(local: Self.state("wp-lava-3", Self.early), remote: nil) == .local)
        #expect(WallpaperSync.resolve(local: nil, remote: Self.state("upload", Self.early, light: true)) == .remote)
    }

    @Test func theLastWriterWins() {
        let tree = Self.state("upload", Self.late, light: true)
        let lava = Self.state("wp-lava-3", Self.early)
        #expect(WallpaperSync.resolve(local: lava, remote: tree) == .remote)
        #expect(WallpaperSync.resolve(local: tree, remote: lava) == .local)
    }

    @Test func aNewerSameChoiceStillWins() {
        // A photo imported again keeps the choice "upload" with a new stamp: the new photo travels.
        let old = Self.state("upload", Self.early, light: false)
        let new = Self.state("upload", Self.late, light: false)
        #expect(WallpaperSync.resolve(local: new, remote: old) == .local)
        #expect(WallpaperSync.resolve(local: old, remote: new) == .remote)
    }

    @Test func identicalStatesDoNothing() {
        let same = Self.state("wp-silk-2-noir", Self.early)
        #expect(WallpaperSync.resolve(local: same, remote: same) == .none)
    }

    @Test func aTieSettlesTheSameWayOnEveryDevice() {
        // Two choices never stamped (both at the epoch) or written in the same instant.
        let epoch = Date(timeIntervalSince1970: 0)
        let a = Self.state("wp-glass-1", epoch)
        let b = Self.state("wp-silk-1", epoch)
        let onA = WallpaperSync.resolve(local: a, remote: b)
        let onB = WallpaperSync.resolve(local: b, remote: a)
        #expect(onA == .remote && onB == .local)
        let dark = Self.state("upload", epoch, light: false)
        let light = Self.state("upload", epoch, light: true)
        #expect(WallpaperSync.resolve(local: light, remote: dark) == .local)
        #expect(WallpaperSync.resolve(local: dark, remote: light) == .remote)
    }
}
