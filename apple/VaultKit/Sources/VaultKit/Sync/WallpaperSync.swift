// The Accueil wallpaper across the user's devices (OP-33): one record in the user's private iCloud
// database, the last writer wins. Only the wallpaper syncs, never the icons nor any other setting.
// The photo lives in the private iCloud database, not sealed by the vault key: acceptable for a
// wallpaper (ruling recorded with OP-33).
#if canImport(CloudKit)
import CloudKit
#endif
import Foundation

/// One device's wallpaper choice: the stored name ("auto", "upload", "wp-<theme>-<n>[-tone]"), when
/// it was chosen, and whether an imported photo's top half is light (dark words over it).
public struct WallpaperState: Sendable, Equatable {
    public var choice: String
    public var updatedAt: Date
    public var isLight: Bool

    public init(choice: String, updatedAt: Date, isLight: Bool) {
        self.choice = choice
        self.updatedAt = updatedAt
        self.isLight = isLight
    }
}

public enum WallpaperSync {
    /// Which side a sync round keeps.
    public enum Winner: Sendable, Equatable {
        /// Nothing to do: no choice anywhere, or both sides already agree.
        case none
        /// This device's choice is newer: send it.
        case local
        /// The synced choice is newer: apply it here.
        case remote
    }

    /// The choice stored by the app when a user picks an imported photo.
    public static let uploadedChoice = "upload"
    /// Own zone of the private database, apart from the vault zones (`Cleon`, `Cleon.<account>`).
    public static let zoneName = "Preferences"
    public static let recordType = "HomeWallpaper"
    /// One record per iCloud account: every device writes the same one.
    public static let recordName = "home"
    public static let subscriptionID = "home-wallpaper"

    enum Field {
        static let choice = "choice"
        static let updatedAt = "updatedAt"
        static let isLight = "isLight"
        static let photo = "photo"
    }

    /// Last writer wins by `updatedAt`. A tie with different content (two devices in the same
    /// instant, or two choices never stamped) goes to the greater choice name, so every device
    /// settles on the same one.
    public static func resolve(local: WallpaperState?, remote: WallpaperState?) -> Winner {
        switch (local, remote) {
        case (nil, nil):
            return .none
        case (.some, nil):
            return .local
        case (nil, .some):
            return .remote
        case let (local?, remote?):
            if local.updatedAt > remote.updatedAt { return .local }
            if remote.updatedAt > local.updatedAt { return .remote }
            if local.choice == remote.choice && local.isLight == remote.isLight { return .none }
            if local.choice == remote.choice { return local.isLight ? .local : .remote }
            return local.choice > remote.choice ? .local : .remote
        }
    }
}

#if canImport(CloudKit)
/// The wallpaper record in CloudKit. Never logs and never reads the vault: the caller decides what
/// to keep with `WallpaperSync.resolve` and stores the photo itself.
public actor WallpaperCloudStore {
    private let container: CKContainer
    private let database: CKDatabase
    private let zoneID = CKRecordZone.ID(zoneName: WallpaperSync.zoneName, ownerName: CKCurrentUserDefaultName)
    private var zoneReady = false
    private var subscriptionReady = false
    /// The server record last read, so a save changes it in place (`ifServerRecordUnchanged`).
    private var serverRecord: CKRecord?

    public init(containerIdentifier: String) {
        container = CKContainer(identifier: containerIdentifier)
        database = container.privateCloudDatabase
    }

    private var recordID: CKRecord.ID { CKRecord.ID(recordName: WallpaperSync.recordName, zoneID: zoneID) }

    public func accountAvailable() async -> Bool {
        (try? await container.accountStatus()) == .available
    }

    /// The synced choice, without its photo (`photo(of:)` downloads that only when it wins).
    public func fetch() async throws -> WallpaperState? {
        try await ensureZone()
        await ensureSubscription()
        do {
            let results = try await database.records(
                for: [recordID],
                desiredKeys: [WallpaperSync.Field.choice, WallpaperSync.Field.updatedAt, WallpaperSync.Field.isLight])
            guard let result = results[recordID] else { return nil }
            let record = try result.get()
            serverRecord = record
            return Self.state(of: record)
        } catch let error as CKError where error.code == .unknownItem {
            serverRecord = nil
            return nil
        } catch let error as CKError where error.code == .zoneNotFound {
            zoneReady = false
            serverRecord = nil
            return nil
        }
    }

    /// The photo of the synced record, read whole (a JPEG about 1179 px wide).
    public func photo() async throws -> Data? {
        let results = try await database.records(for: [recordID], desiredKeys: [WallpaperSync.Field.photo])
        guard let result = results[recordID] else { return nil }
        let record = try result.get()
        guard let asset = record[WallpaperSync.Field.photo] as? CKAsset, let url = asset.fileURL else { return nil }
        return try Data(contentsOf: url)
    }

    /// Writes this device's choice over the record last read. `photo`: the stored JPEG when the
    /// choice is the imported photo, nil otherwise (the asset is then removed). Throws
    /// `serverRecordChanged` when another device wrote meanwhile: the caller fetches again.
    public func save(_ state: WallpaperState, photo: URL?) async throws {
        try await ensureZone()
        let record = serverRecord ?? CKRecord(recordType: WallpaperSync.recordType, recordID: recordID)
        record[WallpaperSync.Field.choice] = state.choice as NSString
        record[WallpaperSync.Field.updatedAt] = state.updatedAt as NSDate
        record[WallpaperSync.Field.isLight] = NSNumber(value: state.isLight)
        record[WallpaperSync.Field.photo] = photo.map { CKAsset(fileURL: $0) }
        let (saved, _) = try await database.modifyRecords(
            saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged, atomically: true)
        if let result = saved[recordID] {
            serverRecord = try result.get()
        }
    }

    /// Reads a record's fields; nil when one is missing or of the wrong type.
    static func state(of record: CKRecord) -> WallpaperState? {
        guard let choice = record[WallpaperSync.Field.choice] as? String, !choice.isEmpty,
              let updatedAt = record[WallpaperSync.Field.updatedAt] as? Date
        else { return nil }
        let isLight = (record[WallpaperSync.Field.isLight] as? NSNumber)?.boolValue ?? false
        return WallpaperState(choice: choice, updatedAt: updatedAt, isLight: isLight)
    }

    private func ensureZone() async throws {
        guard !zoneReady else { return }
        _ = try await database.modifyRecordZones(saving: [CKRecordZone(zoneID: zoneID)], deleting: [])
        zoneReady = true
    }

    /// A silent push when another device changes the wallpaper. A failure never blocks a sync: the
    /// next round tries again, and the app also syncs at each opening.
    private func ensureSubscription() async {
        guard !subscriptionReady else { return }
        let subscription = CKRecordZoneSubscription(zoneID: zoneID, subscriptionID: WallpaperSync.subscriptionID)
        subscription.recordType = WallpaperSync.recordType
        let info = CKSubscription.NotificationInfo()
        info.shouldSendContentAvailable = true
        subscription.notificationInfo = info
        do {
            _ = try await database.modifySubscriptions(saving: [subscription], deleting: [])
            subscriptionReady = true
        } catch {
            subscriptionReady = false
        }
    }
}
#endif
