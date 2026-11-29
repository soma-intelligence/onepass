import Foundation
import OnePassCore

/// Rotation of API keys and other secrets (OP-26, spec 2026-11-29-key-rotation-design.md). The
/// core makes the provider calls on a core thread, without its session lock; no call here returns
/// a secret value. A provider failure is an `FfiRotationResult` with a stable code, not a throw.
extension VaultSession {
    /// The item's rotation card, nil when it has no policy.
    public func secretRotationInfo(vaultID: String, itemID: String) async throws -> FfiRotationInfo? {
        try await read { try $0.secretRotationInfo(vaultId: vaultID, itemId: itemID) }
    }

    /// Sets the policy, or removes it (nil). The last rotation, status and history survive an edit.
    public func setSecretRotationPolicy(
        vaultID: String, itemID: String, policy: FfiRotationPolicy?
    ) async throws {
        try await write { try $0.secretRotationSetPolicy(vaultId: vaultID, itemId: itemID, policy: policy) }
    }

    /// "Rotate now". `newValue`: the key the user created at the provider, for the assisted
    /// providers (GitHub PAT, Stripe, manual); nil for the automatic ones. A failed attempt is saved
    /// too (status `failed:<code>`), so the lists reload either way.
    public func rotateSecret(vaultID: String, itemID: String, newValue: String?) async throws -> FfiRotationResult {
        try await write { try $0.secretRotationRotate(vaultId: vaultID, itemId: itemID, newValue: newValue) }
    }

    /// The user revoked replaced version `index` at the provider: its value is erased.
    public func confirmSecretRevoked(vaultID: String, itemID: String, index: UInt32) async throws {
        try await write { try $0.secretRotationConfirmRevoked(vaultId: vaultID, itemId: itemID, index: index) }
    }

    /// Rotates the automatic policies that are due and revokes the versions past their grace
    /// period (unlock, scene foreground). Best effort: nothing when locked; an error is thrown as is,
    /// without `lastError`. The lists reload when something was written.
    @discardableResult
    public func runDueSecretRotations() async throws -> FfiRotationDueSummary? {
        guard state == .unlocked else { return nil }
        let summary = try await readUnmapped { try $0.secretRotationRunDue() }
        if summary.rotated + summary.revoked + summary.manual + summary.failed > 0 {
            await reload()
            notifySync { await $0.localChangesWritten() }
        }
        return summary
    }

    /// Reminders to schedule: API credentials and rotating items whose expiry or next rotation
    /// falls within `horizonDays`. Item titles only.
    public func secretRotationReminders(horizonDays: UInt16 = 60) async throws -> [FfiRotationReminder] {
        guard state == .unlocked else { return [] }
        return try await readUnmapped { try $0.secretRotationReminders(horizonDays: horizonDays) }
    }
}

extension FfiDate {
    /// Midnight of this calendar day in `calendar`'s time zone.
    public func date(in calendar: Calendar) -> Date? {
        calendar.date(from: DateComponents(year: Int(year), month: Int(month), day: Int(day)))
    }
}

extension FfiRotationStatus {
    /// The stable failure code, nil unless the last attempt failed.
    public var failureCode: String? {
        if case .failed(let code) = self { return code }
        return nil
    }
}

/// One local reminder of a key to rotate or renew. Fires on this device only.
public struct SecretRotationReminder: Equatable, Sendable {
    public var id: String
    public var fire: Date
    public var kind: FfiRotationReminderKind
    /// The item's title (never a value).
    public var title: String
    /// The expiry or rotation day.
    public var on: Date
    public var vaultID: String
    public var itemID: String
}

/// The app implements this with `UNUserNotificationCenter`; VaultKit only says what to schedule.
@MainActor
public protocol SecretRotationReminderCenter {
    func schedule(_ reminder: SecretRotationReminder) async
    func remove(ids: [String])
    /// Ids of the rotation reminders this device has pending.
    func pendingIDs() async -> [String]
}

public enum SecretRotationReminders {
    public static let idPrefix = "rotation."
    /// Hour of the day a reminder fires, in the owner's time zone.
    public static let hour = 9

    /// The notifications to have pending: one per reminder whose day is not past, at 9:00 on its
    /// notify day, or at the next 9:00 when that has gone by (a key inside its warning window gets
    /// one reminder a day until its day, as long as the app is opened).
    public static func plan(_ reminders: [FfiRotationReminder], now: Date, calendar: Calendar) -> [SecretRotationReminder] {
        let today = calendar.startOfDay(for: now)
        return reminders.compactMap { r -> SecretRotationReminder? in
            guard let on = r.on.date(in: calendar), on >= today,
                let notifyDay = r.notifyOn.date(in: calendar),
                var fire = calendar.date(bySettingHour: hour, minute: 0, second: 0, of: notifyDay)
            else { return nil }
            if fire <= now {
                guard let next = calendar.nextDate(
                    after: now, matching: DateComponents(hour: hour, minute: 0, second: 0),
                    matchingPolicy: .nextTime)
                else { return nil }
                fire = next
            }
            guard calendar.startOfDay(for: fire) <= on else { return nil }
            return SecretRotationReminder(
                id: id(itemID: r.itemId, kind: r.kind), fire: fire, kind: r.kind, title: r.title, on: on,
                vaultID: r.vaultId, itemID: r.itemId)
        }
        .sorted { $0.fire < $1.fire }
    }

    /// Replaces this device's pending rotation reminders by `planned`.
    @MainActor
    public static func apply(_ planned: [SecretRotationReminder], to center: any SecretRotationReminderCenter) async {
        let keep = Set(planned.map(\.id))
        let stale = await center.pendingIDs().filter { $0.hasPrefix(idPrefix) && !keep.contains($0) }
        if !stale.isEmpty { center.remove(ids: stale) }
        for reminder in planned { await center.schedule(reminder) }
    }

    static func id(itemID: String, kind: FfiRotationReminderKind) -> String {
        switch kind {
        case .expiry: "\(idPrefix)\(itemID).expiry"
        case .rotation: "\(idPrefix)\(itemID).rotation"
        }
    }
}
