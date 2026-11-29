import Foundation
import UserNotifications
import VaultKit

/// Expiry and rotation reminders of API keys as local notifications of this device (OP-26, spec
/// 2026-11-29 section 5): a calendar trigger each, identifiers `rotation.<item>.expiry` and
/// `.rotation`. Only when the user allows notifications; asked once, when a first rule is saved.
/// The text names the item by its title, never a value.
@MainActor
struct SystemSecretRotationReminderCenter: SecretRotationReminderCenter {
    func schedule(_ reminder: SecretRotationReminder) async {
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
        else { return }
        let day = reminder.on.formatted(date: .abbreviated, time: .omitted)
        let content = UNMutableNotificationContent()
        switch reminder.kind {
        case .expiry:
            content.title = String(localized: "rotation.reminder.expiry.title")
            content.body = String(localized: "rotation.reminder.expiry.body \(reminder.title) \(day)")
        case .rotation:
            content.title = String(localized: "rotation.reminder.rotation.title")
            content.body = String(localized: "rotation.reminder.rotation.body \(reminder.title) \(day)")
        }
        content.sound = .default
        content.interruptionLevel = .active
        content.threadIdentifier = "rotation"
        content.userInfo = ["vault_id": reminder.vaultID, "item_id": reminder.itemID]
        let components = Calendar.current.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: reminder.fire)
        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
        let request = UNNotificationRequest(identifier: reminder.id, content: content, trigger: trigger)
        try? await center.add(request)
    }

    func remove(ids: [String]) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
    }

    func pendingIDs() async -> [String] {
        await UNUserNotificationCenter.current().pendingNotificationRequests().map(\.identifier)
    }

    /// Asks for notifications when the user has not answered yet; nothing otherwise.
    static func askOnce() async {
        let center = UNUserNotificationCenter.current()
        guard await center.notificationSettings().authorizationStatus == .notDetermined else { return }
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
    }
}
