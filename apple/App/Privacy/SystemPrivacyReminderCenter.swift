import Foundation
import UserNotifications
import VaultKit

/// The privacy request reminders as local notifications of this device (spec 6.2): a calendar
/// trigger each, identifiers `privacy.request.<id>.<kind>`, a neutral text that names no broker.
/// Only when the user already allows notifications.
@MainActor
struct SystemPrivacyReminderCenter: PrivacyReminderCenter {
    func schedule(_ reminder: PrivacyReminder) async {
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
        else { return }
        let content = UNMutableNotificationContent()
        content.title = PrivacyReminders.title
        content.body = PrivacyReminders.body(reminder.kind)
        content.sound = .default
        content.interruptionLevel = .active
        let components = Calendar.current.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: reminder.fire)
        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
        try? await center.add(UNNotificationRequest(identifier: reminder.id, content: content, trigger: trigger))
    }

    func remove(ids: [String]) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
    }
}
