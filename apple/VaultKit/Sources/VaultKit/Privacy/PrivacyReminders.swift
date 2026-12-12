import Foundation
import OnePassCore

/// One local reminder of a privacy request: the day its answer is due, or its outer limit.
/// Fires on this device only; the text names no broker and no address (a lock screen shows it).
public struct PrivacyReminder: Equatable, Sendable {
    public enum Kind: String, Equatable, Sendable {
        case optOutDue = "opt_out_due"
        case replyDue = "reply_due"
        case outerLimit = "outer_limit"
    }

    public var id: String
    public var fire: Date
    public var kind: Kind

    public init(id: String, fire: Date, kind: Kind) {
        self.id = id
        self.fire = fire
        self.kind = kind
    }
}

/// The app implements this with `UNUserNotificationCenter` (`UNCalendarNotificationTrigger` at
/// the reminder's date); VaultKit only says what to schedule.
@MainActor
public protocol PrivacyReminderCenter {
    func schedule(_ reminder: PrivacyReminder) async
    func remove(ids: [String])
}

public enum PrivacyReminders {
    /// Reminders fire at 10:00 local time on the due day.
    public static let hour = 10

    /// The reminders of one tracked request still ahead of `now`, soonest first. Only sent,
    /// open requests have any.
    public static func reminders(for request: FfiPrivacyRequest, now: Date, calendar: Calendar) -> [PrivacyReminder] {
        guard let sentAt = request.sentAt, isOpen(request.status) else { return [] }
        let sent = Date(timeIntervalSince1970: TimeInterval(sentAt))
        let parts = calendar.dateComponents([.year, .month, .day], from: sent)
        guard let y = parts.year, let m = parts.month, let d = parts.day,
            let deadlines = try? privacyDeadlines(law: request.law, sent: String(format: "%04d-%02d-%02d", y, m, d))
        else { return [] }
        return deadlines.compactMap { deadline -> PrivacyReminder? in
            guard let kind = PrivacyReminder.Kind(rawValue: deadline.kind),
                let day = day(deadline.due, calendar: calendar),
                let fire = calendar.date(bySettingHour: hour, minute: 0, second: 0, of: day)
            else { return nil }
            return PrivacyReminder(id: id(request.id, kind), fire: fire, kind: kind)
        }
        .filter { $0.fire > now }
        .sorted { $0.fire < $1.fire }
    }

    /// Every id a request can have scheduled, so a changed or removed request clears them all.
    public static func ids(for requestID: String) -> [String] {
        [PrivacyReminder.Kind.optOutDue, .replyDue, .outerLimit].map { id(requestID, $0) }
    }

    static func id(_ requestID: String, _ kind: PrivacyReminder.Kind) -> String {
        "privacy.request.\(requestID).\(kind.rawValue)"
    }

    static func isOpen(_ status: FfiPrivacyStatus) -> Bool {
        switch status {
        case .sent, .acknowledged, .needsConfirmation: true
        case .draft, .completed, .refused, .closed: false
        }
    }

    static func day(_ text: String, calendar: Calendar) -> Date? {
        let parts = text.split(separator: "-").compactMap { Int($0) }
        guard parts.count == 3 else { return nil }
        return calendar.date(from: DateComponents(year: parts[0], month: parts[1], day: parts[2]))
    }

    /// Reschedules every request: clears the ids of all of them, then schedules what is ahead.
    @MainActor
    public static func sync(_ requests: [FfiPrivacyRequest], center: some PrivacyReminderCenter, now: Date, calendar: Calendar) async {
        center.remove(ids: requests.flatMap { ids(for: $0.id) })
        for request in requests {
            for reminder in reminders(for: request, now: now, calendar: calendar) {
                await center.schedule(reminder)
            }
        }
    }

    /// The notification title: neutral, never a broker name.
    public static var title: String {
        String(localized: "privacy.reminder.title", bundle: VaultKitStrings.bundle)
    }

    public static func body(_ kind: PrivacyReminder.Kind) -> String {
        switch kind {
        case .optOutDue, .replyDue:
            String(localized: "privacy.reminder.due", bundle: VaultKitStrings.bundle)
        case .outerLimit:
            String(localized: "privacy.reminder.outerLimit", bundle: VaultKitStrings.bundle)
        }
    }
}
