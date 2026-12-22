import Foundation
import UserNotifications
import VaultKit
import os

/// The expiry reminders of the papers (spec 2026-12-04 documents-ready, section 3.2): after an
/// unlock and whenever the items change, the papers of the primary account are read, and the
/// pending `documents.expiry.` notifications are made to match `DocumentReminders.plan`. Local
/// notifications of this device only; nothing is sent anywhere.
@MainActor
final class DocumentReminderScheduler {
    private static let askedKey = "onepass.documents.notificationsAsked"
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "documents")

    private let center: any DocumentReminderCenter
    private let defaults: UserDefaults
    private var pending: Task<Void, Never>?

    init(center: any DocumentReminderCenter = SystemDocumentReminderCenter(), defaults: UserDefaults = .standard) {
        self.center = center
        self.defaults = defaults
    }

    /// Recomputes the reminders a moment later (a sync burst runs once). Locked: nothing changes,
    /// the pending reminders stay (they hold no secret).
    func refresh(_ session: VaultSession) {
        pending?.cancel()
        pending = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            await self?.run(session)
        }
    }

    /// A paper with an expiry date was saved: the notification permission is asked once (never on
    /// launch), then the reminders follow.
    func paperSaved(_ item: FfiItem, session: VaultSession) {
        guard DocumentDeadlines.deadline(of: item) != nil else { return }
        if !defaults.bool(forKey: Self.askedKey) {
            defaults.set(true, forKey: Self.askedKey)
            Task {
                let center = UNUserNotificationCenter.current()
                if await center.notificationSettings().authorizationStatus == .notDetermined {
                    _ = try? await center.requestAuthorization(options: [.alert, .sound])
                }
                self.refresh(session)
            }
        } else {
            refresh(session)
        }
    }

    /// The account was deleted from this device: every document reminder goes.
    func clear() {
        pending?.cancel()
        pending = nil
        let center = center
        Task { await DocumentReminderSync.clear(center: center) }
    }

    private func run(_ session: VaultSession) async {
        guard session.state == .unlocked else { return }
        let deadlines = await Self.deadlines(session)
        guard !Task.isCancelled, session.state == .unlocked else { return }
        let plan = DocumentReminders.plan(deadlines, now: .now, calendar: .current)
        await DocumentReminderSync.apply(plan, center: center)
    }

    /// The papers of `session` that count: not trashed, not archived, not hidden by Travel Mode,
    /// not in a vault hidden on this device (spec ruling: a hidden paper keeps no reminder).
    static func deadlines(_ session: VaultSession) async -> [DocumentDeadline] {
        let hidden = session.hiddenVaultIDs
        let papers = session.summaries.filter {
            DocumentDeadlines.isPaper($0.itemType) && $0.trashedAt == nil && !$0.archived && !$0.travelHidden
                && !hidden.contains($0.vaultId)
        }
        var out: [DocumentDeadline] = []
        for summary in papers {
            guard !Task.isCancelled else { break }
            do {
                // Not `loadItem`: it counts as an opening, and every paper would fill Récents.
                let item = try await session.storedItem(vaultID: summary.vaultId, itemID: summary.id)
                if let deadline = DocumentDeadlines.deadline(of: item) { out.append(deadline) }
            } catch {
                log.error("paper not read for its reminder")
            }
        }
        return out
    }
}

/// `DocumentReminderCenter` on `UNUserNotificationCenter`: one calendar trigger per reminder, only
/// when notifications are already allowed. The text names the type of paper and nothing else: it
/// shows on the lock screen (no title, number, name or date).
@MainActor
struct SystemDocumentReminderCenter: DocumentReminderCenter {
    func schedule(_ reminder: DocumentReminder) async {
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
        else { return }
        let content = UNMutableNotificationContent()
        content.title = CoreLabels.typeName(reminder.itemType)
        content.body = Self.body(reminder.kind)
        content.sound = .default
        content.threadIdentifier = "documents.expiry"
        content.interruptionLevel = .active
        let components = Calendar.current.dateComponents(
            [.year, .month, .day, .hour, .minute, .second], from: reminder.fire)
        let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
        try? await center.add(UNNotificationRequest(identifier: reminder.id, content: content, trigger: trigger))
    }

    func pendingIDs() async -> [String] {
        await UNUserNotificationCenter.current().pendingNotificationRequests().map(\.identifier)
    }

    func remove(ids: [String]) {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
    }

    static func body(_ kind: DocumentReminder.Kind) -> String {
        switch kind {
        case .days90: String(localized: "documents.reminder.days90.body")
        case .days30: String(localized: "documents.reminder.days30.body")
        case .today: String(localized: "documents.reminder.today.body")
        }
    }
}
