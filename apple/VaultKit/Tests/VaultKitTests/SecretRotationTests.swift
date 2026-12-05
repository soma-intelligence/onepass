import Foundation
import Testing

@testable import VaultKit

/// Rotation of API keys (OP-26): the session wrapper, the hidden rotation sections and the plan of
/// local reminders. Only the manual provider without a verification URL rotates here: it makes no
/// network call. Every value is fake.
@MainActor
@Suite struct SecretRotationTests {
    private func unlocked(_ h: SessionHarness) async throws -> VaultSession {
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "Camille", mode: .personal)
        session.profileWriteDelay = .zero
        return session
    }

    private func apiKey(_ session: VaultSession, _ title: String, key: String) async throws -> FfiItem {
        var item = try session.newItem(type: .apiCredential, vaultID: session.allVaults[0].id)
        item.title = title
        for s in item.sections.indices {
            for f in item.sections[s].fields.indices {
                switch item.sections[s].fields[f].id {
                case "service": item.sections[s].fields[f].value = .text(value: "Example")
                case "key": item.sections[s].fields[f].value = .concealed(value: key)
                default: break
                }
            }
        }
        return try await session.save(item)
    }

    private func manualPolicy(every: UInt16? = 30) -> FfiRotationPolicy {
        FfiRotationPolicy(
            provider: .manual, adminItemId: nil, field: "key", intervalDays: every, warnDays: 7, graceDays: 0,
            keyId: nil, params: [])
    }

    private func keyValue(_ item: FfiItem) -> String? {
        for field in item.sections.flatMap(\.fields) where field.id == "key" {
            if case .concealed(let value) = field.value { return value }
        }
        return nil
    }

    @Test func manualRotationRoundTrip() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = try await unlocked(h)
        let item = try await apiKey(session, "Vendor", key: "FAKE-OLD-0001")
        #expect(try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id) == nil)

        try await session.setSecretRotationPolicy(vaultID: item.vaultId, itemID: item.id, policy: manualPolicy())
        let info = try #require(try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id))
        #expect(!info.automatic)
        #expect(info.status == .never)
        #expect(info.nextDue != nil)

        // Assisted: no value, nothing changes.
        let refused = try await session.rotateSecret(vaultID: item.vaultId, itemID: item.id, newValue: nil)
        #expect(!refused.ok)
        #expect(refused.errorCode == "needs_value")

        let done = try await session.rotateSecret(vaultID: item.vaultId, itemID: item.id, newValue: "FAKE-NEW-0002")
        #expect(done.ok)
        #expect(done.oldKey == .manual)
        #expect(!String(describing: done).contains("FAKE-"))
        let saved = try await session.loadItem(vaultID: item.vaultId, itemID: item.id)
        #expect(keyValue(saved) == "FAKE-NEW-0002")

        let after = try #require(try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id))
        #expect(after.status == .manualRevoke)
        #expect(after.history.count == 1)
        #expect(after.history[0].valueKept)
        try await session.confirmSecretRevoked(vaultID: item.vaultId, itemID: item.id, index: after.history[0].index)
        let revoked = try #require(try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id))
        #expect(revoked.status == .ok)
        #expect(!revoked.history[0].valueKept)

        // Nothing due: the due pass writes nothing.
        let summary = try #require(try await session.runDueSecretRotations())
        #expect(summary.rotated == 0 && summary.failed == 0)

        let reminders = try await session.secretRotationReminders(horizonDays: 60)
        #expect(reminders.map(\.itemId) == [item.id])
        #expect(reminders.first?.kind == .rotation)

        try await session.setSecretRotationPolicy(vaultID: item.vaultId, itemID: item.id, policy: nil)
        #expect(try await session.secretRotationInfo(vaultID: item.vaultId, itemID: item.id) == nil)
        await session.waitForSyncNotifications()
    }

    @Test func rotationSectionsStayOutOfTheEditor() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = try await unlocked(h)
        let item = try await apiKey(session, "Vendor", key: "FAKE-OLD-0001")
        try await session.setSecretRotationPolicy(vaultID: item.vaultId, itemID: item.id, policy: manualPolicy())
        _ = try await session.rotateSecret(vaultID: item.vaultId, itemID: item.id, newValue: "FAKE-NEW-0002")
        let saved = try await session.loadItem(vaultID: item.vaultId, itemID: item.id)
        let ids = saved.sections.map(\.id)
        #expect(ids.contains("secret_rotation"))
        #expect(ids.contains { $0.hasPrefix("secret_rotation_prev_") })

        var draft = ItemDraft(item: saved)
        #expect(!draft.freeSectionIDs.contains { ItemDraft.isRotationSection($0) })
        #expect(!draft.editableTemplateSections.contains { ItemDraft.isRotationSection($0.id) })
        #expect(!draft.isFreeSection("secret_rotation"))
        // A free section added and moved leaves the rotation sections in the item.
        let added = draft.addSection(label: "Notes")
        draft.moveFreeSection(from: draft.freeSectionIDs.count - 1, to: 0)
        #expect(draft.freeSectionIDs.first == added)
        draft.removeSection(id: "secret_rotation")
        #expect(draft.item.sections.contains { $0.id == "secret_rotation" })
        #expect(draft.item.sections.filter { ItemDraft.isRotationSection($0.id) }.count == 2)
    }

    @Test func reminderPlanFiresAtNineAndSkipsPastDays() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "Europe/Paris"))
        let now = try #require(calendar.date(from: DateComponents(year: 2026, month: 11, day: 29, hour: 15)))
        func reminder(_ id: String, on: (Int, Int, Int), notify: (Int, Int, Int)) -> FfiRotationReminder {
            FfiRotationReminder(
                itemId: id, vaultId: "v", title: "Key \(id)", kind: .expiry,
                on: FfiDate(year: Int32(on.0), month: UInt8(on.1), day: UInt8(on.2)),
                notifyOn: FfiDate(year: Int32(notify.0), month: UInt8(notify.1), day: UInt8(notify.2)))
        }
        let plan = SecretRotationReminders.plan(
            [
                reminder("later", on: (2026, 12, 20), notify: (2026, 12, 13)),
                reminder("window", on: (2026, 12, 2), notify: (2026, 11, 29)),
                reminder("past", on: (2026, 11, 28), notify: (2026, 11, 28)),
                reminder("today", on: (2026, 11, 29), notify: (2026, 11, 29)),
            ], now: now, calendar: calendar)
        #expect(plan.map(\.itemID) == ["window", "later"])
        let hour = calendar.component(.hour, from: plan[0].fire)
        #expect(hour == SecretRotationReminders.hour)
        #expect(calendar.component(.day, from: plan[0].fire) == 30)
        #expect(calendar.component(.day, from: plan[1].fire) == 13)
        #expect(plan[0].id == "rotation.window.expiry")
    }

    @Test func applyRemovesOnlyStaleRotationReminders() async {
        final class Center: SecretRotationReminderCenter {
            var pending = ["rotation.a.expiry", "rotation.b.rotation", "travel.trip.x.eve"]
            var removed: [String] = []
            var scheduled: [String] = []
            func schedule(_ reminder: SecretRotationReminder) async { scheduled.append(reminder.id) }
            func remove(ids: [String]) { removed += ids }
            func pendingIDs() async -> [String] { pending }
        }
        let center = Center()
        let keep = SecretRotationReminder(
            id: "rotation.a.expiry", fire: .now, kind: .expiry, title: "A", on: .now, vaultID: "v", itemID: "a")
        await SecretRotationReminders.apply([keep], to: center)
        #expect(center.removed == ["rotation.b.rotation"])
        #expect(center.scheduled == ["rotation.a.expiry"])
    }
}
