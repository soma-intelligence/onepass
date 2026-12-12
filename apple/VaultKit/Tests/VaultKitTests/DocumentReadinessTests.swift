import Foundation
import Testing

@testable import VaultKit

/// Papers ready to show (spec 2026-12-04 documents-ready): deadlines, reminders, the trip check.
@Suite("DocumentReadiness")
struct DocumentReadinessTests {
    private var paris: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Europe/Paris")!
        return c
    }

    private func date(_ y: Int, _ m: Int, _ d: Int, _ h: Int = 12, _ min: Int = 0) -> Date {
        paris.date(from: DateComponents(year: y, month: m, day: d, hour: h, minute: min))!
    }

    /// The core's template of `type` with `values` set by field id.
    private func sections(_ type: FfiItemType, _ values: [String: FfiFieldValue]) -> [FfiSection] {
        var sections = template(itemType: type)
        for s in sections.indices {
            for f in sections[s].fields.indices {
                if let v = values[sections[s].fields[f].id] { sections[s].fields[f].value = v }
            }
        }
        return sections
    }

    private func day(_ y: Int32, _ m: UInt8, _ d: UInt8) -> FfiFieldValue {
        .date(value: FfiDate(year: y, month: m, day: d))
    }

    private func deadline(_ id: String, _ type: FfiItemType, _ y: Int, _ m: Int, _ d: Int) -> DocumentDeadline {
        DocumentDeadline(itemID: id, vaultID: "v", itemType: type, day: PaperDay(year: y, month: m, day: d))
    }

    // MARK: - Deadlines

    @Test func passportExpiryField() {
        let d = DocumentDeadlines.day(
            type: .passport, sections: sections(.passport, ["expiry": day(2031, 5, 12)]), expires: nil)
        #expect(d == PaperDay(year: 2031, month: 5, day: 12))
    }

    @Test func insuranceUsesRenewalDate() {
        let d = DocumentDeadlines.day(
            type: .insurance, sections: sections(.insurance, ["renewal_date": day(2027, 1, 1)]), expires: nil)
        #expect(d == PaperDay(year: 2027, month: 1, day: 1))
    }

    @Test func monthYearIsLastDayOfMonth() {
        let d = DocumentDeadlines.day(
            type: .membership, sections: sections(.membership, ["expiry": .monthYear(year: 2028, month: 2)]),
            expires: nil)
        #expect(d == PaperDay(year: 2028, month: 2, day: 29))
    }

    @Test func itemExpiresIsTheFallback() {
        let d = DocumentDeadlines.day(
            type: .driverLicense, sections: sections(.driverLicense, [:]),
            expires: FfiDate(year: 2030, month: 7, day: 4))
        #expect(d == PaperDay(year: 2030, month: 7, day: 4))
    }

    @Test func fieldWinsOverItemExpires() {
        let d = DocumentDeadlines.day(
            type: .idCard, sections: sections(.idCard, ["expiry": day(2033, 3, 9)]),
            expires: FfiDate(year: 2030, month: 1, day: 1))
        #expect(d == PaperDay(year: 2033, month: 3, day: 9))
    }

    @Test func otherTypesHaveNoDeadline() {
        for type in [FfiItemType.vehicle, .subscription, .socialSecurityNumber, .medicalRecord, .creditCard, .login] {
            #expect(!DocumentDeadlines.isPaper(type))
            let d = DocumentDeadlines.day(
                type: type, sections: template(itemType: type), expires: FfiDate(year: 2030, month: 1, day: 1))
            #expect(d == nil)
        }
        for type in [FfiItemType.passport, .idCard, .driverLicense, .insurance, .membership, .document] {
            #expect(DocumentDeadlines.isPaper(type))
        }
    }

    @Test func everyPaperFieldExistsInItsTemplate() {
        for (type, id) in DocumentDeadlines.fields {
            let ids = template(itemType: type).flatMap(\.fields).map(\.id)
            #expect(ids.contains(id), "\(type) has no field \(id)")
        }
    }

    // MARK: - Reminders

    @Test func ninetyThirtyAndTheDay() {
        let d = deadline("p1", .passport, 2027, 6, 30)
        let r = DocumentReminders.reminders(for: d, now: date(2026, 12, 4), calendar: paris)
        #expect(r.map(\.kind) == [.days90, .days30, .today])
        #expect(r[0].fire == date(2027, 4, 1, 9))
        #expect(r[1].fire == date(2027, 5, 31, 9))
        #expect(r[2].fire == date(2027, 6, 30, 9))
        #expect(r.map(\.id) == DocumentReminders.ids(for: "p1"))
        #expect(r[0].id == "documents.expiry.p1.d90")
        #expect(r.allSatisfy { $0.itemType == .passport })
    }

    @Test func pastRemindersDropped() {
        let d = deadline("p1", .passport, 2027, 1, 10)
        let r = DocumentReminders.reminders(for: d, now: date(2026, 12, 4), calendar: paris)
        #expect(r.map(\.kind) == [.days30, .today])
        let expired = DocumentReminders.reminders(
            for: deadline("p2", .idCard, 2026, 12, 1), now: date(2026, 12, 4), calendar: paris)
        #expect(expired.isEmpty)
        // The day itself, after 09:00: nothing left.
        let today = DocumentReminders.reminders(
            for: deadline("p3", .idCard, 2026, 12, 4), now: date(2026, 12, 4, 10), calendar: paris)
        #expect(today.isEmpty)
    }

    @Test func planKeepsTheSoonestUpToTheLimit() {
        let deadlines = (1...20).map { deadline("i\($0)", .document, 2027, 1 + $0 % 12, 1 + $0) }
        let plan = DocumentReminders.plan(deadlines, now: date(2026, 12, 4), calendar: paris, limit: 30)
        #expect(plan.count == 30)
        #expect(plan.map(\.fire) == plan.map(\.fire).sorted())
        let all = deadlines.flatMap { DocumentReminders.reminders(for: $0, now: date(2026, 12, 4), calendar: paris) }
        #expect(plan.last!.fire <= all.map(\.fire).sorted()[29])
        #expect(DocumentReminders.defaultLimit == 30)
    }

    // MARK: - Sync with the center

    @MainActor
    final class FakeCenter: DocumentReminderCenter {
        var pending: [String] = []
        var scheduled: [DocumentReminder] = []
        var removed: [String] = []

        func schedule(_ reminder: DocumentReminder) async {
            scheduled.append(reminder)
            pending.append(reminder.id)
        }

        func pendingIDs() async -> [String] { pending }

        func remove(ids: [String]) {
            removed += ids
            pending.removeAll { ids.contains($0) }
        }
    }

    @MainActor
    @Test func syncReplacesOnlyDocumentReminders() async {
        let center = FakeCenter()
        center.pending = ["travel.trip.X.eve", "documents.expiry.old.d30", "documents.expiry.p1.d90"]
        let plan = DocumentReminders.reminders(
            for: deadline("p1", .passport, 2027, 6, 30), now: date(2026, 12, 4), calendar: paris)
        await DocumentReminderSync.apply(plan, center: center)
        #expect(center.removed == ["documents.expiry.old.d30"])
        // Already pending: not added twice.
        #expect(center.scheduled.map(\.id) == ["documents.expiry.p1.d30", "documents.expiry.p1.d0"])
        #expect(Set(center.pending) == Set(["travel.trip.X.eve"]).union(plan.map(\.id)))
        // A second run changes nothing.
        center.scheduled = []
        center.removed = []
        await DocumentReminderSync.apply(plan, center: center)
        #expect(center.scheduled.isEmpty && center.removed.isEmpty)
    }

    @MainActor
    @Test func clearRemovesEveryDocumentReminder() async {
        let center = FakeCenter()
        center.pending = ["travel.trip.X.go", "documents.expiry.a.d0", "documents.expiry.b.d90"]
        await DocumentReminderSync.clear(center: center)
        #expect(center.pending == ["travel.trip.X.go"])
    }

    // MARK: - Trip check

    private func trip(_ start: Date, _ end: Date) -> TravelTrip { TravelTrip(start: start, end: end) }

    @Test func passportExpiringBeforeTheTrip() {
        let t = trip(date(2027, 3, 12, 8), date(2027, 3, 20, 18))
        let w = TripDocumentCheck.warnings(
            deadlines: [deadline("p", .passport, 2027, 3, 1)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(w.count == 1)
        #expect(w.first?.level == .expiresBeforeTrip)
        #expect(w.first?.trip.id == t.id)
        #expect(w.first?.deadline.itemID == "p")
    }

    @Test func idCardExpiringDuringTheTrip() {
        let t = trip(date(2027, 3, 12, 8), date(2027, 3, 20, 18))
        let w = TripDocumentCheck.warnings(
            deadlines: [deadline("c", .idCard, 2027, 3, 15)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(w.map(\.level) == [.expiresDuringTrip])
    }

    @Test func expiryOnTheReturnDayIsStillValid() {
        let t = trip(date(2027, 3, 12, 8), date(2027, 3, 20, 18))
        let w = TripDocumentCheck.warnings(
            deadlines: [deadline("c", .idCard, 2027, 3, 20)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(w.isEmpty)
    }

    @Test func passportUnderSixMonthsAfterReturn() {
        let t = trip(date(2027, 3, 12, 8), date(2027, 3, 20, 18))
        let p = TripDocumentCheck.warnings(
            deadlines: [deadline("p", .passport, 2027, 8, 1)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(p.map(\.level) == [.underSixMonths])
        // An ID card has no six month rule.
        let c = TripDocumentCheck.warnings(
            deadlines: [deadline("c", .idCard, 2027, 8, 1)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(c.isEmpty)
        // Six months and more: fine.
        let ok = TripDocumentCheck.warnings(
            deadlines: [deadline("p", .passport, 2027, 9, 21)], trips: [t], now: date(2026, 12, 4), calendar: paris)
        #expect(ok.isEmpty)
    }

    @Test func pastTripsAndOtherPapersIgnored() {
        let past = trip(date(2026, 10, 1, 8), date(2026, 10, 9, 18))
        let soon = trip(date(2027, 2, 1, 8), date(2027, 2, 5, 18))
        let w = TripDocumentCheck.warnings(
            deadlines: [deadline("p", .passport, 2026, 10, 3), deadline("d", .driverLicense, 2027, 1, 1)],
            trips: [past, soon], now: date(2026, 12, 4), calendar: paris)
        #expect(w.map(\.trip.id) == [soon.id])
        #expect(w.map(\.deadline.itemID) == ["p"])
    }

    @Test func soonestTripFirstAndOnePerTripAndPaper() {
        let later = trip(date(2027, 6, 1, 8), date(2027, 6, 9, 18))
        let sooner = trip(date(2027, 2, 1, 8), date(2027, 2, 5, 18))
        let w = TripDocumentCheck.warnings(
            deadlines: [deadline("p", .passport, 2027, 1, 15)], trips: [later, sooner], now: date(2026, 12, 4),
            calendar: paris)
        #expect(w.map(\.trip.id) == [sooner.id, later.id])
        #expect(w.allSatisfy { $0.level == .expiresBeforeTrip })
        #expect(TripDocumentCheck.first(for: "p", in: w)?.trip.id == sooner.id)
        #expect(TripDocumentCheck.first(for: "other", in: w) == nil)
    }

    // MARK: - Present view

    @Test func presentationIdsExistInTheirTemplates() {
        for (type, ids) in DocumentPresentation.keyFields.merging(DocumentPresentation.imageFields, uniquingKeysWith: +) {
            let all = template(itemType: type).flatMap(\.fields).map(\.id)
            for id in ids { #expect(all.contains(id), "\(type) has no field \(id)") }
        }
        #expect(Set(DocumentPresentation.keyFields.keys) == Set(DocumentDeadlines.fields.keys))
    }

    @Test func presentationKeepsFilledKeyFieldsInOrder() {
        let s = sections(.passport, [
            "number": .concealed(value: "12AB34567"), "last_name": .text(value: "Durand"),
            "first_names": .text(value: "  "), "expiry": day(2031, 5, 12),
            "scan": .file(value: FfiAttachment(id: "a1", name: "scan.jpg", size: 10, mime: "image/jpeg")),
            "portrait": .file(value: FfiAttachment(id: "a2", name: "p.pdf", size: 10, mime: "application/pdf")),
        ])
        let ids = DocumentPresentation.fieldIDs(type: .passport, sections: s)
        #expect(ids == ["last_name", "number", "expiry"])
        let images = DocumentPresentation.imageAttachments(
            type: .passport, sections: s,
            attachments: [
                FfiAttachment(id: "a1", name: "scan.jpg", size: 10, mime: "image/jpeg"),
                FfiAttachment(id: "a3", name: "extra.png", size: 10, mime: "image/png"),
                FfiAttachment(id: "a4", name: "notes.txt", size: 10, mime: "text/plain"),
            ])
        #expect(images.map(\.id) == ["a1", "a3"])
    }
}
