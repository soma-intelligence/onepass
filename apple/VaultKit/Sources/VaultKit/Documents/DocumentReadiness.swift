import Foundation

// Papers ready to show (spec 2026-12-04 documents-ready): which items are official papers, when
// they expire, the local reminders before that day, and the check against planned trips. Pure: the
// app loads the items and owns `UNUserNotificationCenter`. Nothing here leaves the device.

/// A calendar day, as the templates store dates (no time, no time zone).
public struct PaperDay: Equatable, Hashable, Comparable, Sendable {
    public var year: Int
    public var month: Int
    public var day: Int

    public init(year: Int, month: Int, day: Int) {
        self.year = year
        self.month = month
        self.day = day
    }

    public static func < (a: PaperDay, b: PaperDay) -> Bool {
        (a.year, a.month, a.day) < (b.year, b.month, b.day)
    }

    /// `hour`:00 of this day in `calendar`'s time zone.
    public func date(hour: Int = 0, in calendar: Calendar) -> Date? {
        calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour))
    }
}

/// One paper and the day it expires.
public struct DocumentDeadline: Equatable, Sendable {
    public var itemID: String
    public var vaultID: String
    public var itemType: FfiItemType
    public var day: PaperDay

    public init(itemID: String, vaultID: String, itemType: FfiItemType, day: PaperDay) {
        self.itemID = itemID
        self.vaultID = vaultID
        self.itemType = itemType
        self.day = day
    }
}

public enum DocumentDeadlines {
    /// The paper types and the template field holding their expiry. The same ids as the core's
    /// Watchtower `EXPIRY_FIELDS` for these types (spec ruling: the table stays in Swift).
    public static let fields: [FfiItemType: String] = [
        .passport: "expiry",
        .idCard: "expiry",
        .driverLicense: "expiry",
        .membership: "expiry",
        .document: "expiry",
        .insurance: "renewal_date",
    ]

    public static func isPaper(_ type: FfiItemType) -> Bool { fields[type] != nil }

    /// The expiry day of a paper: its type's field (a month and year counts as the last day of the
    /// month), else the item's own `expires`. Nil for a type that is not a paper.
    public static func day(type: FfiItemType, sections: [FfiSection], expires: FfiDate?) -> PaperDay? {
        guard let id = fields[type] else { return nil }
        if let value = sections.lazy.flatMap(\.fields).first(where: { $0.id == id })?.value,
            let day = day(of: value)
        {
            return day
        }
        return expires.map { PaperDay(year: Int($0.year), month: Int($0.month), day: Int($0.day)) }
    }

    public static func deadline(of item: FfiItem) -> DocumentDeadline? {
        day(type: item.itemType, sections: item.sections, expires: item.expires).map {
            DocumentDeadline(itemID: item.id, vaultID: item.vaultId, itemType: item.itemType, day: $0)
        }
    }

    private static func day(of value: FfiFieldValue) -> PaperDay? {
        switch value {
        case .date(let d):
            return PaperDay(year: Int(d.year), month: Int(d.month), day: Int(d.day))
        case .monthYear(let year, let month):
            var gregorian = Calendar(identifier: .gregorian)
            gregorian.timeZone = TimeZone(identifier: "UTC")!
            guard (1...12).contains(Int(month)),
                let first = gregorian.date(from: DateComponents(year: Int(year), month: Int(month), day: 1)),
                let days = gregorian.range(of: .day, in: .month, for: first)
            else { return nil }
            return PaperDay(year: Int(year), month: Int(month), day: days.count)
        default:
            return nil
        }
    }
}

// MARK: - Reminders

/// One local reminder of a paper's expiry. Carries no item data the notification would show: the
/// app writes the type's name and a fixed sentence.
public struct DocumentReminder: Equatable, Sendable {
    public enum Kind: String, Equatable, Sendable, CaseIterable {
        case days90 = "d90"
        case days30 = "d30"
        case today = "d0"

        var daysBefore: Int {
            switch self {
            case .days90: 90
            case .days30: 30
            case .today: 0
            }
        }
    }

    public var id: String
    public var fire: Date
    public var kind: Kind
    public var itemType: FfiItemType

    public init(id: String, fire: Date, kind: Kind, itemType: FfiItemType) {
        self.id = id
        self.fire = fire
        self.kind = kind
        self.itemType = itemType
    }
}

/// The app implements this with `UNUserNotificationCenter`.
@MainActor
public protocol DocumentReminderCenter {
    func schedule(_ reminder: DocumentReminder) async
    func pendingIDs() async -> [String]
    func remove(ids: [String])
}

public enum DocumentReminders {
    public static let idPrefix = "documents.expiry."
    /// Local hour of every reminder.
    public static let hour = 9
    /// Document reminders pending at once (iOS keeps 64 per app, shared with the trips).
    public static let defaultLimit = 30

    /// The reminders of `deadline` still ahead of `now`, soonest first: 09:00 local, 90 and 30 days
    /// before the day, and on the day.
    public static func reminders(for deadline: DocumentDeadline, now: Date, calendar: Calendar) -> [DocumentReminder] {
        guard let day = deadline.day.date(hour: hour, in: calendar) else { return [] }
        return DocumentReminder.Kind.allCases.compactMap { kind in
            guard let fire = calendar.date(byAdding: .day, value: -kind.daysBefore, to: day), fire > now
            else { return nil }
            return DocumentReminder(
                id: id(for: deadline.itemID, kind: kind), fire: fire, kind: kind, itemType: deadline.itemType)
        }
    }

    /// Every paper's reminders, the soonest `limit` of them.
    public static func plan(
        _ deadlines: [DocumentDeadline], now: Date, calendar: Calendar, limit: Int = defaultLimit
    ) -> [DocumentReminder] {
        let all = deadlines.flatMap { reminders(for: $0, now: now, calendar: calendar) }
        return Array(all.sorted { ($0.fire, $0.id) < ($1.fire, $1.id) }.prefix(limit))
    }

    /// Every id an item can have scheduled.
    public static func ids(for itemID: String) -> [String] {
        DocumentReminder.Kind.allCases.map { id(for: itemID, kind: $0) }
    }

    private static func id(for itemID: String, kind: DocumentReminder.Kind) -> String {
        "\(idPrefix)\(itemID).\(kind.rawValue)"
    }
}

public enum DocumentReminderSync {
    /// Makes the pending document reminders exactly `plan`: the others of ours go, the missing ones
    /// are added, other features' notifications stay.
    @MainActor
    public static func apply(_ plan: [DocumentReminder], center: any DocumentReminderCenter) async {
        let pending = Set(await center.pendingIDs().filter { $0.hasPrefix(DocumentReminders.idPrefix) })
        let wanted = Set(plan.map(\.id))
        let stale = pending.subtracting(wanted).sorted()
        if !stale.isEmpty { center.remove(ids: stale) }
        for reminder in plan where !pending.contains(reminder.id) {
            await center.schedule(reminder)
        }
    }

    /// Removes every document reminder (sign out of the account on this device).
    @MainActor
    public static func clear(center: any DocumentReminderCenter) async {
        await apply([], center: center)
    }
}

// MARK: - Trips

/// A paper that will not do for a planned trip.
public struct TripDocumentWarning: Equatable, Sendable {
    public enum Level: Equatable, Sendable {
        /// Expired before the departure day.
        case expiresBeforeTrip
        /// Expires after the departure, before the return day.
        case expiresDuringTrip
        /// A passport valid less than six months after the return (asked by many countries).
        case underSixMonths
    }

    public var deadline: DocumentDeadline
    public var trip: TravelTrip
    public var level: Level
}

public enum TripDocumentCheck {
    /// The papers a border asks for.
    public static let types: Set<FfiItemType> = [.passport, .idCard]

    /// One warning per paper and trip not over yet, the soonest trip first. A paper is valid
    /// through its expiry day.
    public static func warnings(
        deadlines: [DocumentDeadline], trips: [TravelTrip], now: Date, calendar: Calendar
    ) -> [TripDocumentWarning] {
        let ahead = trips.filter { $0.end > now }.sorted { $0.start < $1.start }
        var out: [TripDocumentWarning] = []
        for trip in ahead {
            let start = day(of: trip.start, calendar)
            let end = day(of: trip.end, calendar)
            let sixMonths = calendar.date(byAdding: .month, value: 6, to: trip.end).map { day(of: $0, calendar) }
            for deadline in deadlines where types.contains(deadline.itemType) {
                let level: TripDocumentWarning.Level
                if deadline.day < start {
                    level = .expiresBeforeTrip
                } else if deadline.day < end {
                    level = .expiresDuringTrip
                } else if deadline.itemType == .passport, let sixMonths, deadline.day < sixMonths {
                    level = .underSixMonths
                } else {
                    continue
                }
                out.append(TripDocumentWarning(deadline: deadline, trip: trip, level: level))
            }
        }
        return out
    }

    /// The warning the item detail shows for `itemID`: its soonest trip.
    public static func first(for itemID: String, in warnings: [TripDocumentWarning]) -> TripDocumentWarning? {
        warnings.first { $0.deadline.itemID == itemID }
    }

    private static func day(of date: Date, _ calendar: Calendar) -> PaperDay {
        let c = calendar.dateComponents([.year, .month, .day], from: date)
        return PaperDay(year: c.year ?? 0, month: c.month ?? 0, day: c.day ?? 0)
    }
}

// MARK: - Present view

/// What the present view shows of a paper: the scans first, then the key fields, in the order a
/// counter reads them. Ids of the core templates.
public enum DocumentPresentation {
    public static let imageFields: [FfiItemType: [String]] = [
        .passport: ["scan", "portrait"],
        .idCard: ["scan_front", "scan_back"],
        .driverLicense: ["scan_front", "scan_back"],
        .insurance: ["certificate"],
        .document: ["files"],
        .membership: [],
    ]

    public static let keyFields: [FfiItemType: [String]] = [
        .passport: ["last_name", "first_names", "number", "nationality", "birth_date", "expiry", "issuing_country"],
        .idCard: ["last_name", "first_names", "number", "birth_date", "expiry", "country"],
        .driverLicense: ["full_name", "number", "categories", "expiry", "country"],
        .insurance: ["insurer", "policy_number", "insured", "assistance_phone", "renewal_date"],
        .membership: ["organization", "member_name", "member_number", "level", "barcode", "expiry"],
        .document: ["issuer", "document_date", "expiry"],
    ]

    /// The filled key fields of `item`, in `keyFields` order (a repeated field once per value).
    public static func fields(of item: FfiItem) -> [FfiField] {
        fields(type: item.itemType, sections: item.sections)
    }

    /// The attachments of the image fields of `item`, in order, then the item's own image files.
    public static func images(of item: FfiItem) -> [FfiAttachment] {
        imageAttachments(type: item.itemType, sections: item.sections, attachments: item.attachments)
    }

    static func fields(type: FfiItemType, sections: [FfiSection]) -> [FfiField] {
        guard let ids = keyFields[type] else { return [] }
        let all = sections.flatMap(\.fields)
        return ids.flatMap { id in all.filter { $0.id == id && !isEmpty($0.value) } }
    }

    static func fieldIDs(type: FfiItemType, sections: [FfiSection]) -> [String] {
        fields(type: type, sections: sections).map(\.id)
    }

    static func imageAttachments(
        type: FfiItemType, sections: [FfiSection], attachments: [FfiAttachment]
    ) -> [FfiAttachment] {
        let ids = imageFields[type] ?? []
        let all = sections.flatMap(\.fields)
        var out: [FfiAttachment] = []
        for id in ids {
            for field in all where field.id == id {
                if case .file(let a) = field.value, a.mime.hasPrefix("image/") { out.append(a) }
            }
        }
        for a in attachments where a.mime.hasPrefix("image/") && !out.contains(where: { $0.id == a.id }) {
            out.append(a)
        }
        return out
    }

    private static func isEmpty(_ value: FfiFieldValue) -> Bool {
        switch value {
        case .empty: true
        case .text(let v), .concealed(let v), .menu(let v): v.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .barcode(let v, _): v.isEmpty
        default: false
        }
    }
}
