import Foundation

/// What the matcher may know about one calendar event. The app copies exactly these fields out of
/// EventKit and nothing else: no notes, no attendees, no location text. The title is read here and
/// dropped; only `id` and the dates ever reach the local travel file.
public struct CalendarEventInfo: Equatable, Sendable {
    public var id: String
    public var title: String
    public var start: Date
    public var end: Date
    public var isAllDay: Bool
    /// UTC offset (seconds) of the event's own time zone at its start, `nil` for a floating event.
    public var timeZoneOffset: Int?
    /// The event has a structured (map) location.
    public var hasLocation: Bool

    public init(
        id: String, title: String, start: Date, end: Date, isAllDay: Bool = false, timeZoneOffset: Int? = nil,
        hasLocation: Bool = false
    ) {
        self.id = id
        self.title = title
        self.start = start
        self.end = end
        self.isAllDay = isAllDay
        self.timeZoneOffset = timeZoneOffset
        self.hasLocation = hasLocation
    }
}

/// A flight or a stay found in the calendar, ready to become a trip after the owner says yes.
public struct FlightProposal: Equatable, Sendable {
    public var eventID: String
    public var start: Date
    public var end: Date

    public init(eventID: String, start: Date, end: Date) {
        self.eventID = eventID
        self.start = start
        self.end = end
    }
}

/// Spec 2026-11-14 section 6 and its phase B addendum: which calendar events look like a flight (or
/// a stay abroad). Pure: no EventKit, no clock, no I/O.
public enum FlightMatcher {
    /// How far ahead the calendar is read.
    public static let horizon: TimeInterval = 30 * 86_400
    /// A found trip with no later flight lasts this long, the owner edits it.
    public static let defaultLength: TimeInterval = 7 * 86_400
    /// One scan per day.
    public static let scanInterval: TimeInterval = 86_400
    /// `seenEventIDs` keeps at most this many ids.
    public static let maxSeen = 256

    // MARK: Rules

    /// Words that make "AF 1234" a flight number rather than a street number.
    static let flightWords = ["vol", "flight", "vuelo", "volo", "flug", "航班", "항공편"]
    /// Words of a stay (hotel, rental) in the app's languages.
    static let stayWords = [
        "hotel", "hôtel", "hostel", "airbnb", "check-in", "check in", "alojamiento", "hospedaje", "albergo",
        "séjour", "stay", "unterkunft", "호텔", "酒店",
    ]

    // Two letters or digits with at least one letter, an optional space, one to four digits.
    private static let flightNumber = try! NSRegularExpression(
        pattern: #"(?<![A-Za-z0-9])(?:[A-Z][A-Z0-9]|[0-9][A-Z])\s?[0-9]{1,4}(?![A-Za-z0-9])"#)
    private static let codeToken = try! NSRegularExpression(pattern: #"(?<![A-Za-z])[A-Z]{3}(?![A-Za-z])"#)

    /// Rule 1: two different known airport codes in the title ("CDG - JFK").
    static func hasTwoAirportCodes(_ title: String) -> Bool {
        let whole = NSRange(title.startIndex..., in: title)
        var found = Set<String>()
        codeToken.enumerateMatches(in: title, range: whole) { match, _, _ in
            guard let match, let range = Range(match.range, in: title) else { return }
            let code = String(title[range])
            if IATACodes.known.contains(code) { found.insert(code) }
        }
        return found.count >= 2
    }

    /// Rule 2: a flight number and a flight word.
    static func hasFlightNumberAndWord(_ title: String) -> Bool {
        let whole = NSRange(title.startIndex..., in: title)
        guard flightNumber.firstMatch(in: title, range: whole) != nil else { return false }
        return containsWord(title, in: flightWords)
    }

    /// A word of `words` stands alone in `text` (so "Volley" is not "vol").
    static func containsWord(_ text: String, in words: [String]) -> Bool {
        let lower = text.lowercased()
        for word in words {
            var from = lower.startIndex
            while let range = lower.range(of: word, range: from..<lower.endIndex) {
                let before = range.lowerBound == lower.startIndex ? nil : lower[lower.index(before: range.lowerBound)]
                let after = range.upperBound == lower.endIndex ? nil : lower[range.upperBound]
                let isCJK = word.unicodeScalars.contains { $0.value > 0x2E80 }
                if isCJK || (!(before?.isLetter ?? false) && !(after?.isLetter ?? false)) { return true }
                from = range.upperBound
            }
        }
        return false
    }

    /// Rule 3: another time zone than the device's, and a place on the map.
    static func hasForeignTimeZone(_ event: CalendarEventInfo, currentOffset: Int) -> Bool {
        guard let offset = event.timeZoneOffset, event.hasLocation, !event.isAllDay else { return false }
        return offset != currentOffset
    }

    /// A stay: a stay word, at least one night, and a place on the map or another time zone.
    static func isStay(_ event: CalendarEventInfo, currentOffset: Int) -> Bool {
        guard containsWord(event.title, in: stayWords) else { return false }
        guard event.end.timeIntervalSince(event.start) >= 20 * 3600 else { return false }
        return event.hasLocation || (event.timeZoneOffset.map { $0 != currentOffset } ?? false)
    }

    public static func isFlight(_ event: CalendarEventInfo, currentOffset: Int) -> Bool {
        hasTwoAirportCodes(event.title) || hasFlightNumberAndWord(event.title)
            || hasForeignTimeZone(event, currentOffset: currentOffset)
    }

    // MARK: Proposal

    /// The scan runs at most once a day.
    public static func scanDue(_ places: TravelPlaces, now: Date) -> Bool {
        guard let last = places.lastCalendarScan else { return true }
        let elapsed = now.timeIntervalSince1970 - last
        // A clock set back counts as due, a day later does too.
        return elapsed >= scanInterval || elapsed < 0
    }

    /// The scan happened (found something or not).
    public static func scanned(_ places: inout TravelPlaces, now: Date) {
        places.lastCalendarScan = now.timeIntervalSince1970
    }

    /// The first flight or stay not seen yet in the next 30 days, with the return it implies: the next
    /// flight after it, the end of the stay, else a week later. Never an event already offered, one
    /// that already is a trip, or one inside a trip the owner planned.
    public static func proposal(
        _ places: TravelPlaces, events: [CalendarEventInfo], now: Date, currentOffset: Int
    ) -> FlightProposal? {
        let limit = now.addingTimeInterval(horizon)
        let tripEventIDs = Set(places.trips.compactMap(\.calendarEventID))
        let candidates =
            events
            .filter { $0.end > now && $0.start <= limit && $0.end > $0.start }
            .filter { isFlight($0, currentOffset: currentOffset) || isStay($0, currentOffset: currentOffset) }
            .sorted { $0.start < $1.start }
        let fresh = candidates.first { event in
            !places.seenEventIDs.contains(event.id) && !tripEventIDs.contains(event.id)
                && !places.trips.contains { event.start >= $0.start.addingTimeInterval(-86_400) && event.start < $0.end }
        }
        guard let first = fresh else { return nil }
        let end: Date
        if isStay(first, currentOffset: currentOffset), !isFlight(first, currentOffset: currentOffset) {
            end = first.end
        } else if let back = candidates.first(where: {
            $0.id != first.id && $0.start >= first.end && isFlight($0, currentOffset: currentOffset)
        }) {
            end = back.end
        } else {
            end = first.start.addingTimeInterval(defaultLength)
        }
        return FlightProposal(eventID: first.id, start: first.start, end: max(end, first.end))
    }

    /// "Non" or "Plus tard": this event is never offered again.
    public static func markSeen(_ places: inout TravelPlaces, eventID: String) {
        places.seenEventIDs.insert(eventID)
        // A set has no order: when full, any older id may go. The scan window is 30 days, so an
        // evicted id comes back at worst once, when its event is still ahead.
        while places.seenEventIDs.count > maxSeen, let drop = places.seenEventIDs.first(where: { $0 != eventID }) {
            places.seenEventIDs.remove(drop)
        }
    }

    /// The trip a "Oui" prefills: the dates of the proposal, tied to its event.
    public static func trip(from proposal: FlightProposal) -> TravelTrip {
        TravelTrip(start: proposal.start, end: proposal.end, source: .calendar, calendarEventID: proposal.eventID)
    }
}
