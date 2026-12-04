import Foundation
import Testing

@testable import VaultKit

@Suite("Flight matcher (calendar, phase B)")
struct FlightMatcherTests {
    static let now = Date(timeIntervalSince1970: 1_800_000_000)
    static let day: TimeInterval = 86_400

    func event(
        _ title: String, id: String? = nil, in days: Double = 3, hours: Double = 2, offset: Int? = nil,
        location: Bool = false, allDay: Bool = false
    ) -> CalendarEventInfo {
        let start = Self.now.addingTimeInterval(days * Self.day)
        return CalendarEventInfo(
            id: id ?? title, title: title, start: start, end: start.addingTimeInterval(hours * 3600),
            isAllDay: allDay, timeZoneOffset: offset, hasLocation: location)
    }

    func proposal(_ events: [CalendarEventInfo], places: TravelPlaces = TravelPlaces()) -> FlightProposal? {
        FlightMatcher.proposal(places, events: events, now: Self.now, currentOffset: 3600)
    }

    // MARK: Rules

    @Test func twoAirportCodesAreAFlight() {
        #expect(FlightMatcher.isFlight(event("CDG - JFK"), currentOffset: 3600))
        #expect(FlightMatcher.isFlight(event("Paris CDG → New York JFK"), currentOffset: 3600))
        #expect(FlightMatcher.isFlight(event("LHR/NRT"), currentOffset: 3600))
    }

    @Test func oneCodeOrUnknownCodesAreNot() {
        #expect(!FlightMatcher.isFlight(event("Rendez-vous CDG"), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(event("ZZZ - QQQ"), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(event("CDG CDG"), currentOffset: 3600))
        // Lowercase is a word, not a code.
        #expect(!FlightMatcher.isFlight(event("jfk lax"), currentOffset: 3600))
    }

    @Test func flightNumberNeedsAFlightWordInEveryLanguage() {
        for title in ["Vol AF 1234", "Flight BA117", "Vuelo IB 6251", "Volo AZ 318", "Flug LH 400"] {
            #expect(FlightMatcher.isFlight(event(title), currentOffset: 3600), "\(title)")
        }
        // A number without the word, a word without the number.
        #expect(!FlightMatcher.isFlight(event("AF 1234"), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(event("Vol de nuit"), currentOffset: 3600))
    }

    @Test func lookAlikesAreNotFlights() {
        for title in ["Volley le mardi", "Volontariat A1 12", "Flighty app 12 3", "Dîner 20 12", "Volume 4"] {
            #expect(!FlightMatcher.isFlight(event(title), currentOffset: 3600), "\(title)")
        }
    }

    @Test func foreignTimeZoneWithAPlaceIsAFlight() {
        #expect(FlightMatcher.isFlight(event("Départ", offset: -18_000, location: true), currentOffset: 3600))
        // Same zone, no place, floating, or all day: not.
        #expect(!FlightMatcher.isFlight(event("Départ", offset: 3600, location: true), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(event("Départ", offset: -18_000, location: false), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(event("Départ", offset: nil, location: true), currentOffset: 3600))
        #expect(!FlightMatcher.isFlight(
            event("Départ", offset: -18_000, location: true, allDay: true), currentOffset: 3600))
    }

    @Test func aStayIsFound() {
        let stay = event("Hôtel Le Marais", in: 4, hours: 72, location: true)
        let found = proposal([stay])
        #expect(found?.eventID == "Hôtel Le Marais")
        // The stay's own end is the return.
        #expect(found?.end == stay.end)
        // One night short or no place: not a stay.
        #expect(proposal([event("Hotel du coin", hours: 3, location: true)]) == nil)
        #expect(proposal([event("Hotel du coin", hours: 48)]) == nil)
    }

    // MARK: Proposal

    @Test func nothingWithoutFlights() {
        #expect(proposal([]) == nil)
        #expect(proposal([event("Réunion équipe")]) == nil)
    }

    @Test func firstFlightWinsAndTheNextOneIsTheReturn() throws {
        let out = event("CDG - JFK", in: 5)
        let back = event("JFK - CDG", in: 12)
        let found = try #require(proposal([back, out]))
        #expect(found.eventID == "CDG - JFK")
        #expect(found.start == out.start)
        #expect(found.end == back.end)
    }

    @Test func noReturnFlightMeansAWeek() throws {
        let out = event("CDG - JFK", in: 5)
        let found = try #require(proposal([out]))
        #expect(found.end == out.start.addingTimeInterval(7 * Self.day))
    }

    @Test func onlyTheNext30Days() {
        #expect(proposal([event("CDG - JFK", in: 31)]) == nil)
        #expect(proposal([event("CDG - JFK", in: 29)]) != nil)
        // Already over.
        #expect(proposal([event("CDG - JFK", in: -2)]) == nil)
    }

    @Test func seenEventsAreNotOfferedAgain() throws {
        var places = TravelPlaces()
        let out = event("CDG - JFK", in: 5)
        let next = event("LHR - DXB", in: 9)
        #expect(try #require(proposal([out, next], places: places)).eventID == "CDG - JFK")
        FlightMatcher.markSeen(&places, eventID: "CDG - JFK")
        #expect(try #require(proposal([out, next], places: places)).eventID == "LHR - DXB")
        FlightMatcher.markSeen(&places, eventID: "LHR - DXB")
        #expect(proposal([out, next], places: places) == nil)
    }

    @Test func aFlightThatIsAlreadyATripIsSkipped() {
        var places = TravelPlaces()
        let out = event("CDG - JFK", in: 5)
        places.trips = [FlightMatcher.trip(from: FlightProposal(eventID: "CDG - JFK", start: out.start, end: out.end))]
        #expect(proposal([out], places: places) == nil)
        // A trip the owner typed by hand around the flight counts too.
        places.trips = [TravelTrip(start: out.start.addingTimeInterval(-3600), end: out.start.addingTimeInterval(5 * Self.day))]
        #expect(proposal([out], places: places) == nil)
    }

    @Test func proposalBecomesACalendarTrip() {
        let trip = FlightMatcher.trip(
            from: FlightProposal(eventID: "ev9", start: Self.now, end: Self.now.addingTimeInterval(Self.day)))
        #expect(trip.source == .calendar)
        #expect(trip.calendarEventID == "ev9")
        #expect(!trip.autoEnter)
    }

    // MARK: Memory

    @Test func seenIdsAreCapped() {
        var places = TravelPlaces()
        for i in 0..<300 { FlightMatcher.markSeen(&places, eventID: "e\(i)") }
        #expect(places.seenEventIDs.count == FlightMatcher.maxSeen)
        #expect(places.seenEventIDs.contains("e299"))
    }

    @Test func scanRunsOncePerDay() {
        var places = TravelPlaces()
        #expect(FlightMatcher.scanDue(places, now: Self.now))
        FlightMatcher.scanned(&places, now: Self.now)
        #expect(!FlightMatcher.scanDue(places, now: Self.now.addingTimeInterval(3600)))
        #expect(FlightMatcher.scanDue(places, now: Self.now.addingTimeInterval(Self.day + 1)))
        // A clock set back does not freeze the scan.
        #expect(FlightMatcher.scanDue(places, now: Self.now.addingTimeInterval(-3600)))
    }

    @Test func noReplyKeepsNothingButTheId() throws {
        // What is stored after "Non": the id, never the title.
        var places = TravelPlaces()
        let e = event("Vol AF 1234 vers Tokyo", id: "ek-1")
        let found = try #require(proposal([e]))
        TravelPlanner.answerNo(
            &places, reason: .flightFound(eventID: found.eventID, start: found.start, end: found.end),
            timeZone: .gmt, now: Self.now)
        let json = String(decoding: try JSONEncoder().encode(places), as: UTF8.self)
        #expect(json.contains("ek-1"))
        #expect(!json.contains("Tokyo"))
        #expect(!json.contains("AF 1234"))
    }
}
