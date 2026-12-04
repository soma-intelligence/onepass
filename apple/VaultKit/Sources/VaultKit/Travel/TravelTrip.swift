import Foundation

/// A trip the owner planned, read from the calendar, or noticed at an airport. Lives only in
/// `TravelPlaces` (the local encrypted file): never synced, never sent.
public struct TravelTrip: Codable, Equatable, Sendable, Identifiable {
    public enum Source: String, Codable, Sendable {
        case manual, calendar, airport
    }

    public var id: UUID
    public var start: Date
    public var end: Date
    public var source: Source
    /// The owner agreed to enter Travel Mode on its own before the border.
    public var autoEnter: Bool
    /// The calendar event this trip came from, so a rescan does not add it twice.
    public var calendarEventID: String?
    /// The one automatic attempt of this trip was made (success or not).
    public var autoTried: Bool

    public init(
        id: UUID = UUID(), start: Date, end: Date, source: Source = .manual, autoEnter: Bool = false,
        calendarEventID: String? = nil, autoTried: Bool = false
    ) {
        self.id = id
        self.start = start
        self.end = end
        self.source = source
        self.autoEnter = autoEnter
        self.calendarEventID = calendarEventID
        self.autoTried = autoTried
    }

    // Written by hand (review finding M3): `id`, `start` and `end` are the trip; every other field
    // falls back to its default, so a file from another build opens with its trips instead of
    // failing and being forgotten with the places it learned.
    private enum CodingKeys: String, CodingKey {
        case id, start, end, source, autoEnter, calendarEventID, autoTried
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        start = try c.decode(Date.self, forKey: .start)
        end = try c.decode(Date.self, forKey: .end)
        source = (try? c.decodeIfPresent(Source.self, forKey: .source)) ?? .manual
        autoEnter = (try? c.decodeIfPresent(Bool.self, forKey: .autoEnter)) ?? false
        calendarEventID = try? c.decodeIfPresent(String.self, forKey: .calendarEventID)
        autoTried = (try? c.decodeIfPresent(Bool.self, forKey: .autoTried)) ?? false
    }
}

/// One element of a list that may fail to decode without failing the list.
struct Lossy<Value: Decodable>: Decodable {
    let value: Value?
    init(from decoder: Decoder) throws { value = try? Value(from: decoder) }
}
