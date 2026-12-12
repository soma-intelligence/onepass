import Foundation

#if os(iOS) && canImport(ActivityKit)
import ActivityKit
#endif

/// The Travel Mode trip as a Live Activity (spec motion-onboarding/cleon, "Live Activity: Travel
/// Mode trip"): the countdown to the border, the vaults hiding one by one, the new time zone,
/// back home. It never carries a vault name, a place or a destination (HIG: nothing sensitive on
/// the Lock Screen; trips and places stay in the encrypted travel file on the device).

/// What changes during the activity (`ActivityAttributes.ContentState`).
public struct TravelActivityState: Codable, Hashable, Sendable {
    public enum Phase: String, Codable, Sendable, CaseIterable {
        /// More than an hour before departure.
        case upcoming
        /// Less than an hour before departure: the alert phase.
        case soon
        /// Travel Mode is being turned on: `hiddenCount` climbs to the vaults leaving.
        case hiding
        /// Travel Mode on.
        case active
        /// Travel Mode on, in another time zone than at departure.
        case newTimeZone
        /// The trip is over and Travel Mode is still on: "De retour ?".
        case backHome
        /// Travel Mode off again: every vault visible. The activity ends.
        case restored
    }

    public var phase: Phase
    /// Drives `Text(timerInterval:)`, so the countdown ticks with no update.
    public var departure: Date
    /// Vaults off this device.
    public var hiddenCount: Int
    public var activeSince: Date?
    /// The new time zone's offset from UTC, in minutes (only after a change).
    public var utcOffsetMinutes: Int?
    /// The new time zone's offset from the departure one, in minutes (only after a change).
    public var shiftMinutes: Int?

    public init(
        phase: Phase, departure: Date, hiddenCount: Int, activeSince: Date? = nil,
        utcOffsetMinutes: Int? = nil, shiftMinutes: Int? = nil
    ) {
        self.phase = phase
        self.departure = departure
        self.hiddenCount = hiddenCount
        self.activeSince = activeSince
        self.utcOffsetMinutes = utcOffsetMinutes
        self.shiftMinutes = shiftMinutes
    }

    /// The phases that offer a button, and which one.
    public enum Action: String, Codable, Sendable {
        case enter
        case exit
    }

    public var action: Action? {
        switch phase {
        case .upcoming, .soon: .enter
        case .backHome: .exit
        case .hiding, .active, .newTimeZone, .restored: nil
        }
    }

    /// Departure progress for the bar: 0 three hours before, 1 at departure and after.
    public func departureProgress(now: Date) -> Double {
        switch phase {
        case .upcoming, .soon:
            let left = departure.timeIntervalSince(now)
            return min(1, max(0, 1 - left / TravelActivityPlanner.lead))
        default:
            return 1
        }
    }

    /// Share of the leaving vaults already off the device.
    public func hiddenProgress(leaving: Int) -> Double {
        guard leaving > 0 else { return 0 }
        return min(1, Double(hiddenCount) / Double(leaving))
    }
}

/// "UTC+9", "UTC-3:30", "UTC" from minutes.
public enum TravelOffsetFormat {
    public static func utc(_ minutes: Int) -> String {
        guard minutes != 0 else { return "UTC" }
        return "UTC" + signed(minutes)
    }

    /// "+9 h", "-3:30 h" for the shift from the departure zone.
    public static func shift(_ minutes: Int) -> String {
        signed(minutes) + " h"
    }

    private static func signed(_ minutes: Int) -> String {
        let sign = minutes < 0 ? "-" : "+"
        let value = abs(minutes)
        let hours = value / 60
        let rest = value % 60
        return rest == 0 ? "\(sign)\(hours)" : "\(sign)\(hours):\(String(format: "%02d", rest))"
    }
}

/// A planned trip as the planner needs it: dates only.
public struct TravelActivityTrip: Equatable, Sendable {
    public var id: UUID
    public var start: Date
    public var end: Date

    public init(id: UUID, start: Date, end: Date) {
        self.id = id
        self.start = start
        self.end = end
    }
}

/// Which activity a trip has and what it shows, from the trip dates and the Travel Mode state.
/// Pure, so the app's controller only starts, updates and ends what this returns.
public enum TravelActivityPlanner {
    /// The activity starts three hours before departure (the same time as the "go" reminder).
    public static let lead: TimeInterval = 3 * 3600
    /// Under an hour: the countdown turns orange and the island expands once.
    public static let soon: TimeInterval = 3600
    /// After departure the trip keeps its activity for a day while Travel Mode is on, so a landing
    /// in a new time zone can still show it.
    public static let afterDeparture: TimeInterval = 24 * 3600
    /// Without Travel Mode, the departure activity stays two hours past departure ("Activer").
    public static let missedDeparture: TimeInterval = 2 * 3600
    /// "De retour ?" waits twelve hours after the trip's end.
    public static let returnWindow: TimeInterval = 12 * 3600
    /// The Lock Screen keeps the restored activity this long (NOTES: end with `.after(now + 30 min)`).
    public static let restoredDismissal: TimeInterval = 30 * 60

    /// One activity per trip and leg: a dismissed one is never started again for the same leg.
    public enum Leg: String, Codable, Sendable {
        case departure
        /// Landed in another time zone after the departure activity ended.
        case timeZone
        case back
    }

    public struct Input: Sendable {
        public var now: Date
        public var trips: [TravelActivityTrip]
        public var travelling: Bool
        /// Vaults off the device now.
        public var hiddenCount: Int
        public var activeSince: Date?
        /// The offset when the trip's activity started (`nil`: no departure seen yet).
        public var departureOffsetMinutes: Int?
        public var currentOffsetMinutes: Int

        public init(
            now: Date, trips: [TravelActivityTrip], travelling: Bool, hiddenCount: Int, activeSince: Date?,
            departureOffsetMinutes: Int?, currentOffsetMinutes: Int
        ) {
            self.now = now
            self.trips = trips
            self.travelling = travelling
            self.hiddenCount = hiddenCount
            self.activeSince = activeSince
            self.departureOffsetMinutes = departureOffsetMinutes
            self.currentOffsetMinutes = currentOffsetMinutes
        }
    }

    public struct Decision: Equatable, Sendable {
        public var trip: TravelActivityTrip
        public var leg: Leg
        public var state: TravelActivityState

        public init(trip: TravelActivityTrip, leg: Leg, state: TravelActivityState) {
            self.trip = trip
            self.leg = leg
            self.state = state
        }
    }

    /// The activity to show now, or `nil` (none, or end the one shown). A trip whose return window
    /// is open wins over a later one's departure.
    public static func decide(_ input: Input) -> Decision? {
        let now = input.now
        for trip in input.trips.sorted(by: { $0.start < $1.start }) {
            // Back home: the trip is over and the vaults are still away.
            if input.travelling, now >= trip.end, now < trip.end + returnWindow {
                return Decision(
                    trip: trip, leg: .back,
                    state: TravelActivityState(
                        phase: .backHome, departure: trip.start, hiddenCount: input.hiddenCount,
                        activeSince: input.activeSince))
            }
            guard now >= trip.start - lead, now < trip.end else { continue }
            if input.travelling {
                guard now < trip.start + afterDeparture else { continue }
                let shift = input.departureOffsetMinutes.map { input.currentOffsetMinutes - $0 } ?? 0
                let moved = shift != 0
                return Decision(
                    trip: trip, leg: .departure,
                    state: TravelActivityState(
                        phase: moved ? .newTimeZone : .active, departure: trip.start,
                        hiddenCount: input.hiddenCount, activeSince: input.activeSince,
                        utcOffsetMinutes: moved ? input.currentOffsetMinutes : nil,
                        shiftMinutes: moved ? shift : nil))
            }
            guard now < trip.start + missedDeparture else { continue }
            let phase: TravelActivityState.Phase = trip.start.timeIntervalSince(now) <= soon ? .soon : .upcoming
            return Decision(
                trip: trip, leg: .departure,
                state: TravelActivityState(phase: phase, departure: trip.start, hiddenCount: 0))
        }
        return nil
    }

    /// The phases worth an alert (the island expands, the Lock Screen lights up) when entered.
    public static func alerts(from old: TravelActivityState.Phase?, to new: TravelActivityState.Phase) -> Bool {
        guard old != new else { return false }
        switch new {
        case .soon, .newTimeZone, .backHome: return true
        case .upcoming, .hiding, .active, .restored: return false
        }
    }

    /// The hiding steps shown while Travel Mode turns on: one update per vault, at most four, all
    /// within two seconds (Live Activity animations last 2 s or less).
    public static func hidingSteps(leaving: Int) -> [Int] {
        guard leaving > 0 else { return [] }
        let count = min(4, leaving)
        return (1...count).map { step in Int((Double(leaving) * Double(step) / Double(count)).rounded()) }
    }
}

#if os(iOS) && canImport(ActivityKit)
/// Static for the whole activity. No vault names and no destination, ever.
public struct TravelActivityAttributes: ActivityAttributes, Sendable {
    public typealias ContentState = TravelActivityState

    /// `TravelTrip.id`, as text for the intents' parameter.
    public var tripID: String
    public var tripStart: Date
    public var tripEnd: Date
    /// Every vault on this device when the activity started.
    public var vaultCount: Int
    /// The vaults that leave in Travel Mode (the rest stay visible).
    public var leavingCount: Int

    public init(tripID: String, tripStart: Date, tripEnd: Date, vaultCount: Int, leavingCount: Int) {
        self.tripID = tripID
        self.tripStart = tripStart
        self.tripEnd = tripEnd
        self.vaultCount = vaultCount
        self.leavingCount = leavingCount
    }
}
#endif

/// The buttons of the activity run in the app process (`LiveActivityIntent`): the app sets this
/// handler at launch. In the widget extension it stays `nil`.
@MainActor
public enum TravelActivityActions {
    public static var handler: (@MainActor (TravelActivityState.Action, String) async -> Void)?
}
