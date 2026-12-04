import EventKit
import Foundation
import VaultKit

/// How far the calendar may be read (spec 2026-11-14 phase B, section 6).
enum TravelCalendarAccess: Equatable {
    case notDetermined, granted, denied
}

/// The calendar as `TravelDetection` sees it: read only, and only what `CalendarEventInfo` holds.
@MainActor
protocol TravelCalendarSource {
    var access: TravelCalendarAccess { get }
    /// Asks the system once (the prompt names `NSCalendarsFullAccessUsageDescription`).
    func requestAccess() async -> Bool
    /// The events that start in `from ..< to`, every calendar.
    func events(from: Date, to: Date) -> [CalendarEventInfo]
}

/// EventKit, on this device only: no account, no network, nothing written back to the calendar.
@MainActor
struct SystemTravelCalendar: TravelCalendarSource {
    private let store = EKEventStore()

    var access: TravelCalendarAccess {
        switch EKEventStore.authorizationStatus(for: .event) {
        case .fullAccess: .granted
        case .notDetermined: .notDetermined
        // Write-only access reads nothing: it counts as refused.
        default: .denied
        }
    }

    func requestAccess() async -> Bool {
        (try? await store.requestFullAccessToEvents()) ?? false
    }

    func events(from: Date, to: Date) -> [CalendarEventInfo] {
        guard access == .granted else { return [] }
        let predicate = store.predicateForEvents(withStart: from, end: to, calendars: nil)
        return store.events(matching: predicate).compactMap { event in
            guard let id = event.eventIdentifier, let start = event.startDate, let end = event.endDate else { return nil }
            return CalendarEventInfo(
                id: id, title: event.title ?? "", start: start, end: end, isAllDay: event.isAllDay,
                timeZoneOffset: event.timeZone?.secondsFromGMT(for: start),
                hasLocation: event.structuredLocation?.geoLocation != nil)
        }
    }
}
