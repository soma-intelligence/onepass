import Foundation
import Testing

@testable import GlanceKit

private let start = Date(timeIntervalSince1970: 2_000_000_000)
private let trip = TravelActivityTrip(
    id: UUID(uuidString: "7A3E1C2B-0000-4000-8000-00000000A11E")!, start: start,
    end: start.addingTimeInterval(7 * 86_400))

private func input(
    at offset: TimeInterval, from base: Date = start, travelling: Bool = false, hidden: Int = 0,
    departureOffset: Int? = nil, currentOffset: Int = 60, trips: [TravelActivityTrip] = [trip]
) -> TravelActivityPlanner.Input {
    TravelActivityPlanner.Input(
        now: base.addingTimeInterval(offset), trips: trips, travelling: travelling, hiddenCount: hidden,
        activeSince: travelling ? start.addingTimeInterval(-1800) : nil, departureOffsetMinutes: departureOffset,
        currentOffsetMinutes: currentOffset)
}

@Suite struct TravelActivityPlannerTests {
    @Test func nothingBeforeTheWindow() {
        #expect(TravelActivityPlanner.decide(input(at: -3 * 3600 - 1)) == nil)
    }

    @Test func upcomingThenSoon() {
        let early = TravelActivityPlanner.decide(input(at: -2 * 3600 - 40 * 60))
        #expect(early?.state.phase == .upcoming)
        #expect(early?.leg == .departure)
        #expect(early?.state.departure == start)
        #expect(early?.state.action == .enter)
        let soon = TravelActivityPlanner.decide(input(at: -45 * 60))
        #expect(soon?.state.phase == .soon)
    }

    @Test func missedDepartureStillOffersActiver() {
        #expect(TravelActivityPlanner.decide(input(at: 3600))?.state.phase == .soon)
        #expect(TravelActivityPlanner.decide(input(at: 2 * 3600)) == nil)
    }

    @Test func activeKeepsTheHiddenCount() {
        let decision = TravelActivityPlanner.decide(
            input(at: -1800, travelling: true, hidden: 4, departureOffset: 60, currentOffset: 60))
        #expect(decision?.state.phase == .active)
        #expect(decision?.state.hiddenCount == 4)
        #expect(decision?.state.action == nil)
        #expect(decision?.state.utcOffsetMinutes == nil)
    }

    @Test func newTimeZoneAfterLanding() {
        let decision = TravelActivityPlanner.decide(
            input(at: 12 * 3600, travelling: true, hidden: 4, departureOffset: 0, currentOffset: 540))
        #expect(decision?.state.phase == .newTimeZone)
        #expect(decision?.state.utcOffsetMinutes == 540)
        #expect(decision?.state.shiftMinutes == 540)
        // A day after departure the trip shows nothing until it ends.
        #expect(TravelActivityPlanner.decide(input(at: 25 * 3600, travelling: true, hidden: 4)) == nil)
    }

    @Test func backHomeOffersDesactiver() {
        let decision = TravelActivityPlanner.decide(input(at: 3600, from: trip.end, travelling: true, hidden: 4))
        #expect(decision?.leg == .back)
        #expect(decision?.state.phase == .backHome)
        #expect(decision?.state.action == .exit)
        #expect(TravelActivityPlanner.decide(input(at: 13 * 3600, from: trip.end, travelling: true)) == nil)
        // Travel Mode already off at the end: nothing to say.
        #expect(TravelActivityPlanner.decide(input(at: 3600, from: trip.end)) == nil)
    }

    @Test func returnWinsOverTheNextDeparture() {
        let next = TravelActivityTrip(id: UUID(), start: trip.end.addingTimeInterval(3600), end: trip.end + 86_400 * 3)
        let decision = TravelActivityPlanner.decide(
            input(at: 1800, from: trip.end, travelling: true, hidden: 4, trips: [next, trip]))
        #expect(decision?.trip == trip)
        #expect(decision?.leg == .back)
    }

    @Test func alertsOnlyOnTheThreeEvents() {
        #expect(TravelActivityPlanner.alerts(from: .upcoming, to: .soon))
        #expect(TravelActivityPlanner.alerts(from: .active, to: .newTimeZone))
        #expect(TravelActivityPlanner.alerts(from: nil, to: .backHome))
        #expect(!TravelActivityPlanner.alerts(from: .soon, to: .soon))
        #expect(!TravelActivityPlanner.alerts(from: .hiding, to: .active))
        #expect(!TravelActivityPlanner.alerts(from: .backHome, to: .restored))
    }

    @Test func hidingStepsAtMostFour() {
        #expect(TravelActivityPlanner.hidingSteps(leaving: 0) == [])
        #expect(TravelActivityPlanner.hidingSteps(leaving: 2) == [1, 2])
        #expect(TravelActivityPlanner.hidingSteps(leaving: 4) == [1, 2, 3, 4])
        #expect(TravelActivityPlanner.hidingSteps(leaving: 9) == [2, 5, 7, 9])
    }
}

@Suite struct TravelActivityStateTests {
    @Test func departureProgress() {
        let state = TravelActivityState(phase: .upcoming, departure: start, hiddenCount: 0)
        #expect(state.departureProgress(now: start.addingTimeInterval(-3 * 3600)) == 0)
        #expect(abs(state.departureProgress(now: start.addingTimeInterval(-45 * 60)) - 0.75) < 0.0001)
        #expect(state.departureProgress(now: start.addingTimeInterval(60)) == 1)
        let active = TravelActivityState(phase: .active, departure: start, hiddenCount: 4)
        #expect(active.departureProgress(now: start.addingTimeInterval(-3 * 3600)) == 1)
    }

    @Test func hiddenProgress() {
        let state = TravelActivityState(phase: .hiding, departure: start, hiddenCount: 2)
        #expect(state.hiddenProgress(leaving: 4) == 0.5)
        #expect(state.hiddenProgress(leaving: 0) == 0)
    }

    @Test func offsets() {
        #expect(TravelOffsetFormat.utc(540) == "UTC+9")
        #expect(TravelOffsetFormat.utc(-210) == "UTC-3:30")
        #expect(TravelOffsetFormat.utc(0) == "UTC")
        #expect(TravelOffsetFormat.shift(540) == "+9 h")
        #expect(TravelOffsetFormat.shift(-60) == "-1 h")
    }

    @Test func codableRoundTrip() throws {
        let state = TravelActivityState(
            phase: .newTimeZone, departure: start, hiddenCount: 4, activeSince: start, utcOffsetMinutes: 540,
            shiftMinutes: 480)
        let data = try JSONEncoder().encode(state)
        #expect(try JSONDecoder().decode(TravelActivityState.self, from: data) == state)
    }
}

@Suite(.serialized) struct GlanceInsightsTests {
    private func store() -> (GlanceInsightsStore, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        return (GlanceInsightsStore(directory: dir), dir)
    }

    private let tint = GlanceTint(red: 1, green: 0.23, blue: 0.19)

    @Test func scoreAndPlanAreKeptApart() throws {
        let (store, dir) = store()
        defer { try? FileManager.default.removeItem(at: dir) }
        let t0 = Date(timeIntervalSince1970: 1_000)
        try store.update(now: t0) { $0.score = 58 }
        let plan = GlancePlan(
            steps: [GlancePlan.Step(id: "leaks", title: "Changer 3 mots de passe exposés", symbol: "shield", tint: tint)],
            done: 0)
        try store.update(now: t0 + 10) { $0.plan = plan }
        let read = try #require(store.read())
        #expect(read.score == 58)
        #expect(read.plan == plan)
        #expect(read.updatedAt == t0 + 10)
        // The same values again: nothing written.
        try store.update(now: t0 + 20) { $0.score = 58 }
        #expect(store.read()?.updatedAt == t0 + 10)
        store.clear()
        #expect(store.read() == nil)
    }

    @Test func planNextAndBounds() {
        let steps = (0..<3).map { GlancePlan.Step(id: "\($0)", title: "s\($0)", symbol: "key", tint: tint) }
        #expect(GlancePlan(steps: steps, done: 1).next?.id == "1")
        #expect(GlancePlan(steps: steps, done: 9).done == 3)
        #expect(GlancePlan(steps: steps, done: 3).next == nil)
        #expect(GlancePlan(steps: steps, done: 3).finished)
        #expect(GlancePlan(steps: steps, done: -2).done == 0)
    }

    @Test func headlines() {
        #expect(GlanceInsights.Headline(score: 58) == .attention)
        #expect(GlanceInsights.Headline(score: 60) == .almost)
        #expect(GlanceInsights.Headline(score: 94) == .good)
    }
}
