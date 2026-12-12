#if os(iOS)
import ActivityKit
import Foundation
import GlanceKit
import VaultKit
import os

/// Starts, updates and ends the Travel Mode Live Activity from the planned trips and the Travel
/// Mode state (`TravelActivityPlanner` decides, this only applies). Everything happens on the
/// device: no push token. The activity carries counts, times and a time zone, never a vault name
/// or a destination.
@MainActor
final class TravelActivityController {
    static let shared = TravelActivityController()

    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "travel-activity")
    /// Legs already shown ("<trip id>.<leg>"): a dismissed activity is never started again.
    private static let legsKey = "onepass.travel.activity.legs"
    /// The UTC offset in minutes when each trip's activity started, to notice a new time zone.
    private static let offsetsKey = "onepass.travel.activity.departureOffsets"
    /// Counts known at the last unlock, for an update while the vault is locked.
    private static let countsKey = "onepass.travel.activity.counts"

    private weak var model: AppModel?
    private let defaults: UserDefaults
    /// Set while Travel Mode turns on: the hiding steps own the activity until they end.
    private var hiding: Task<Void, Never>?
    private var timeZoneObserver: (any NSObjectProtocol)?
    private var syncing: Task<Void, Never>?
    private var resyncNeeded = false

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Called once by `AppModel.start()`.
    func start(model: AppModel) {
        guard self.model == nil else { return }
        self.model = model
        timeZoneObserver = NotificationCenter.default.addObserver(
            forName: .NSSystemTimeZoneDidChange, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { TravelActivityController.shared.sync() }
        }
        sync()
    }

    // MARK: - Sync

    /// Recomputes the activity. Coalesced: a burst of changes runs one pass after the current one.
    func sync() {
        guard hiding == nil else { return }
        if syncing != nil {
            resyncNeeded = true
            return
        }
        syncing = Task { [weak self] in
            guard let self else { return }
            repeat {
                resyncNeeded = false
                await apply()
            } while resyncNeeded
            syncing = nil
        }
    }

    /// Travel Mode just turned on with `hidden` vaults off the device: the count climbs in up to
    /// four updates within 2 s, then the activity shows Travel Mode on.
    func travelEntered(hidden: Int) {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        hiding?.cancel()
        hiding = Task { [weak self] in
            guard let self else { return }
            if let activity = self.activity() {
                var state = activity.content.state
                state.phase = .hiding
                for step in [0] + TravelActivityPlanner.hidingSteps(leaving: hidden) {
                    guard !Task.isCancelled else { break }
                    state.hiddenCount = step
                    await Self.update(
                        id: activity.id, ActivityContent(state: state, staleDate: activity.content.staleDate), alert: nil)
                    try? await Task.sleep(for: .milliseconds(400))
                }
            }
            self.hiding = nil
            self.sync()
        }
    }

    private func apply() async {
        guard let model, ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        let session = model.session
        var counts = storedCounts
        if session.state == .unlocked {
            counts = await currentCounts(session) ?? counts
            storedCounts = counts
        }
        let travelling = model.travel.travelActive
        let trips = model.travel.trips.map { TravelActivityTrip(id: $0.id, start: $0.start, end: $0.end) }
        let now = Date.now
        let offset = TimeZone.current.secondsFromGMT(for: now) / 60
        let current = activity()
        var input = TravelActivityPlanner.Input(
            now: now, trips: trips, travelling: travelling, hiddenCount: travelling ? counts.hidden : 0,
            activeSince: counts.activeSince, departureOffsetMinutes: nil, currentOffsetMinutes: offset)
        var decision = TravelActivityPlanner.decide(input)
        // The time zone is compared with the one this trip's activity started in.
        if let trip = decision?.trip, let departure = offsets[trip.id.uuidString] {
            input.departureOffsetMinutes = departure
            decision = TravelActivityPlanner.decide(input)
        }

        // Travel Mode went off while the activity showed it: "De retour", then the activity ends.
        if let current, !travelling, current.content.state.phase.showsTravelMode {
            var state = current.content.state
            state.phase = .restored
            state.hiddenCount = 0
            await Self.end(
                id: current.id, ActivityContent(state: state, staleDate: nil),
                dismissal: .after(now + TravelActivityPlanner.restoredDismissal))
            return
        }

        guard let decision else {
            if let current { await Self.end(id: current.id, nil, dismissal: .immediate) }
            return
        }

        let tripID = decision.trip.id.uuidString
        var leg = decision.leg
        if let current, current.attributes.tripID == tripID {
            await update(current, to: decision)
            return
        }
        if let current { await Self.end(id: current.id, nil, dismissal: .immediate) }
        // The departure activity ended (the system stops it after hours): a landing in another
        // time zone may show one more.
        if leg == .departure, legs.contains(key(tripID, .departure)), decision.state.phase == .newTimeZone {
            leg = .timeZone
        }
        guard !legs.contains(key(tripID, leg)) else { return }
        await start(decision, leg: leg, counts: counts, offset: offset)
    }

    private func start(_ decision: TravelActivityPlanner.Decision, leg: TravelActivityPlanner.Leg, counts: Counts, offset: Int)
        async
    {
        let tripID = decision.trip.id.uuidString
        let attributes = TravelActivityAttributes(
            tripID: tripID, tripStart: decision.trip.start, tripEnd: decision.trip.end, vaultCount: counts.vaults,
            leavingCount: counts.leaving)
        let content = ActivityContent(state: decision.state, staleDate: staleDate(decision))
        do {
            _ = try Activity.request(attributes: attributes, content: content, pushType: nil)
            legs.insert(key(tripID, leg))
            if leg == .departure, offsets[tripID] == nil { offsets[tripID] = offset }
        } catch {
            // Only the foreground app may start one; the next return to it tries again.
            Self.log.notice("travel activity not started")
        }
    }

    private func update(_ activity: Activity<TravelActivityAttributes>, to decision: TravelActivityPlanner.Decision) async {
        let old = activity.content.state
        guard old != decision.state else { return }
        let content = ActivityContent(state: decision.state, staleDate: staleDate(decision))
        if decision.leg == .back { legs.insert(key(decision.trip.id.uuidString, .back)) }
        let alerting = TravelActivityPlanner.alerts(from: old.phase, to: decision.state.phase)
        await Self.update(id: activity.id, content, alert: alerting ? alert(decision.state) : nil)
    }

    // Activity is not Sendable: it is looked up again off the main actor by its id.
    nonisolated private static func update(
        id: String, _ content: ActivityContent<TravelActivityState>, alert: AlertConfiguration?
    ) async {
        guard let activity = Activity<TravelActivityAttributes>.activities.first(where: { $0.id == id }) else { return }
        if let alert {
            await activity.update(content, alertConfiguration: alert)
        } else {
            await activity.update(content)
        }
    }

    nonisolated private static func end(
        id: String, _ content: ActivityContent<TravelActivityState>?, dismissal: ActivityUIDismissalPolicy
    ) async {
        guard let activity = Activity<TravelActivityAttributes>.activities.first(where: { $0.id == id }) else { return }
        await activity.end(content, dismissalPolicy: dismissal)
    }

    private func staleDate(_ decision: TravelActivityPlanner.Decision) -> Date {
        decision.leg == .back ? decision.trip.end + TravelActivityPlanner.returnWindow : decision.trip.end
    }

    private func alert(_ state: TravelActivityState) -> AlertConfiguration {
        let body: LocalizedStringResource =
            switch state.phase {
            case .soon: LocalizedStringResource("travel.alert.soon", table: "TravelActivity")
            case .newTimeZone: LocalizedStringResource("travel.activity.newTimeZone", table: "TravelActivity")
            default: LocalizedStringResource("travel.activity.backHome", table: "TravelActivity")
            }
        return AlertConfiguration(
            title: LocalizedStringResource("travel.activity.active", table: "TravelActivity"), body: body,
            sound: .default)
    }

    /// The one activity of this app still running, if any.
    private func activity() -> Activity<TravelActivityAttributes>? {
        Activity<TravelActivityAttributes>.activities.first {
            $0.activityState == .active || $0.activityState == .stale
        }
    }

    // MARK: - Buttons

    /// "Activer" and "Désactiver" from the activity or Shortcuts. Both open the existing Travel
    /// Mode sheet: entering asks Face ID there, leaving fetches the vaults back. A locked vault shows
    /// the sheet right after the unlock (the sheet lives in the unlocked browser).
    func perform(_ action: TravelActivityState.Action) {
        guard let model else { return }
        switch action {
        case .enter:
            guard !model.travel.travelActive else { return }
            if case .suggest = model.travel.prompt { model.travel.answerYes() }
            model.travelSheet = .enter
        case .exit:
            guard model.travel.travelActive else { return }
            model.travelSheet = .exit
        }
    }

    // MARK: - Counts

    private struct Counts: Codable, Equatable {
        var vaults: Int
        var leaving: Int
        var hidden: Int
        var activeSince: Date?
    }

    private func currentCounts(_ session: VaultSession) async -> Counts? {
        guard let status = try? await session.travelStatus() else { return nil }
        let plan = (try? await session.travelPlan()) ?? []
        let hidden = Int(status.hiddenCount)
        // In Travel Mode the leaving vaults are off the device: they still count in the total.
        let vaults = max(plan.count, session.allVaults.count + (status.active ? hidden : 0))
        let leaving = status.active ? hidden : plan.filter(\.leaves).count
        return Counts(
            vaults: vaults, leaving: leaving, hidden: status.active ? hidden : 0,
            activeSince: status.enteredAt.map { Date(timeIntervalSince1970: TimeInterval($0)) })
    }

    private var storedCounts: Counts {
        get {
            guard let data = defaults.data(forKey: Self.countsKey),
                let counts = try? JSONDecoder().decode(Counts.self, from: data)
            else { return Counts(vaults: 0, leaving: 0, hidden: 0) }
            return counts
        }
        set { defaults.set(try? JSONEncoder().encode(newValue), forKey: Self.countsKey) }
    }

    private var legs: Set<String> {
        get { Set(defaults.stringArray(forKey: Self.legsKey) ?? []) }
        set {
            // Only the trips still planned keep their marks.
            let planned = Set(model?.travel.trips.map(\.id.uuidString) ?? [])
            defaults.set(newValue.filter { planned.contains(String($0.prefix(36))) }.sorted(), forKey: Self.legsKey)
        }
    }

    private var offsets: [String: Int] {
        get { defaults.dictionary(forKey: Self.offsetsKey) as? [String: Int] ?? [:] }
        set {
            let planned = Set(model?.travel.trips.map(\.id.uuidString) ?? [])
            defaults.set(newValue.filter { planned.contains($0.key) }, forKey: Self.offsetsKey)
        }
    }

    private func key(_ tripID: String, _ leg: TravelActivityPlanner.Leg) -> String {
        "\(tripID).\(leg.rawValue)"
    }
}

extension TravelActivityState.Phase {
    /// Travel Mode is on in this phase (its end turns the activity into "De retour").
    fileprivate var showsTravelMode: Bool {
        switch self {
        case .hiding, .active, .newTimeZone, .backHome: true
        case .upcoming, .soon, .restored: false
        }
    }
}
#endif
