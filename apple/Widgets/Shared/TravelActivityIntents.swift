#if os(iOS)
import AppIntents
import Foundation
import GlanceKit

/// The two buttons of the Travel Mode Live Activity. Compiled in the widget extension (for
/// `Button(intent:)`) and in the app, where they run: entering asks Face ID or the passcode and
/// leaving fetches the vaults back, so both bring the app forward. The app sets
/// `TravelActivityActions.handler` at launch; a locked vault runs the action right after the unlock.

/// "Activer": Travel Mode on for the trip (or with no trip, from Shortcuts).
struct EnterTravelModeIntent: LiveActivityIntent {
    static let title = LocalizedStringResource("travel.intent.enter", table: "TravelActivity")
    static let supportedModes: IntentModes = .foreground(.immediate)

    @Parameter(title: LocalizedStringResource("travel.intent.trip", table: "TravelActivity"))
    var tripID: String?

    init() {}

    init(tripID: String) {
        self.tripID = tripID
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        await TravelActivityActions.handler?(.enter, tripID ?? "")
        return .result()
    }
}

/// "Désactiver": the vaults come back to this device.
struct ExitTravelModeIntent: LiveActivityIntent {
    static let title = LocalizedStringResource("travel.intent.exit", table: "TravelActivity")
    static let supportedModes: IntentModes = .foreground(.immediate)

    @Parameter(title: LocalizedStringResource("travel.intent.trip", table: "TravelActivity"))
    var tripID: String?

    init() {}

    init(tripID: String) {
        self.tripID = tripID
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        await TravelActivityActions.handler?(.exit, tripID ?? "")
        return .result()
    }
}
#endif
