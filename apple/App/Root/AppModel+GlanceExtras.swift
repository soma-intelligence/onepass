import Foundation
import GlanceKit
#if os(iOS)
import WidgetKit
#endif

/// What lives outside the app besides the codes snapshot (iPhone and iPad): the Travel Mode Live
/// Activity and the square Score widget. Never in the demo or under test isolation, like the
/// codes snapshot.
extension AppModel {
    func startGlanceExtras() {
        #if os(iOS)
        #if DEBUG
        guard !DemoData.requested, !TestIsolation.isActive else { return }
        #endif
        let activity = TravelActivityController.shared
        travel.onChange = { activity.sync() }
        TravelActivityActions.handler = { action, _ in activity.perform(action) }
        activity.start(model: self)
        watchtower.onReport = { score in Self.publishScore(score) }
        #endif
    }

    #if os(iOS)
    /// Writes the score next to the codes snapshot and reloads the Score widget, only on a change.
    private static func publishScore(_ score: Int) {
        guard let store = GlanceInsightsStore.shared() else { return }
        let before = store.read()?.score
        guard before != score else { return }
        do {
            try store.update { $0.score = score }
            WidgetCenter.shared.reloadTimelines(ofKind: "me.somalabs.onepass.widget.score")
        } catch {
            // The widget keeps the previous score; the next report tries again.
        }
    }
    #endif
}
