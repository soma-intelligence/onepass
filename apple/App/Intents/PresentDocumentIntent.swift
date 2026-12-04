import AppIntents
import Foundation

/// "Présenter un document" (spec 2026-12-04 documents-ready): opens the app on the item and shows
/// it full screen. Locked: the lock screen first, then the present view (the route waits in
/// `AppModel.pendingRoute`). Returns nothing to Shortcuts: no item data leaves the app.
struct PresentDocumentIntent: AppIntent {
    static let title: LocalizedStringResource = "intents.presentDocument.title"
    static let description = IntentDescription("intents.presentDocument.description")
    static let supportedModes: IntentModes = .foreground

    @Parameter(title: "intents.presentDocument.parameter")
    var item: ItemEntity

    static var parameterSummary: some ParameterSummary {
        Summary("intents.presentDocument.summary \(\.$item)")
    }

    @MainActor
    func perform() async throws -> some IntentResult {
        guard let ref = item.ref else { throw IntentError.itemNotFound }
        let model = try await IntentBridge.awaitModel()
        model.handle(.present(ref))
        return .result()
    }
}
