import CompanionLink
import SwiftUI

/// Chooses the screen from the vault state.
struct WatchRootView: View {
    let model: any WatchEntriesModel

    var body: some View {
        NavigationStack {
            content
                .navigationTitle(Text(verbatim: "Cléon"))
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.state {
        case .needsPasscode:
            WatchMessageView("watchRootView.setPasscodeOnApple")
        case .closed:
            WatchMessageView("watchRootView.unlockAppleWatchTo")
        case .waitingForPhone:
            WatchMessageView("watchRootView.markItemsOnApple")
        case .ready:
            if model.entries.isEmpty, model.emergency.isEmpty {
                WatchMessageView("watchRootView.markItemsOnApple")
            } else {
                EntryListView(model: model)
            }
        }
    }
}

/// One sentence (empty, passcode and closed states).
struct WatchMessageView: View {
    let message: LocalizedStringKey

    init(_ message: LocalizedStringKey) { self.message = message }

    var body: some View {
        ScrollView {
            Text(message)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 8)
        }
    }
}
