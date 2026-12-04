import StoreKit
import SwiftUI

/// "Gérer l'abonnement": the system's subscription sheet on iOS and visionOS, the App Store's
/// subscriptions page on the Mac (which has no such sheet). The label is the caller's, so the
/// row is drawn like its neighbours.
struct ManageSubscriptionButton<Label: View>: View {
    @ViewBuilder var label: () -> Label
    #if os(macOS)
    @Environment(\.openURL) private var openURL
    #else
    @State private var showing = false
    #endif

    var body: some View {
        #if os(macOS)
        Button {
            if let url = URL(string: "https://apps.apple.com/account/subscriptions") { openURL(url) }
        } label: {
            label()
        }
        #else
        Button {
            showing = true
        } label: {
            label()
        }
        .manageSubscriptionsSheet(isPresented: $showing)
        #endif
    }
}
