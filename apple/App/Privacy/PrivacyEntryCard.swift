import DesignKit
import SwiftUI
import VaultKit

/// The way into the privacy suite from Watchtower (iPhone, iPad and Mac): one card that opens
/// the Privacy page. Cleon Pro: the paywall opens instead on a free plan.
struct PrivacyEntryCard: View {
    @Environment(AppModel.self) private var model
    @State private var showing = false

    var body: some View {
        Button {
            guard model.unlock(.privacySuite) else { return }
            showing = true
        } label: {
            EditorCard {
                HStack(spacing: Theme.Space.m) {
                    Text("privacy.entry.title")
                    Spacer(minLength: Theme.Space.s)
                    Image(systemName: "chevron.forward")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondaryInk)
                        .accessibilityHidden(true)
                }
                .padding(.horizontal, Theme.Space.l)
                .padding(.vertical, Theme.Space.m)
                .frame(minHeight: Platform.isMac ? 28 : 44)
                .contentShape(Rectangle())
            }
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("watchtower.privacy")
        .sheet(isPresented: $showing) {
            PrivacyPage()
                .environment(model)
        }
    }
}
