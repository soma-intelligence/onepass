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
                HStack(spacing: 12) {
                    Image(systemName: "hand.raised.fill")
                        .font(.title3)
                        .foregroundStyle(.tint)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("privacy.entry.title").font(.body.weight(.medium))
                        Text("privacy.entry.detail").font(.footnote).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.forward").font(.footnote.weight(.bold)).foregroundStyle(.tertiary)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
                .multilineTextAlignment(.leading)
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
