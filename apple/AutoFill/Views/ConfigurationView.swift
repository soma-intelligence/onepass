import DesignKit
import SwiftUI
import VaultKit

/// Shown once Cléon is turned on as a provider: "Cléon est prêt", or what to do in the app first when
/// this device has no usable account yet. With an account, "Afficher mes comptes au-dessus du clavier"
/// unlocks once and publishes the identities (G10), so QuickType works at once. "OK" ends the
/// configuration request.
struct ConfigurationView: View {
    let model: AutoFillModel
    let session: VaultSession

    private var needsApp: Bool {
        switch session.state {
        case .noAccount, .failed: true
        default: session.needsSecretKey
        }
    }

    var body: some View {
        AutoFillScaffold(title: Text(verbatim: ""), model: model) {
            ScrollView {
                VStack(spacing: 16) {
                    Text(needsApp ? "views.openOnepassToSet2" : "views.onepassReady")
                        .font(needsApp ? .body : .title2.weight(.semibold))
                        .multilineTextAlignment(.center)
                        .accessibilityIdentifier("autofill.configuration.title")
                    if !needsApp, model.suggestionsPublished {
                        Text("views.suggestionsReady")
                            .foregroundStyle(.secondaryInk)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("autofill.configuration.published")
                    } else if !needsApp, session.environment.settings.quickTypeSuggestions {
                        // G10: the suggestions above the keyboard need the identities published once.
                        Button {
                            Task { await model.publishSuggestionsFromConfiguration() }
                        } label: {
                            Text("views.showAccountsAboveKeyboard")
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.large)
                        .accessibilityIdentifier("autofill.configuration.publish")
                    }
                    AutoFillPrimaryButton {
                        model.cancel()
                    } label: {
                        Text("common.ok")
                    }
                    .keyboardShortcut(.defaultAction)
                    .padding(.top, 8)
                    .accessibilityIdentifier("autofill.done")
                }
                .frame(maxWidth: 334)
                .padding(.horizontal, 24)
                .padding(.vertical, 32)
                .frame(maxWidth: .infinity)
            }
        }
    }
}
