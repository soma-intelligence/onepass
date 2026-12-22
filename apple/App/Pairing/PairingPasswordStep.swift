import DesignKit
import SwiftUI
import VaultKit

/// The account arrived (personal or shared): the master password opens it. A wrong password keeps
/// the grant for another try (ruling A9); leaving the screen means pairing again.
struct PairingPasswordStep: View {
    @Bindable var model: OnboardingModel

    var body: some View {
        StepTitle(title: "pairing.password.title", subtitle: nil)
        OnboardingField(
            label: "Mot de passe maître", prompt: "Mot de passe maître", text: $model.restorePassword,
            secure: true, identifier: "pairing.password")
            .onSubmit { Task { await model.primary() } }
        Text("Ne quitte pas cet écran : sans ton mot de passe, il faudra refaire l'appairage.")
            .fixedSize(horizontal: false, vertical: true)
    }
}
