#if os(iOS)
import CompanionLink
import DesignKit
import SwiftUI

/// Apple Watch: what the iPhone sends to the watch and how to take it back. iOS only (the Mac
/// settings window has no such page).
struct WatchSettings: View {
    @Environment(AppModel.self) private var model
    @State private var confirmWipe = false

    var body: some View {
        Form {
            Group {
                if let phone = model.companion.phone {
                    content(phone)
                } else {
                    Section {
                        Text("settings.notAvailableOnDevice").foregroundStyle(.secondary)
                    }
                }
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("Apple Watch")
    }

    @ViewBuilder private func content(_ phone: PhoneCompanion) -> some View {
        @Bindable var phone = phone
        if phone.status == .unsupported {
            Section {
                Text("settings.notAvailableOnDevice")
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("settings.watch.status")
            }
        } else {
            Section {
                NamedToggle("settings.sendToAppleWatch", isOn: $phone.isEnabled)
                    .accessibilityIdentifier("settings.watch.enabled")
                    .onChange(of: phone.isEnabled) { _, enabled in
                        if enabled { Task { await phone.vaultChanged() } }
                    }
                // Only what keeps the watch from getting anything.
                if phone.isEnabled, let problem = problem(phone.status) {
                    StateNote(Text(problem), tone: .warning)
                        .accessibilityIdentifier("settings.watch.status")
                }
                if let last = phone.lastSent {
                    LabeledContent("settings.lastSent", value: Self.relative(last))
                        .accessibilityIdentifier("settings.watch.lastSent")
                }
                if let issue = phone.lastError {
                    StateNote(Text(message(issue)))
                        .accessibilityIdentifier("settings.watch.error")
                }
            } footer: {
                // One line; what the watch gets and never gets, the 50 item cap and the wrist
                // detection advice sit behind the info button (they were two paragraphs).
                HStack(alignment: .firstTextBaseline) {
                    SettingsFootnote("settings.watch.sent.short")
                    Spacer(minLength: 0)
                    SettingsInfoButton(Self.details, id: "settings.watch.info")
                }
            }
            Section {
                Button("settings.removeFromAppleWatch", role: .destructive) {
                    confirmWipe = true
                }
                .destructiveInk()
                .confirmationDialog(
                    "Retirer les données de l'Apple Watch ?", isPresented: $confirmWipe,
                    titleVisibility: .visible
                ) {
                    Button("settings.removeFromAppleWatch", role: .destructive) { phone.wipeWatch() }
                    Button("Annuler", role: .cancel) {}
                } message: {
                    Text("settings.watchForgetsEveryItem")
                }
                .accessibilityIdentifier("settings.watch.wipe")
            } footer: {
                SettingsFootnote("settings.watch.wipe.footer")
            }
        }
    }

    /// The rules of what is sent, for the info button.
    private static var details: Text {
        Text("La montre reçoit les codes à usage unique, l'identifiant d'un Login, les Wi-Fi avec leur mot de passe, les cartes de membre, la carte bancaire réduite aux 4 derniers chiffres, les codes d'accès et les pièces d'identité. Jamais le mot de passe d'un Login, le CVV, le code PIN, le numéro complet d'une carte ni les notes. Les coffres masqués sont exclus.")
            + Text(verbatim: "\n\n")
            + Text("Seuls les éléments marqués « Sur l'Apple Watch » sont envoyés. Au-delà de 50 éléments marqués, les derniers par ordre alphabétique ne sont pas copiés.")
            + Text(verbatim: "\n\n")
            + Text("Sans la détection du poignet, les codes restent visibles tant que la montre est déverrouillée. Verrouille-la pour les protéger.")
    }

    private static func relative(_ date: Date) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = .current
        formatter.unitsStyle = .short
        return formatter.localizedString(for: date, relativeTo: .now)
    }

    private func problem(_ status: CompanionStatus) -> LocalizedStringKey? {
        switch status {
        case .ready: nil
        case .notPaired: "settings.noPairedAppleWatch"
        case .appNotInstalled: "settings.installOnepassOnApple"
        case .unsupported: "settings.notAvailableOnDevice"
        }
    }

    private func message(_ issue: CompanionIssue) -> LocalizedStringKey {
        switch issue {
        case .sendFailed: "Le dernier envoi a échoué. Il sera retenté au prochain changement."
        case .wipeFailed: "L'effacement n'a pas pu être envoyé : la montre garde peut-être ses données."
        }
    }
}
#endif
