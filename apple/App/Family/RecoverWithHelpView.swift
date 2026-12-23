import SwiftUI
import VaultKit

/// On the member's new device (spec 11.5): "J'ai perdu mon mot de passe ou ma Secret Key", then
/// "Demander l'aide de <organisateur>": the QR for the organizer, the code to compare, a new master
/// password, then the new Secret Key for a new Emergency Kit.
struct RecoverWithHelpView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Group {
                if let keys = model.deviceKeys {
                    RecoverContent(keys: keys)
                } else {
                    DeviceKeysUnavailableView()
                }
            }
            .navigationTitle(Text("recovery.section"))
            #if os(iOS) || os(visionOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Annuler") { dismiss() }.tint(.primary) }
            }
        }
    }
}

private struct RecoverContent: View {
    @Environment(AppModel.self) private var model
    let keys: any DeviceKeySource
    @StateObject private var holder = Holder()
    @State private var newPassword = ""
    @State private var kitKey = ""

    var body: some View {
        Form {
            if let flow = holder.flow {
                StateView(flow: flow, newPassword: $newPassword, kitKey: $kitKey, needsKit: model.syncsThroughMailbox, keys: keys)
            } else {
                Section {
                    Button("recovery.askHelp.start") {
                        let flow = RecoverWithHelpFlow(
                            dbPath: model.session.environment.databaseURL.path, keychain: model.session.environment.keychain)
                        holder.flow = flow
                        flow.start()
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    @MainActor final class Holder: ObservableObject {
        @Published var flow: RecoverWithHelpFlow?
    }

    private struct StateView: View {
        @ObservedObject var flow: RecoverWithHelpFlow
        @Binding var newPassword: String
        @Binding var kitKey: String
        let needsKit: Bool
        let keys: any DeviceKeySource

        var body: some View {
            switch flow.state {
            case .idle, .waitingForOrganizer:
                Section { ProgressView().frame(maxWidth: .infinity) }
            case .showingQR(let text):
                Section {
                    if let image = PairingQRView.image(text, side: 600) {
                        Image(image, scale: 1, label: Text("pairing.pairingQrCode")).interpolation(.none).resizable()
                            .aspectRatio(1, contentMode: .fit).frame(maxWidth: 260).frame(maxWidth: .infinity)
                    }
                }
            case .comparing(let sas):
                Section { CodeToCompare(code: sas, prompt: "sharing.verify.compare") }
                Section {
                    SecureField(ink: "recovery.newPassword", text: $newPassword)
                    if needsKit { TextField(ink: "recovery.kitSecretKey", text: $kitKey) }
                }
                Section {
                    PairingAnswers(prefix: "recovery.compare", matchDisabled: newPassword.isEmpty) {
                        flow.confirm(
                            newPassword: newPassword, kitSecretKey: needsKit ? kitKey : nil, keys: keys,
                            deviceName: VaultSession.currentDeviceName(), kind: VaultSession.currentDeviceKind, mode: .personal)
                        newPassword = ""
                    } differ: {
                        flow.reject()
                    }
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }
            case .done(let key):
                Section {
                    Text("recovery.done")
                    Text(key).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                } footer: {
                    SettingsFootnote("recovery.done.footer")
                }
            case .failed(let failure):
                Section { StateNote(Text(failure.message)) }
            }
        }
    }
}
