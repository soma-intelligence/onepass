import DesignKit
import SwiftUI
import VaultKit

/// A recovery asked by an organizer (spec 11.5), shown on every device of the member, locked or
/// not: "<organisateur> a demandé à récupérer ton compte. Ce sera possible le <date> à <heure>. Si
/// ce n'est pas toi, annule." "Annuler" signs with this device's keys, no password.
struct RecoveryAlertBanner: View {
    @Environment(AppModel.self) private var model
    let alert: FfiRecoveryAlert
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            Label {
                Text(VaultSession.recoveryAlertMessage(alert))
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("recovery.alert.message")
            } icon: {
                Image(systemName: "exclamationmark.shield.fill").foregroundStyle(StateNote.Tone.warning.color)
            }
            if let keys = model.deviceKeys {
                // Not destructive: it stops someone else, and nothing in the account is lost.
                Button {
                    Task {
                        do {
                            try await model.session.cancelRecovery(alert.enrollmentId, keys: keys)
                        } catch {
                            errorMessage = VaultError(error).localizedMessage
                        }
                    }
                } label: {
                    Text("recovery.alert.cancel")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity, minHeight: Platform.isMac ? 20 : 30)
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .accessibilityIdentifier("recovery.alert.cancel")
            }
            if let errorMessage { StateNote(Text(errorMessage)) }
        }
        .padding(Theme.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Theme.RX.Palette.warning.color.opacity(0.12),
            in: RoundedRectangle(cornerRadius: Theme.RX.Radius.card, style: .continuous))
        // A container: the identifier must not replace the message's and the button's own.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("recovery.alert")
    }
}
