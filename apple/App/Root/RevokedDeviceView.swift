import DesignKit
import SwiftUI
import VaultKit

/// The signed device list marked this device revoked: the session is locked and its Cleon data
/// kept (rule 8.4 of the key rotation v2 spec: a revoked device can sign that list too). "Effacer cet
/// appareil" erases it after a confirmation. When the erase failed (L6), the screen says so and
/// "Réessayer" tries again (also once on appear, after a relaunch). A device the key lineage removed
/// (quarantine, also every old device after a recovery) shows the date it erases itself and the time
/// left (founder decision 2026-11-03).
struct RevokedDeviceView: View {
    @Environment(AppModel.self) private var model
    @State private var confirmErase = false

    private var eraseFailed: Bool { model.session.revokedEraseFailed }

    var body: some View {
        VStack(spacing: Theme.Space.l) {
            Image(systemName: "iphone.slash")
                .font(.largeTitle)
                .foregroundStyle(.secondaryInk)
                .accessibilityHidden(true)
            Text(VaultError.deviceRevoked.localizedMessage)
                .font(.title2.bold())
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("revoked.message")
            Group {
                if eraseFailed {
                    Text("root.onepassDataCouldNot")
                } else {
                    Text("root.onepassDataStaysEncrypted")
                }
            }
            .foregroundStyle(.secondaryInk)
            .multilineTextAlignment(.center)
            .accessibilityIdentifier("revoked.detail")
            if let eraseAt = model.session.quarantineEraseAt, !eraseFailed {
                // Key rotation v2 quarantine: the date the device erases itself and the time left.
                VStack(spacing: Theme.Space.xs) {
                    Text("root.quarantineErasesOn \(eraseAt.formatted(date: .long, time: .shortened))")
                    Text("root.quarantineTimeLeft \(Text(eraseAt, style: .relative))")
                        .monospacedDigit()
                }
                .font(.callout.weight(.medium))
                .multilineTextAlignment(.center)
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("revoked.eraseAt")
            }
            Button {
                if eraseFailed {
                    Task { await model.session.refresh() }
                } else {
                    confirmErase = true
                }
            } label: {
                Text(eraseFailed ? "Réessayer" : "Effacer cet appareil")
                    .font(.headline).frame(minWidth: 160).frame(height: Platform.isMac ? 24 : 40)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("revoked.continue")
        }
        .frame(maxWidth: 440)
        .padding(Theme.Space.xxl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .confirmationDialog(
            "Effacer les données Cleon de cet appareil ?", isPresented: $confirmErase, titleVisibility: .visible
        ) {
            Button("app.erase", role: .destructive) { Task { await model.session.eraseRevokedDevice() } }
                .accessibilityIdentifier("revoked.confirmErase")
            Button("Annuler", role: .cancel) {}
        } message: {
            Text("root.anythingNotSyncedYet")
        }
        .task {
            // After a relaunch the erase is tried again at once.
            if eraseFailed { await model.session.refresh() }
        }
    }
}

/// The quarantine erased this device (key rotation v2 spec 8.4, founder decision 2026-11-03): 7 days
/// after the account was recovered on another device or after another device removed this one, or at
/// once when another device marked it stolen. Says why and what to do (sign in again with the
/// Emergency Kit), once, before the onboarding. "Continuer" forgets the notice.
struct ErasedDeviceView: View {
    @Environment(AppModel.self) private var model

    private var reason: LocalizedStringKey {
        switch model.session.erasedByQuarantine {
        case .recovered: "root.erasedRecovered"
        case .stolen: "root.erasedStolen"
        case .removed, .none: "root.erasedRemoved"
        }
    }

    var body: some View {
        VStack(spacing: Theme.Space.l) {
            Image(systemName: "checkmark.shield")
                .font(.largeTitle)
                .foregroundStyle(.secondaryInk)
                .accessibilityHidden(true)
            Text("root.erasedTitle")
                .font(.title2.bold())
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("erased.title")
            Text(reason)
                .foregroundStyle(.secondaryInk)
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("erased.reason")
            Text("root.erasedWhatToDo")
                .font(.callout.weight(.medium))
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("erased.next")
            Button {
                model.session.dismissErasedNotice()
            } label: {
                Text("common.continue")
                    .font(.headline).frame(minWidth: 160).frame(height: Platform.isMac ? 24 : 40)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("erased.continue")
        }
        .frame(maxWidth: 440)
        .padding(Theme.Space.xxl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
