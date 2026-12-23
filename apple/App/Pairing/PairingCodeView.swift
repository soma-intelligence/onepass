import DesignKit
import SwiftUI
import VaultKit

/// The 6-digit code both screens show (spec 2b 5.1 point 5), large, in two groups of three.
struct PairingCodeView: View {
    let code: String
    @ScaledMetric(relativeTo: .largeTitle) private var size: CGFloat = Platform.isMac ? 44 : 52

    private var grouped: String {
        guard code.count == 6 else { return code }
        return "\(code.prefix(3)) \(code.suffix(3))"
    }

    var body: some View {
        Text(verbatim: grouped)
            .font(.system(size: size, weight: .semibold, design: .monospaced))
            .lineLimit(1)
            .minimumScaleFactor(0.5)
            .frame(maxWidth: .infinity)
            .accessibilityLabel(Text("Code de vérification"))
            .accessibilityValue(Text(verbatim: code.map(String.init).joined(separator: " ")))
            .accessibilityIdentifier("pairing.code")
    }
}

/// The code, then in ink what to check before answering.
struct CodeToCompare: View {
    let code: String
    let prompt: LocalizedStringKey

    var body: some View {
        VStack(spacing: Theme.Space.m) {
            PairingCodeView(code: code)
            Text(prompt)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, Theme.Space.s)
        .frame(maxWidth: .infinity)
    }
}

/// The comparison on the device that approves: the code first, then who asks and what it receives,
/// then the two answers. `prefix` starts the accessibility identifiers of the sheet that shows it.
struct PairingCompareForm: View {
    let prefix: String
    let sas: String
    let peer: FfiPeerDevice
    let mode: FfiDeviceMode
    let error: VaultError?
    @Binding var password: String
    let approving: Bool
    let approve: () -> Void
    let reject: () -> Void

    /// Lending items starts from an iPhone or iPad.
    private var unavailableHere: Bool { Platform.isMac && mode == .public }

    var body: some View {
        Form {
            Section {
                CodeToCompare(code: sas, prompt: "pairing.sameCodeMustAppear")
            }
            Section {
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    Text(peer.name).font(.headline)
                    Text("pairing.asksForAccess \(DeviceKindText.kind(peer.kind)) \(DeviceKindText.mode(mode))")
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("\(prefix).peer")
                Text(consequence)
                if unavailableHere {
                    Text("Une session invitée s'approuve depuis ton iPhone ou ton iPad.")
                }
            }
            if let error {
                Section {
                    SecureField(ink: "Mot de passe maître", text: $password)
                        .privacySensitive()
                        .onSubmit {
                            // Return twice must not start a second approval (L1).
                            guard !approving, !password.isEmpty else { return }
                            approve()
                        }
                        .accessibilityIdentifier("\(prefix).password")
                } footer: {
                    if error != .passwordRequired {
                        StateNote(Text(error.localizedMessage))
                    } else {
                        SettingsFootnote("pairing.confirmWithMasterPassword")
                    }
                }
            }
            Section {
                PairingAnswers(
                    prefix: prefix, busy: approving,
                    matchDisabled: (error != nil && password.isEmpty) || unavailableHere,
                    match: approve, differ: reject)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
            }
        }
        .formStyle(.grouped)
    }

    /// What the other device will be able to read.
    private var consequence: LocalizedStringKey {
        switch mode {
        case .personal: "Il recevra tout ton compte et ta Secret Key, puis te demandera ton mot de passe maître."
        case .shared: "Il recevra tout ton compte, sans Face ID, avec les coffres visibles au choix."
        case .public: "Il recevra seulement les éléments que tu choisis, en lecture seule, pour un temps limité."
        }
    }
}

/// "Les codes sont identiques" and "Ils sont différents", the same on both devices.
struct PairingAnswers: View {
    let prefix: String
    var busy = false
    var matchDisabled = false
    let match: () -> Void
    let differ: () -> Void

    var body: some View {
        VStack(spacing: Theme.Space.m) {
            Button(action: match) {
                ZStack {
                    Text("pairing.codesMatch").font(.headline).opacity(busy ? 0 : 1)
                    if busy { ProgressView().tint(.white) }
                }
                .frame(maxWidth: .infinity, minHeight: Platform.isMac ? 28 : 44)
            }
            .buttonStyle(.glassProminent).tint(Theme.accent)
            .disabled(busy || matchDisabled)
            .accessibilityIdentifier("\(prefix).codesMatch")
            Button(role: .destructive, action: differ) {
                Text("pairing.theyreDifferent")
                    .frame(maxWidth: .infinity, minHeight: Platform.isMac ? 28 : 44)
            }
            .neutralGlass()
            .disabled(busy)
            .accessibilityIdentifier("\(prefix).codesDiffer")
        }
        .controlSize(Platform.isMac ? .large : .regular)
    }
}

/// A wait: the spinner, and only what the person has to do meanwhile. `label` is for VoiceOver.
struct PairingStatus: View {
    let label: LocalizedStringKey
    var action: LocalizedStringKey?

    var body: some View {
        VStack(spacing: Theme.Space.l) {
            ProgressView().controlSize(.large).accessibilityLabel(Text(label))
            if let action {
                Text(action).multilineTextAlignment(.center)
            }
        }
        .padding(Theme.Space.xxl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// How the pairing ended. The sheet's own "OK" closes it.
struct PairingOutcome: View {
    let title: LocalizedStringKey
    let message: String
    let symbol: String
    var tint: Color = Theme.RX.Palette.textSecondary.color
    let identifier: String

    var body: some View {
        ContentUnavailableView {
            Label {
                Text(title)
            } icon: {
                Image(systemName: symbol).foregroundStyle(tint)
            }
        } description: {
            Text(message)
                .foregroundStyle(.primary)
                .accessibilityIdentifier(identifier)
        }
    }
}

/// A warning or an error in ink: only the symbol takes the color of the state, so the words keep
/// their contrast in light and dark.
struct StateNote: View {
    enum Tone {
        case warning, error

        var color: Color {
            switch self {
            // The palette's orange alone is 2.4:1 on white.
            case .warning: Theme.RX.Palette.warning.color.mix(with: .primary, by: 0.25)
            case .error: Theme.RX.Palette.negative.color
            }
        }
    }

    private let text: Text
    private let tone: Tone

    init(_ text: Text, tone: Tone = .error) {
        self.text = text
        self.tone = tone
    }

    var body: some View {
        Label {
            text.foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: tone == .warning ? "exclamationmark.shield.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(tone.color)
        }
    }
}
