import DesignKit
import SwiftUI
import VaultKit

/// Concealed, password, one-time code and recovery phrase fields: a secure field with Révéler
/// (`SecretInputField`).
/// Password: "Générer" (generator sheet), and a word under it while it is weak. OTP: a base32 secret or an
/// `otpauth://` URI, with a live preview of the code. Masked again after 30 s, when it goes away, on lock,
/// when the scene leaves the foreground and while the screen is captured.
struct SecretFieldEditor: View {
    @Environment(AppModel.self) private var model
    let field: FfiField
    @Binding var value: FfiFieldValue
    /// The live code under a one-time password. The editor's card rows leave it to the item page.
    var showsLiveCode = true
    @Environment(\.requestGenerator) private var requestGenerator
    @State private var revealed = false
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif
    @State private var generating = false
    @State private var scanning = false
    /// Keyboard focus of the masked field (UIKit) and of the revealed one (SwiftUI).
    @State private var secureFocused = false
    @FocusState private var plainFocused: Bool
    @Environment(\.editorFocusID) private var chainID
    @Environment(\.editorAdvance) private var advance
    /// The value the generator just put in, with its recipe bits (the meter shows those for it).
    @State private var generated: GeneratedValue?
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var text: Binding<String> {
        Binding(get: { value.text }, set: { value = .fromText($0, kind: field.kind) })
    }

    var body: some View {
        // Accessibility text sizes: the value on its own line, the buttons under it (side by side
        // they left the value a few dots).
        let layout = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Theme.Space.xs))
            : AnyLayout(HStackLayout(spacing: Theme.Space.m))
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            layout {
                input
                    .font(.body.monospaced())
                    .fieldInput(field.kind)
                    .privacySensitive()
                    .editorFieldName(field.displayLabel)
                    .accessibilityIdentifier("editor.field.\(field.id)")
                HStack(spacing: Theme.Space.m) {
                    if dynamicTypeSize.isAccessibilitySize { Spacer(minLength: 0) }
                    Button {
                        revealed.toggle()
                    } label: {
                        Image(systemName: revealed ? "eye.slash" : "eye").editorTapTarget()
                            .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                    }
                    .buttonStyle(.borderless)
                    .help(revealed ? Text("Masquer") : Text("Révéler"))
                    .accessibilityLabel(Self.revealLabel(field.displayLabel, revealed: revealed))
                    .accessibilityIdentifier("editor.reveal.\(field.id)")
                    if field.kind == .password {
                        Button {
                            openGenerator()
                        } label: {
                            Text("Générer").editorTapTarget()
                                .foregroundStyle(Theme.RX.Palette.textPrimary.color)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("editor.generate.\(field.id)")
                    }
                    #if os(iOS)
                    // Shown whenever the device has a camera that can scan: the sheet explains a denied access.
                    if field.kind == .otp, SecretKeyScanner.isDeviceSupported {
                        Button {
                            scanning = true
                        } label: {
                            Image(systemName: "qrcode.viewfinder").editorTapTarget()
                                .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(Text("Scanner un QR code"))
                        .accessibilityIdentifier("editor.scanOtp.\(field.id)")
                    }
                    #elseif os(macOS)
                    if field.kind == .otp {
                        OtpScanButton { value = .otp(value: $0) }
                    }
                    #endif
                }
                // Side by side, the controls keep their own width and the value takes the rest.
                .fixedSize(horizontal: !dynamicTypeSize.isAccessibilitySize, vertical: false)
            }
            if field.kind == .password, !value.text.isEmpty { WeakPasswordNote(bits: meterBits) }
            if field.kind == .otp, showsLiveCode, !value.text.isEmpty {
                if captured {
                    Text(verbatim: FieldRow.mask).font(.callout.monospacedDigit())
                } else {
                    TotpCodeView(secret: value.text, compact: true)
                }
            }
        }
        .task(id: revealed) {
            guard revealed else { return }
            try? await Task.sleep(for: .seconds(30))
            if !Task.isCancelled { revealed = false }
        }
        .onDisappear { revealed = false }
        // Lock, or the scene left the foreground (`VaultSession.concealGeneration`).
        .onChange(of: model.session.concealGeneration) { revealed = false }
        // Screen captured (iOS, visionOS): masked now, and still masked once the capture ends.
        .onChange(of: captured) { _, now in if now { revealed = false } }
        #if DEBUG
        .task {
            if field.kind == .password, field.id == "password",
                UserDefaults.standard.bool(forKey: "OnePassDebugGenerator")
            {
                try? await Task.sleep(for: .milliseconds(600))
                openGenerator()
            }
        }
        #endif
        .sheet(isPresented: $generating) {
            GeneratorSheet(onUse: { _ in }, onUseWithBits: apply)
        }
        #if os(iOS)
        // One code per field: a Google Authenticator export of several accounts is ignored here (the
        // account menu's scanner takes it).
        .sheet(isPresented: $scanning) {
            SecretKeyScannerSheet(title: "QR code de vérification", accept: SecretKeyScanner.acceptSingleOtp) { uri in
                value = .otp(value: uri)
                scanning = false
            }
        }
        #endif
    }

    /// "Reveal password": the eye names what it shows, several secrets can share a page.
    static func revealLabel(_ name: String, revealed: Bool) -> Text {
        let name = name.detailLabelCase
        return revealed ? Text("field.action.hide \(name)") : Text("field.action.reveal \(name)")
    }

    /// Same measure as the generator: its recipe bits for the value it just generated, the shared
    /// estimate (which gives a generated value the same bits) for anything else.
    private var meterBits: Double {
        if let generated, generated.text == value.text { return generated.bits }
        return PasswordStrength.estimatedBits(value.text)
    }

    /// The editor presents the generator from its form (one click opens it: a sheet attached to a
    /// form row can be dropped while the row redraws as its field loses the focus); a local sheet
    /// elsewhere.
    private func openGenerator() {
        if let requestGenerator {
            requestGenerator(GeneratorRequest(apply: apply))
        } else {
            generating = true
        }
    }

    private func apply(_ text: String, _ bits: Double) {
        value = .password(value: text)
        generated = GeneratedValue(text: text, bits: bits)
    }

    @ViewBuilder private var input: some View {
        // The label is above the row: no placeholder repeating it inside the field.
        if revealed && !captured {
            TextField(field.displayLabel, text: text, prompt: Text(""), axis: field.kind == .mnemonic ? .vertical : .horizontal)
                .editorChained($plainFocused)
        } else {
            // Emptied as it leaves the screen: iOS never offers to save the value (ruling X24).
            SecretInputField(
                title: field.displayLabel, showsPrompt: false, text: text, focused: $secureFocused,
                submitNext: chainID != nil && advance != nil,
                onSubmit: { if let chainID { advance?(chainID) } },
                monospaced: true, identifier: "editor.field.\(field.id)")
                .modifier(EditorChainedSecureFocus(focused: $secureFocused))
        }
    }
}

private struct GeneratedValue: Equatable {
    let text: String
    let bits: Double
}

/// A field asks its editor for the generator; `apply` receives the value and its recipe bits.
struct GeneratorRequest: Identifiable {
    let id = UUID()
    let apply: @MainActor (String, Double) -> Void
}

extension EnvironmentValues {
    /// Set by the item editor: presents the generator sheet from the form itself.
    @Entry var requestGenerator: (@MainActor (GeneratorRequest) -> Void)? = nil
}


/// SSH key: the private key is pasted (masked as bullets; Révéler shows it in a monospaced
/// multi-line editor that keeps its line breaks, masked again after 30 s). The public key and the
/// fingerprint are shown when present.
struct SshKeyEditor: View {
    @Environment(AppModel.self) private var model
    let field: FfiField
    @Binding var value: FfiFieldValue
    @State private var revealed = false
    #if os(iOS) || os(visionOS)
    @Environment(\.isSceneCaptured) private var captured
    #else
    private let captured = false
    #endif

    private var key: FfiSshKey? {
        if case .sshKey(let key) = value { key } else { nil }
    }

    private var privateKey: Binding<String> {
        Binding(
            get: { key?.privatePem ?? "" },
            set: { pem in
                guard pem != key?.privatePem else { return }
                // A different private key: the stored public key and fingerprint no longer match.
                value = pem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? .empty
                    : .sshKey(value: FfiSshKey(privatePem: pem, publicOpenssh: "", fingerprintSha256: ""))
            })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            HStack(alignment: .top, spacing: Theme.Space.m) {
                Group {
                    if revealed && !captured {
                        TextEditor(text: privateKey)
                            .font(.footnote.monospaced())
                            .frame(minHeight: 120)
                            .fieldInput(.concealed)
                    } else {
                        Text(privateKey.wrappedValue.isEmpty ? String(localized: "item.noPrivateKey") : FieldRow.mask)
                            .font(.body.monospaced())
                            .foregroundStyle(privateKey.wrappedValue.isEmpty
                                ? Theme.RX.Palette.textSecondary.color : Theme.RX.Palette.textPrimary.color)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .privacySensitive()
                .editorFieldName(field.displayLabel)
                .accessibilityIdentifier("editor.field.\(field.id)")
                Button {
                    revealed.toggle()
                } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye").editorTapTarget()
                        .foregroundStyle(Theme.RX.Palette.textSecondary.color)
                }
                .buttonStyle(.borderless)
                .help(revealed ? Text("Masquer") : Text("Révéler"))
                .accessibilityLabel(SecretFieldEditor.revealLabel(field.displayLabel, revealed: revealed))
                .accessibilityIdentifier("editor.reveal.\(field.id)")
            }
            HStack {
                PasteButton(payloadType: String.self) { strings in
                    if let pasted = strings.first { privateKey.wrappedValue = pasted }
                }
                .labelStyle(.titleAndIcon)
                if key != nil {
                    Button("app.erase", role: .destructive) { value = .empty }
                        .buttonStyle(.borderless)
                }
            }
            if let key, !key.publicOpenssh.isEmpty {
                LabeledContent("item.publicKey") {
                    Text(key.publicOpenssh).font(.caption.monospaced()).lineLimit(2).truncationMode(.middle)
                }
            }
            if let key, !key.fingerprintSha256.isEmpty {
                LabeledContent("app.fingerprint") {
                    Text(key.fingerprintSha256).font(.caption.monospaced())
                }
            }
        }
        .task(id: revealed) {
            guard revealed else { return }
            try? await Task.sleep(for: .seconds(30))
            if !Task.isCancelled { revealed = false }
        }
        .onDisappear { revealed = false }
        // Lock, or the scene left the foreground (`VaultSession.concealGeneration`).
        .onChange(of: model.session.concealGeneration) { revealed = false }
        // Screen captured (iOS, visionOS): masked now, and still masked once the capture ends.
        .onChange(of: captured) { _, now in if now { revealed = false } }
    }
}

extension View {
    /// The hit area around a small button of the editor (eye, Générer, QR, minus): 44 pt, 28 on the Mac.
    func editorTapTarget() -> some View {
        frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
            .contentShape(.rect)
    }
}
