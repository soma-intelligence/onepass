import DesignKit
import LocalAuthentication
import SwiftUI
import VaultKit

/// "Déverrouille Cléon": the site asking, the account when the device has several, ONE master
/// password field (show or hide button, accent focus outline) and below it the main action:
/// "Déverrouiller avec Face ID" (Touch ID, Optic ID) while the field is empty and biometric unlock
/// is on, otherwise "Déverrouiller". Return unlocks. The Secret Key is never asked: it stays in the
/// keychain. The model tries Face ID / Touch ID once when this screen shows up (ruling A2); the
/// field takes the focus only when no such attempt runs, or once it failed or was cancelled. Like
/// the app's lock screen, the field has no password content type, so the system never offers to
/// save it.
struct UnlockView: View {
    let model: AutoFillModel
    let session: VaultSession
    /// The site or app asking ("exemple.fr").
    var site: String?
    /// The account to unlock ("Perso"), nil when the device has only one.
    var account: String?

    @State private var password = ""
    @State private var revealed = false
    @State private var busy = false
    @State private var message: String?
    @State private var lockoutRefresh = 0
    @FocusState private var fieldFocused: Bool
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// Grows with the text.
    @ScaledMetric(relativeTo: .body) private var fieldHeight = UnlockView.baseFieldHeight

    private var unlocking: Bool { busy || session.state == .unlocking }
    private var settings: VaultSettings { session.environment.settings }
    private var biometrics: Bool { session.canUseBiometrics }

    #if os(macOS)
    private static let baseFieldHeight: CGFloat = 40
    #else
    private static let baseFieldHeight: CGFloat = 50
    #endif

    var body: some View {
        AutoFillScaffold(title: Text(verbatim: ""), model: model) {
            ScrollView {
                VStack(spacing: 0) {
                    Text("views.unlockOnepass")
                        .font(.title2.weight(.semibold))
                        .multilineTextAlignment(.center)
                        .accessibilityAddTraits(.isHeader)
                    if let site {
                        Text("views.toFill \(site)")
                            .font(.subheadline)
                            .foregroundStyle(.secondaryInk)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .padding(.top, 4)
                    }
                    if let account {
                        Text("views.accountMenu \(account)")
                            .font(.subheadline)
                            .foregroundStyle(.secondaryInk)
                            .padding(.top, 4)
                    }
                    passwordField
                        .padding(.top, 24)
                    status
                    actions
                        .padding(.top, 16)
                }
                .animation(AutoFillMotion.layout(reduceMotion: reduceMotion), value: password.isEmpty)
                .animation(AutoFillMotion.layout(reduceMotion: reduceMotion), value: message)
                .frame(maxWidth: 340)
                .padding(.horizontal, 24)
                .padding(.vertical, 24)
                .frame(maxWidth: .infinity)
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .task {
            // No automatic biometric attempt: the keyboard comes up at once.
            if !session.canUseBiometrics { fieldFocused = true }
        }
        .onChange(of: session.state) { old, new in
            // The automatic attempt failed or was cancelled: back to the password.
            if old == .unlocking, new == .locked { fieldFocused = true }
        }
        .task(id: lockoutUntil) {
            // Re-renders when the wait ends so the field and the button come back.
            guard let until = lockoutUntil else { return }
            try? await Task.sleep(for: .seconds(max(0, until.timeIntervalSinceNow) + 0.2))
            lockoutRefresh &+= 1
        }
    }

    private var passwordField: some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.control, style: .continuous)
        return HStack(spacing: 4) {
            Group {
                if revealed {
                    TextField("term.masterPassword", text: $password, prompt: Text("term.masterPassword"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                } else {
                    SecureField("term.masterPassword", text: $password, prompt: Text("term.masterPassword"))
                }
            }
            .labelsHidden()
            .textFieldStyle(.plain)
            .font(.body)
            .focused($fieldFocused)
            #if os(macOS)
            .focusEffectDisabled()
            #endif
            .submitLabel(.go)
            .onSubmit { Task { await unlockWithPassword() } }
            .disabled(unlocking || lockedOut)
            .privacySensitive()
            .accessibilityIdentifier("autofill.password")
            Button {
                revealed.toggle()
                fieldFocused = true
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .font(.body)
                    .foregroundStyle(.secondaryInk)
                    #if os(iOS)
                    .frame(width: 44, height: fieldHeight)
                    #else
                    .frame(width: 32, height: fieldHeight)
                    #endif
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(revealed ? Text("views.hidePassword") : Text("views.showPassword"))
            .accessibilityIdentifier("autofill.reveal")
        }
        .padding(.leading, 16)
        .padding(.trailing, 4)
        .frame(minHeight: fieldHeight)
        .background {
            #if os(iOS)
            shape.fill(Theme.card)
            #else
            shape.fill(Theme.RX.Palette.field.color)
            #endif
        }
        .overlay { shape.strokeBorder(outline, lineWidth: 2).allowsHitTesting(false) }
        .animation(.smooth(duration: 0.15), value: fieldFocused)
        #if os(iOS)
        // A refused password: the error haptic lands with the message under the field.
        .sensoryFeedback(trigger: message) { _, new in new == nil ? nil : .error }
        #endif
    }

    /// Red after a refusal, the accent with the focus; at rest the field's own surface is enough,
    /// unless Increase Contrast is on.
    private var outline: Color {
        if message != nil { return .red }
        if fieldFocused { return Theme.accent }
        return contrast == .increased ? .secondaryInk : .clear
    }

    @ViewBuilder private var status: some View {
        if let message {
            AutoFillErrorText(message)
                .padding(.top, 8)
                .transition(.opacity)
        }

        if let until = lockoutUntil {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(0, Int(until.timeIntervalSince(context.date).rounded(.up)))
                Text(remaining > 0
                     ? String(localized: "views.tooManyAttemptsTry \(Self.duration(remaining))")
                     : String(localized: "views.canTryAgain"))
                    .font(.footnote)
                    .monospacedDigit()
                    .foregroundStyle(.secondaryInk)
                    .multilineTextAlignment(.center)
            }
            .padding(.top, 8)
        }
    }

    /// Empty field with biometrics on: the biometric button leads. Something typed: "Déverrouiller"
    /// leads and biometrics stay one tap away.
    @ViewBuilder private var actions: some View {
        VStack(spacing: 8) {
            if biometrics, password.isEmpty {
                AutoFillPrimaryButton {
                    Task { await unlockWithBiometrics() }
                } label: {
                    if unlocking {
                        ProgressView()
                    } else {
                        Label("views.unlockWith \(Self.biometryName)", systemImage: Self.biometrySymbol)
                    }
                }
                .disabled(unlocking)
                .accessibilityLabel(Text("views.unlockWith \(Self.biometryName)"))
                .accessibilityIdentifier("autofill.biometrics")
            } else {
                AutoFillPrimaryButton {
                    Task { await unlockWithPassword() }
                } label: {
                    if unlocking { ProgressView() } else { Text("common.unlock") }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || unlocking || lockedOut)
                .accessibilityLabel(Text("common.unlock"))
                .accessibilityIdentifier("autofill.unlock")
                if biometrics {
                    Button {
                        Task { await unlockWithBiometrics() }
                    } label: {
                        Text("views.use \(Self.biometryName)")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(.actionInk)
                            #if os(iOS)
                            .frame(minHeight: 44)
                            #else
                            .frame(minHeight: 28)
                            #endif
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(unlocking)
                    .accessibilityLabel(Text("views.unlockWith \(Self.biometryName)"))
                    .accessibilityIdentifier("autofill.biometrics")
                }
            }
        }
    }

    // MARK: - State

    private var lockoutUntil: Date? {
        _ = lockoutRefresh
        guard let until = settings.lockoutUntil, until > Date() else { return nil }
        return until
    }

    private var lockedOut: Bool { lockoutUntil != nil }

    private static func duration(_ seconds: Int) -> String {
        seconds < 60 ? "\(seconds) s" : "\(seconds / 60) min \(String(format: "%02d", seconds % 60)) s"
    }

    /// The name shown on the biometric button.
    private static let biometryName: String = {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .opticID: return "Optic ID"
        case .touchID: return "Touch ID"
        default:
            #if os(macOS)
            return "Touch ID"
            #else
            return "Face ID"
            #endif
        }
    }()

    private static var biometrySymbol: String {
        switch biometryName {
        case "Touch ID": "touchid"
        case "Optic ID": "opticid"
        default: "faceid"
        }
    }

    // MARK: - Actions

    /// The password is passed as typed, never trimmed (the core normalizes it). Success moves the
    /// model to the request's screen; a failure stays here with the session's error. The field is
    /// emptied on submission and the password goes into a wipeable buffer at once, crossing the FFI
    /// as bytes (the field's own `String` cannot be wiped, R5).
    private func unlockWithPassword() async {
        guard !password.isEmpty, !unlocking, !lockedOut else { return }
        message = nil
        busy = true
        session.lastError = nil
        let typed = SecretBytes(utf8: password)
        password = ""
        defer { typed.wipe() }
        await model.unlock(password: typed)
        busy = false
        guard model.screen == .locked else { return }
        switch session.lastError {
        case .wrongPassword?:
            // The attempts left before the unlock waits; at none, the wait message takes over.
            let left = VaultSession.lockoutThreshold - settings.failedUnlocks
            message = left > 0
                ? String(localized: "views.wrongPasswordLeft \(left)")
                : String(localized: "views.incorrectPassword")
        case .lockedOut?, .passwordRequired?, nil:
            message = nil
        case let failure?:
            message = failure.localizedMessage
        }
        fieldFocused = true
    }

    /// Any refusal (cancel, reboot, 14 days, biometry change) leaves the password field.
    private func unlockWithBiometrics() async {
        guard !unlocking else { return }
        message = nil
        busy = true
        await model.unlockWithBiometrics()
        busy = false
        if model.screen == .locked { fieldFocused = true }
    }
}
