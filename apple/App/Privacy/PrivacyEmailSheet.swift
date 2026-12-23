import SwiftUI
import VaultKit

/// Checks one address of the vault against public breaches (spec 4): a 6-digit code proves the
/// person owns it, then the Soma server asks Have I Been Pwned. Only this address leaves the
/// device, and only now.
struct PrivacyEmailSheet: View {
    let privacy: PrivacyModel
    let email: String
    @Environment(\.dismiss) private var dismiss

    private enum Step { case start, code, done }
    @State private var step: Step = .start
    @State private var code = ""
    @State private var busy = false
    @State private var message: LocalizedStringKey?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(verbatim: email).font(.headline)
                    Text("privacy.verify.explain")
                }
                switch step {
                case .start:
                    Section {
                        Button("privacy.verify.sendCode") { run(next: .code) { try await privacy.sendCode(email) } }
                            .accessibilityIdentifier("privacy.verify.sendCode")
                        Button("privacy.verify.alreadyVerified") { run { try await privacy.check(email) } }
                    }
                case .code:
                    Section {
                        TextField(ink: "privacy.verify.code", text: $code)
                            .textContentType(.oneTimeCode)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif
                            .accessibilityIdentifier("privacy.verify.code")
                        Button("privacy.verify.submit") {
                            run { try await privacy.verifyAndCheck(email, code: code.trimmingCharacters(in: .whitespaces)) }
                        }
                        .disabled(code.trimmingCharacters(in: .whitespaces).count != 6)
                    } footer: {
                        SettingsFootnote("privacy.verify.codeFooter")
                    }
                case .done:
                    if let result = privacy.results[email] {
                        Section {
                            PrivacyBreachSummary(result: result)
                            Link(destination: PrivacyPage.hibpURL) { Text("privacy.breach.attribution") }
                        }
                    }
                    Section {
                        Button("privacy.verify.forget", role: .destructive) {
                            Task {
                                await privacy.forget(email)
                                dismiss()
                            }
                        }
                    } footer: {
                        SettingsFootnote("privacy.verify.forgetFooter")
                    }
                }
                if busy { ProgressView() }
                if let message { StateNote(Text(message)) }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("privacy.verify.title"))
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("privacy.done") { dismiss() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 420)
        #endif
    }

    /// Runs one call; a check that succeeds ends on the results.
    private func run(next: Step = .done, _ op: @escaping () async throws -> Void) {
        busy = true
        message = nil
        Task {
            do {
                try await op()
                step = next
            } catch {
                message = Self.text(error)
            }
            busy = false
        }
    }

    static func text(_ error: any Error) -> LocalizedStringKey {
        guard let error = error as? PrivacyServiceError else { return "privacy.error.generic" }
        return switch error {
        case .notVerified: "privacy.error.notVerified"
        case .badCode: "privacy.error.badCode"
        case .quota: "privacy.error.quota"
        case .notConfigured, .disabled: "privacy.breach.unavailable"
        case .network, .unavailable: "privacy.error.network"
        case .badRequest, .badSignature, .staleRequest, .notFound: "privacy.error.generic"
        }
    }
}
