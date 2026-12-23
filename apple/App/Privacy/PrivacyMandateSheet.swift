import SwiftUI
import VaultKit

/// "Do it for me" (mode B, spec 7): the person reads the whole mandate, the brokers it covers and
/// the data sent, types their full name and signs. The profile is sealed to the service's key on
/// the device. Only brokers that take email are covered; the others stay letters to send oneself.
struct PrivacyMandateSheet: View {
    let privacy: PrivacyModel
    @Environment(\.dismiss) private var dismiss

    @State private var fullName = ""
    @State private var email = ""
    @State private var identifiers = ""
    @State private var city = ""
    @State private var region = ""
    @State private var country = ""
    @State private var signedName = ""
    @State private var busy = false
    @State private var message: LocalizedStringKey?

    private var covered: [FfiBroker] { privacy.brokers.filter { $0.email != nil } }

    private var text: String {
        PrivacyMandateText.render(
            french: PrivacyModel.french, fullName: fullName,
            place: [city, region, country].filter { !$0.isEmpty }.joined(separator: ", "),
            email: email, targets: covered.map(\.name), starts: PrivacyModel.dayText(Date()),
            ends: PrivacyModel.dayText(Calendar.current.date(byAdding: .day, value: 364, to: Date()) ?? Date()))
    }

    private var canSign: Bool {
        let name = fullName.trimmingCharacters(in: .whitespaces)
        return !name.isEmpty && signedName.trimmingCharacters(in: .whitespaces) == name && !email.isEmpty
            && !covered.isEmpty && !busy
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField(ink: "privacy.letter.fullName", text: $fullName)
                    Picker(selection: $email) {
                        ForEach(privacy.emails, id: \.address) { Text(verbatim: $0.address).tag($0.address) }
                    } label: {
                        Text("privacy.mandate.verifiedEmail")
                    }
                    TextField(ink: "privacy.letter.identifiers", text: $identifiers)
                    TextField(ink: "privacy.mandate.city", text: $city)
                    TextField(ink: "privacy.mandate.region", text: $region)
                    TextField(ink: "privacy.mandate.country", text: $country)
                } header: {
                    SettingsHeader("privacy.mandate.dataHeader")
                } footer: {
                    SettingsFootnote("privacy.mandate.dataFooter")
                }
                Section {
                    Text("privacy.mandate.covered \(covered.count) \(privacy.brokers.count - covered.count)")
                    Text(verbatim: text).font(.footnote).textSelection(.enabled)
                } header: {
                    SettingsHeader("privacy.mandate.textHeader")
                }
                Section {
                    TextField(ink: "privacy.mandate.typeName", text: $signedName)
                    Button("privacy.mandate.sign") { sign() }
                        .disabled(!canSign)
                        .accessibilityIdentifier("privacy.mandate.sign")
                    if busy { ProgressView() }
                    if let message { StateNote(Text(message)) }
                } footer: {
                    SettingsFootnote("privacy.mandate.signFooter")
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("privacy.mandate.title"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("privacy.cancel") { dismiss() }
                        .tint(.primary)
                }
            }
            .onAppear { email = privacy.emails.first?.address ?? "" }
        }
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 680)
        #endif
    }

    private func sign() {
        busy = true
        message = nil
        Task {
            do {
                _ = try await privacy.createMandate(
                    fullName: fullName.trimmingCharacters(in: .whitespaces), email: email,
                    identifiers: identifiers.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { !$0.isEmpty },
                    city: city, region: region, country: country)
                busy = false
                dismiss()
            } catch {
                busy = false
                message = PrivacyEmailSheet.text(error)
            }
        }
    }
}
