import SwiftUI
import VaultKit

/// What a letter is written to.
enum PrivacyLetterTarget: Identifiable {
    case broker(FfiBroker, PrivacyResidence)
    /// A site of the over-sharing view: the person adds its privacy contact.
    case site(String, PrivacyResidence)
    case followUp(FfiPrivacyRequest)

    var id: String {
        switch self {
        case .broker(let b, _): "broker." + b.id
        case .site(let s, _): "site." + s
        case .followUp(let r): "followup." + r.id
        }
    }
}

/// A GDPR or CCPA letter the person sends from their own mail app (mode A, spec 6.1): the core
/// writes it, the person reads it, Mail opens with it, and "I sent it" starts the tracking and
/// the reminders. Nothing is sent by Cléon.
struct PrivacyLetterSheet: View {
    let privacy: PrivacyModel
    let target: PrivacyLetterTarget
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    @State private var fullName = ""
    @State private var email = ""
    @State private var identifiers = ""
    @State private var contact = ""
    @State private var to = ""
    @State private var letter: FfiLetter?
    @State private var failure = false

    private var targetName: String {
        switch target {
        case .broker(let b, _): b.name
        case .site(let s, _): s
        case .followUp(let r): r.targetName
        }
    }

    private var template: String {
        switch target {
        case .broker(_, let residence), .site(_, let residence):
            residence.template(french: PrivacyModel.french)
        case .followUp(let r):
            (try? privacyFollowupTemplate(template: r.template)) ?? "followup_gdpr_en"
        }
    }

    private var law: String {
        switch target {
        case .broker(_, let residence), .site(_, let residence): residence.law
        case .followUp(let r): r.law
        }
    }

    private var broker: FfiBroker? {
        if case .broker(let b, _) = target { return b }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                if let broker {
                    Section {
                        if broker.url != nil {
                            Text("privacy.letter.formFirst").font(.footnote)
                        }
                        if broker.emailIsRegistryContact {
                            Text("privacy.letter.registryContact").font(.footnote).foregroundStyle(.secondary)
                        }
                        if broker.requiresId {
                            Text("privacy.letter.requiresId").font(.footnote).foregroundStyle(.orange)
                        }
                        if let url = broker.url.flatMap(URL.init(string:)) {
                            Button {
                                openURL(url)
                            } label: {
                                Label("privacy.letter.openForm", systemImage: "safari")
                            }
                        }
                    } header: {
                        Text(verbatim: broker.name)
                    }
                }
                Section {
                    TextField(text: $fullName) { Text("privacy.letter.fullName") }
                        .textContentType(.name)
                    Picker(selection: $email) {
                        ForEach(privacy.emails, id: \.address) { Text(verbatim: $0.address).tag($0.address) }
                    } label: {
                        Text("privacy.letter.email")
                    }
                    TextField(text: $identifiers) { Text("privacy.letter.identifiers") }
                    TextField(text: $contact) { Text("privacy.letter.contact") }
                    TextField(text: $to) { Text("privacy.letter.to") }
                        #if os(iOS)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        #endif
                        .autocorrectionDisabled()
                } footer: {
                    Text("privacy.letter.localOnly")
                }
                Section {
                    Button("privacy.letter.preview") { render() }
                        .disabled(fullName.trimmingCharacters(in: .whitespaces).isEmpty || email.isEmpty)
                    if let letter {
                        Text(verbatim: letter.subject).font(.headline)
                        Text(verbatim: letter.body).font(.callout).textSelection(.enabled)
                        if let url = privacyMailto(to: to, letter: letter).flatMap(URL.init(string:)) {
                            Button {
                                openURL(url)
                            } label: {
                                Label("privacy.letter.openMail", systemImage: "envelope")
                            }
                            .accessibilityIdentifier("privacy.letter.openMail")
                        }
                        Button("privacy.letter.sent") {
                            Task {
                                await markSent()
                                dismiss()
                            }
                        }
                        .accessibilityIdentifier("privacy.letter.sent")
                    }
                    if failure {
                        Text("privacy.letter.failed").font(.footnote).foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text(verbatim: targetName))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("privacy.cancel") { dismiss() }
                }
            }
            .onAppear(perform: prefill)
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 600)
        #endif
    }

    private func prefill() {
        email = privacy.emails.first?.address ?? ""
        switch target {
        case .broker(let b, _): to = b.email ?? ""
        case .site: to = ""
        case .followUp(let r): to = r.to
        }
    }

    private func render() {
        var first: String?
        if case .followUp(let r) = target, let sent = r.sentAt {
            first = PrivacyModel.dayText(Date(timeIntervalSince1970: TimeInterval(sent)))
        }
        let input = FfiLetterInput(
            fullName: fullName, email: email,
            identifiers: identifiers.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
            contact: contact, date: PrivacyModel.dayText(Date()), authority: "", firstSent: first)
        do {
            letter = try privacyRenderLetter(template: template, input: input)
            failure = false
        } catch {
            letter = nil
            failure = true
        }
    }

    private func markSent() async {
        let now = Int64(Date().timeIntervalSince1970)
        switch target {
        case .followUp(var r):
            r.followUps += 1
            r.statusAt = now
            await privacy.save(r)
        case .broker, .site:
            let id: String
            if case .broker(let b, _) = target { id = b.id } else if case .site(let s, _) = target { id = "site:" + s } else { id = "" }
            await privacy.save(FfiPrivacyRequest(
                id: VaultSession.newPrivacyRequestID(), targetId: id, targetName: targetName, law: law,
                channel: to.isEmpty ? .webForm : .email, to: to, template: template, mode: .selfSent, sentAt: now,
                status: .sent, statusAt: now, followUps: 0, managedRef: nil, note: ""))
        }
    }
}
