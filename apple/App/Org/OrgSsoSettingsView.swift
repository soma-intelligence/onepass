import SwiftUI
import VaultKit

/// Réglages > Organisation > Connexion unique (Owner and Admin, console devices). The IdP the org
/// signs in with, the domains it vouches for, and whether joining and reading need it. Publishing
/// signs the configuration on this device (presence first); other devices check that signature.
/// SSO proves who a member is; it never opens a vault.
struct OrgSsoSettingsView: View {
    let org: OrgSession

    @State private var provider: Provider = .google
    @State private var tenant = ""
    @State private var issuer = ""
    @State private var clientID = ""
    @State private var domains = ""
    @State private var joinRequired = true
    @State private var sessionRequired = false
    @State private var sessionHours = 12
    @State private var confirmation: OrgConfirmation?
    @State private var loaded = false

    enum Provider: Hashable, CaseIterable {
        case google, entra, okta, generic

        var title: String {
            switch self {
            case .google: "Google Workspace"
            case .entra: "Microsoft Entra ID"
            case .okta: "Okta"
            case .generic: String(localized: "org.sso.provider.generic")
            }
        }
    }

    private var settings: FfiSsoSettings? {
        let list = domains.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
            .filter { !$0.isEmpty }
        let client = clientID.trimmingCharacters(in: .whitespaces)
        guard !list.isEmpty, !client.isEmpty else { return nil }
        let ffi: FfiSsoProvider
        switch provider {
        case .google: ffi = .google
        case .entra:
            let t = tenant.trimmingCharacters(in: .whitespaces).lowercased()
            guard !t.isEmpty else { return nil }
            ffi = .entra(tenant: t)
        case .okta: ffi = .okta
        case .generic: ffi = .generic
        }
        let iss = orgSsoIssuer(provider: ffi) ?? issuer.trimmingCharacters(in: .whitespaces)
        guard iss.hasPrefix("https://") else { return nil }
        return FfiSsoSettings(
            provider: ffi, issuer: iss, clientId: client, domains: list, joinRequired: joinRequired,
            sessionHours: sessionRequired ? UInt16(sessionHours) : 0)
    }

    var body: some View {
        Form {
            Section {
                Picker("org.sso.provider", selection: $provider) {
                    ForEach(Provider.allCases, id: \.self) { Text(verbatim: $0.title).tag($0) }
                }
                .accessibilityIdentifier("org.sso.provider")
                switch provider {
                case .entra:
                    TextField("org.sso.tenant", text: $tenant, prompt: Text(verbatim: "00000000-0000-0000-0000-000000000000").inkPrompt)
                        .accessibilityIdentifier("org.sso.tenant")
                case .okta, .generic:
                    TextField("org.sso.issuer", text: $issuer, prompt: Text(verbatim: "https://acme.okta.com").inkPrompt)
                        .accessibilityIdentifier("org.sso.issuer")
                case .google:
                    EmptyView()
                }
                TextField(ink: "org.sso.clientID", text: $clientID)
                    .accessibilityIdentifier("org.sso.clientID")
                TextField("org.sso.domains", text: $domains, prompt: Text(verbatim: "acme.com").inkPrompt)
                    .accessibilityIdentifier("org.sso.domains")
            } footer: {
                SettingsFootnote("org.sso.redirect \(OrgSso.redirectURI)")
            }
            .autocorrectionDisabled()
            #if os(iOS) || os(visionOS)
            .textInputAutocapitalization(.never)
            #endif
            Section {
                Toggle("org.sso.joinRequired", isOn: $joinRequired)
                    .accessibilityIdentifier("org.sso.joinRequired")
            } footer: {
                SettingsFootnote("org.sso.joinRequired.footer")
            }
            Section {
                Toggle("org.sso.sessionRequired", isOn: $sessionRequired)
                    .accessibilityIdentifier("org.sso.sessionRequired")
                if sessionRequired {
                    Stepper(value: $sessionHours, in: 1...168) {
                        Text("org.sso.sessionHours \(sessionHours)")
                    }
                    .accessibilityIdentifier("org.sso.sessionHours")
                }
            } footer: {
                SettingsFootnote("org.sso.sessionRequired.footer")
            }
            Section {
                Button("org.sso.publish", action: publish)
                    .disabled(settings == nil)
                    .accessibilityIdentifier("org.sso.publish")
            } footer: {
                if let config = org.sso {
                    SettingsFootnote("org.sso.published \(Int(config.seq))")
                } else {
                    SettingsFootnote("org.sso.zeroKnowledge")
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("org.sso.title")
        .onAppear(perform: load)
        .sheet(item: $confirmation) { OrgConfirmSheet(confirmation: $0) }
    }

    /// The form starts from the accepted configuration, once.
    private func load() {
        guard !loaded else { return }
        loaded = true
        guard let s = org.sso?.settings else { return }
        switch s.provider {
        case .google: provider = .google
        case .entra(let t):
            provider = .entra
            tenant = t
        case .okta: provider = .okta
        case .generic: provider = .generic
        }
        issuer = s.issuer
        clientID = s.clientId
        domains = s.domains.joined(separator: ", ")
        joinRequired = s.joinRequired
        sessionRequired = s.sessionHours > 0
        if s.sessionHours > 0 { sessionHours = Int(s.sessionHours) }
    }

    private func publish() {
        guard let settings else { return }
        var rows = [
            OrgConfirmation.Row(label: String(localized: "org.sso.provider"), value: OrgSso.displayName(settings)),
            OrgConfirmation.Row(label: String(localized: "org.sso.domains"), value: settings.domains.joined(separator: ", ")),
        ]
        if settings.sessionHours > 0 {
            rows.append(OrgConfirmation.Row(
                label: String(localized: "org.sso.sessionRequired"),
                value: String(localized: "org.sso.sessionHours \(Int(settings.sessionHours))")))
        }
        confirmation = OrgConfirmation(
            title: String(localized: "org.sso.confirm"), rows: rows,
            note: String(localized: "org.sso.zeroKnowledge"),
            perform: { [org] password in try await org.publishSso(settings, password: password) })
    }
}

/// The member side: the org asks for an SSO session before its mailbox is read, or for an SSO
/// proof on this device's join request.
struct OrgSsoMemberSection: View {
    let org: OrgSession
    /// The join request waits for review: attach the proof to it. Else open a session.
    let joining: Bool

    @State private var busy = false
    @State private var message: String?
    @State private var done = false

    var body: some View {
        if let config = org.sso, joining ? config.settings.joinRequired : config.settings.sessionHours > 0 {
            Section {
                Button(action: run) {
                    Label(
                        String(localized: "org.sso.continue \(OrgSso.displayName(config.settings))"),
                        systemImage: done ? "checkmark.seal.fill" : "person.badge.key")
                }
                .disabled(busy)
                .accessibilityIdentifier(joining ? "org.sso.prove" : "org.sso.session")
            } footer: {
                if let message {
                    SettingsFootnote(Text(message))
                } else {
                    SettingsFootnote(Text(joining ? "org.sso.prove.footer" : "org.sso.session.footer"))
                }
            }
        }
    }

    private func run() {
        busy = true
        message = nil
        Task {
            defer { busy = false }
            do {
                if joining {
                    try await org.proveJoinWithSso(authenticate: OrgSsoWebAuth.sheet)
                    message = String(localized: "org.sso.prove.done")
                } else {
                    let end = try await org.openSsoSession(authenticate: OrgSsoWebAuth.sheet)
                    message = String(localized: "org.sso.session.until \(end.formatted(date: .abbreviated, time: .shortened))")
                }
                done = true
            } catch {
                message = OrgActionError(error).message
            }
        }
    }
}
