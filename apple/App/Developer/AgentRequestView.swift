import DesignKit
import SwiftUI
import VaultKit

/// French names of what an agent asks (fixed English keys from the servers), shared by the Mac
/// approval panel and the iPhone request screen.
enum AgentRequestText {
    /// `appTarget`: the fill goes to the frontmost app, not to a browser tab (the `browser` detail
    /// is "app"): the `tab` row then carries the app's name and says so.
    static func detailLabel(_ label: String, appTarget: Bool = false) -> String {
        if appTarget {
            if label == "browser" { return String(localized: "developer.targetLabel") }
            // The app's own row is `app`; `tab` carries the page title shown in it.
            if label == "tab" { return String(localized: "agents.pageTitleLabel") }
        }
        return switch label {
        case "key": String(localized: "app.key")
        case "fingerprint": String(localized: "app.fingerprint")
        case "process": String(localized: "developer.program")
        case "destination": String(localized: "Destination")
        case "forwarded": String(localized: "developer.forwardedConnection")
        case "namespace": String(localized: "developer.namespace")
        case "warning": String(localized: "developer.warning")
        case "command": String(localized: "developer.command")
        case "cwd": String(localized: "app.folder")
        case "template": String(localized: "developer.template")
        case "output": String(localized: "developer.fileWritten")
        case "overwrite": String(localized: "app.replace")
        case "reference": String(localized: "developer.secret")
        case "title": String(localized: "app.title")
        case "username": String(localized: "developer.username")
        case "url": String(localized: "developer.website")
        case "site": String(localized: "developer.siteLabel")
        case "tab": String(localized: "developer.tabLabel")
        case "card": String(localized: "developer.cardLabel")
        case "browser": String(localized: "developer.browserLabel")
        case "action": String(localized: "agents.detailAction")
        case "reason": String(localized: "agents.detailReason")
        case "lease_days": String(localized: "agents.leaseLength")
        case "app": String(localized: "developer.appLabel")
        case "request": String(localized: "agents.detailRequest")
        case "sites": String(localized: "agents.detailSites")
        case "duration": String(localized: "agents.detailDuration")
        default: label
        }
    }

    /// Whether the details name the frontmost app as the target (`fill_in_browser` with
    /// `{"app":"frontmost"}`): only that target sends `browser` = "app".
    static func isAppTarget(_ details: [FfiDetail]) -> Bool {
        details.contains { $0.label == "browser" && $0.value == "app" }
    }

    /// The details where one character must not pass for another: drawn monospaced.
    static func isCode(_ label: String) -> Bool {
        ["key", "fingerprint", "destination", "namespace", "command", "cwd", "template", "output", "reference", "url"]
            .contains(label)
    }

    static func detailValue(_ value: String, label: String = "") -> String {
        // Only the browser row names a browser kind: "cdp" elsewhere (a tab
        // title, a site) is shown as it is.
        if label == "browser" && value == "cdp" { return String(localized: "developer.cdpBrowser") }
        if label == "browser" && value == "app" { return String(localized: "developer.targetApp") }
        if label == "lease_days", let days = Int(value) { return String(localized: "agents.days \(days)") }
        if label == "request" { return quoted(value) }
        if label == "duration", value.hasSuffix(" min"), let minutes = Int(value.dropLast(4)) {
            return duration(minutes: minutes)
        }
        switch value {
        case "yes": return String(localized: "oui")
        case "no": return String(localized: "developer.no")
        default: return value
        }
    }

    static func actionTitle(_ action: String) -> String {
        switch action {
        case "ssh_sign": String(localized: "developer.signWithSshKey")
        case "run_with_secrets": String(localized: "developer.runCommandWithSecrets")
        case "fill_template": String(localized: "developer.fillFileWithSecrets")
        case "create_login": String(localized: "developer.createLogin")
        case "totp_code": String(localized: "developer.readOneTimeCode")
        case "reveal_secret": String(localized: "developer.revealSecret")
        case "remote_unlock": String(localized: "developer.unlockForAgents")
        case "remote_unlock_pair": String(localized: "developer.turnOnRemoteUnlock")
        case "fill_login": String(localized: "developer.fillLoginInPage")
        case "fill_card": String(localized: "developer.fillCardInPage")
        case "external_action": String(localized: "agents.externalAction")
        case "renew_lease": String(localized: "agents.renewLeaseAction")
        case "open_mission": String(localized: "agents.openMissionAction")
        default: action
        }
    }

    /// The details with the lines a long value was cut into (`<label> (continued)`, 150
    /// characters each) joined back to the line they continue.
    static func merged(_ details: [FfiDetail]) -> [FfiDetail] {
        let suffix = " (continued)"
        var out: [FfiDetail] = []
        for d in details {
            if d.label.hasSuffix(suffix), let last = out.last, last.label == String(d.label.dropLast(suffix.count)) {
                out[out.count - 1] = FfiDetail(label: last.label, value: last.value + d.value)
            } else {
                out.append(d)
            }
        }
        return out
    }

    /// The user's request as the agent quoted it (`"..."` from the server), in this language's
    /// quotation marks.
    static func quoted(_ value: String) -> String {
        var text = Substring(value)
        if text.count >= 2, text.first == "\"", text.last == "\"" { text = text.dropFirst().dropLast() }
        return String(localized: "agents.missionRequest \(String(text))")
    }

    /// The sites of a mission (`a.com, b.com` from the server), one per entry.
    static func sites(_ value: String) -> [String] {
        value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    static func duration(minutes: Int) -> String {
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = minutes >= 60 ? [.hour, .minute] : [.minute]
        formatter.unitsStyle = .short
        return formatter.string(from: TimeInterval(minutes) * 60) ?? "\(minutes) min"
    }
}

/// What an `open_mission` asks (spec 3.1 and 7), shared by the Mac panel and the iPhone sheet:
/// the sites in large type, one per line, then the user's request quoted in full and the
/// duration, each under its label, so the owner sees at once a site the request never named.
struct AgentMissionSummary: View {
    let details: [FfiDetail]

    var body: some View {
        let lines = AgentRequestText.merged(details)
        let value = { (label: String) in lines.first(where: { $0.label == label })?.value }
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            if let sites = value("sites") {
                row("sites") {
                    VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                        ForEach(AgentRequestText.sites(sites), id: \.self) { site in
                            Text(verbatim: site)
                                .font(.title.weight(.bold))
                                // Never cut: the end of the name is what tells two sites apart.
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                    .accessibilityIdentifier("mission.sites")
                }
            }
            if let request = value("request") {
                row("request") {
                    Text(verbatim: AgentRequestText.quoted(request))
                        .font(.body)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("mission.request")
                }
            }
            if let duration = value("duration") {
                row("duration") {
                    Text(verbatim: AgentRequestText.detailValue(duration, label: "duration"))
                        .font(.callout)
                }
            }
            Text("agents.missionCheckHint")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func row(_ label: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Text(verbatim: AgentRequestText.detailLabel(label)).font(.caption).foregroundStyle(.secondary)
            content()
        }
    }
}

/// What an agent may do with a vault (the scopes of the MCP policy), in the order of the menus.
enum AgentScope {
    static let all: [(key: String, title: LocalizedStringResource)] = [
        ("metadata", "Métadonnées"), ("use", "Utiliser"), ("write", "Créer"),
        ("totp", "Codes à usage unique"), ("reveal", "Révéler"), ("fill", "developer.webFillScope"),
    ]

    static func names(_ scopes: [String]) -> String {
        scopes.map { scope in all.first { $0.key == scope }.map { String(localized: $0.title) } ?? scope }
            .joined(separator: ", ")
    }
}

/// Who asks: the name the client gives itself, and whether its signature backs it.
struct AgentIdentity: View {
    let name: String
    let verified: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Text(verbatim: name).font(.headline)
            if verified {
                Text("Identité vérifiée par sa signature").font(.subheadline).foregroundStyle(.secondary)
            } else {
                StateNote(Text("Identité non vérifiée"), tone: .warning).font(.subheadline)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

/// What is asked, line by line. Never cut: the approval covers the whole text.
struct AgentDetails: View {
    let details: [FfiDetail]
    var appTarget = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.s) {
            ForEach(Array(details.enumerated()), id: \.offset) { _, detail in
                VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                    Text(AgentRequestText.detailLabel(detail.label, appTarget: appTarget))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(AgentRequestText.detailValue(detail.value, label: detail.label))
                        .font(AgentRequestText.isCode(detail.label) ? .callout.monospaced() : .callout)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

#if os(iOS)
/// The requests waiting on this iPhone (opened from the notification or as they arrive). Nothing is
/// answered from the notification itself: every answer is made here, after Face ID.
struct AgentRequestsSheet: View {
    let agents: PhoneAgents
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: Theme.Space.l) {
                    if agents.clockLooksWrong {
                        StateNote(Text(RemoteResponderError.clockSkew.message), tone: .warning)
                            .font(.callout)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .accessibilityIdentifier("agents.clockHint")
                    }
                    if agents.requests.isEmpty {
                        ContentUnavailableView(
                            "Aucune demande en attente", systemImage: "checkmark.circle",
                            description: Text("developer.requestsFromMacsAgents"))
                    }
                    ForEach(agents.requests) { request in
                        AgentRequestView(agents: agents, request: request)
                    }
                }
                .padding()
            }
            .navigationTitle("developer.agentRequests")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("OK") { dismiss() }
                }
            }
        }
        // An expired request leaves the screen on its own.
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                await agents.expireStale()
            }
        }
    }
}

/// One request (agent-ready spec 7): who asks, what for, the confirmation code, then "Autoriser une
/// fois", "Autoriser 5 min" (when allowed) and "Refuser".
/// An unlock shows who asks and the agents window instead of items; a pairing shows the two letters
/// the Mac shows.
struct AgentRequestView: View {
    let agents: PhoneAgents
    let request: OpenedRequest
    @State private var busy = false
    @State private var error: String?

    private var body_: FfiRequestBody { request.body }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            if request.isPairing {
                pairing
            } else {
                Text("developer.requestFromAgentOn \(request.macName)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                AgentIdentity(name: body_.client, verified: body_.clientVerified)
                Text(request.isUnlock
                     ? String(localized: "developer.lockedUnlockItFor \(request.macName)")
                     : AgentRequestText.actionTitle(body_.action))
                    .font(.title3.weight(.semibold))
                    .fixedSize(horizontal: false, vertical: true)
                if request.isExternalAction {
                    // The text is the agent's (or its hook's): read it before approving.
                    StateNote(Text("agents.externalWarning"), tone: .warning)
                        .font(.callout)
                }
                if request.isUnlock, let minutes = body_.windowMinutes {
                    Text("developer.agentsWindow \(Self.duration(minutes))")
                        .font(.callout)
                        .accessibilityIdentifier("agentRequest.window")
                }
                if !request.isUnlock && !body_.targets.isEmpty {
                    VStack(alignment: .leading, spacing: Theme.Space.xs) {
                        ForEach(Array(body_.targets.enumerated()), id: \.offset) { _, target in
                            Text(verbatim: target).font(.callout)
                        }
                    }
                }
                if body_.action == "open_mission" {
                    AgentMissionSummary(details: body_.details)
                } else if !body_.details.isEmpty {
                    AgentDetails(
                        details: AgentRequestText.merged(body_.details),
                        appTarget: AgentRequestText.isAppTarget(body_.details))
                }
                if !body_.confirmCode.isEmpty {
                    code(body_.confirmCode, caption: "developer.codeShownToAgent")
                }
            }
            if let error {
                StateNote(Text(error)).font(.callout)
            }
            buttons
        }
        .padding(Theme.Space.l)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: .rect(cornerRadius: Theme.Radius.card, style: .continuous))
        .disabled(busy)
        // A container: the buttons keep their own identifiers.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("agentRequest")
    }

    @ViewBuilder private var pairing: some View {
        Text("developer.turnOnRemoteUnlock \(request.macName)")
            .font(.title3.weight(.semibold))
            .fixedSize(horizontal: false, vertical: true)
        Text("developer.iphoneWillKeepKey")
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        code(body_.confirmCode, caption: "developer.checkMacShowsSame")
    }

    /// The letters as the Mac shows them, to compare one by one.
    private func code(_ value: String, caption: LocalizedStringKey) -> some View {
        let letters = value.uppercased()
        return VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Text(caption).font(.caption).foregroundStyle(.secondary)
            Text(verbatim: letters)
                .font(.largeTitle.monospaced().bold())
                .accessibilityIdentifier("agentRequest.code")
        }
    }

    @ViewBuilder private var buttons: some View {
        if request.isPairing {
            VStack(spacing: Theme.Space.s) {
                Button {
                    run { try await agents.acceptEnrollment(request) }
                } label: {
                    Text("app.turnOn").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).tint(Theme.accent)
                .accessibilityIdentifier("agentRequest.accept")
                Button(role: .cancel) {
                    Task { await agents.dismiss(request) }
                } label: {
                    Text("app.refuse").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("agentRequest.deny")
            }
            .controlSize(.large)
        } else {
            VStack(spacing: Theme.Space.s) {
                Button {
                    run { try await agents.answer(request, decision: .once) }
                } label: {
                    Text("developer.allowOnce").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).tint(Theme.accent)
                .accessibilityIdentifier("agentRequest.allowOnce")
                if request.mayGrantMinutes {
                    Button {
                        run { try await agents.answer(request, decision: .grant5m) }
                    } label: {
                        Text("developer.allowFor5Min").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("agentRequest.allowFor")
                }
                Button(role: .destructive) {
                    run { try await agents.answer(request, decision: .denied) }
                } label: {
                    Text("app.refuse").frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("agentRequest.deny")
            }
            .controlSize(.large)
        }
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                try await work()
            } catch let failure as RemoteResponderError {
                error = failure.message
            } catch {
                self.error = RemoteResponderError.unavailable.message
            }
        }
    }

    static func duration(_ minutes: UInt32) -> String {
        AgentRequestText.duration(minutes: Int(minutes))
    }
}
#endif
