#if os(macOS)
import AppKit
import DesignKit
import SwiftUI
import VaultKit

/// Shows the questions of the SSH agent and the MCP server in a floating panel, one at a time, above
/// every window (the main window may be closed: the agent still asks). The panel says exactly what is
/// asked: the client, the action, the vault, item and field, never a value.
@MainActor
final class ApprovalPanelController {
    private let hosts: DeveloperHosts
    private var panel: NSPanel?
    private var shownID: UUID?
    /// The outcome line stays this long once the question is settled ("Approuvé sur …").
    private static let outcomeDelay: Duration = .milliseconds(1600)
    private var hiding: Task<Void, Never>?

    init(hosts: DeveloperHosts) {
        self.hosts = hosts
        observe()
    }

    private func observe() {
        withObservationTracking {
            _ = hosts.prompts
            _ = hosts.lastOutcome
        } onChange: { [weak self] in
            Task { @MainActor in
                self?.refresh()
                self?.observe()
            }
        }
        refresh()
    }

    private func refresh() {
        guard let prompt = hosts.prompts.first else {
            // The question on screen was settled: where the answer came from, briefly.
            if let id = shownID, let outcome = hosts.lastOutcome, outcome.promptID == id, let panel {
                shownID = nil
                show(ApprovalOutcomeView(outcome: outcome), in: panel)
                hiding?.cancel()
                hiding = Task { @MainActor [weak self] in
                    try? await Task.sleep(for: Self.outcomeDelay)
                    guard !Task.isCancelled, let self, self.shownID == nil else { return }
                    self.panel?.orderOut(nil)
                    self.hiding = nil
                }
                return
            }
            // An outcome is on screen: it hides by itself.
            guard hiding == nil else { return }
            panel?.orderOut(nil)
            shownID = nil
            return
        }
        guard prompt.id != shownID else { return }
        hiding?.cancel()
        hiding = nil
        shownID = prompt.id
        let id = prompt.id
        let view = ApprovalPanelContent(hosts: hosts, prompt: prompt) { [weak self] decision in
            self?.hosts.answer(id, with: decision)
        }
        let panel = self.panel ?? makePanel()
        show(view, in: panel)
        panel.center()
        NSApp.activate()
        panel.makeKeyAndOrderFront(nil)
        self.panel = panel
    }

    private func show(_ view: some View, in panel: NSPanel) {
        panel.contentView = NSHostingView(rootView: view)
        panel.setContentSize(panel.contentView?.fittingSize ?? NSSize(width: 460, height: 320))
    }

    private func makePanel() -> NSPanel {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 320),
            styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isMovableByWindowBackground = true
        return panel
    }
}

/// The question on screen, with the iPhone line kept current (the race moves on while it shows).
private struct ApprovalPanelContent: View {
    let hosts: DeveloperHosts
    let prompt: DeveloperPrompt
    let answer: (FfiDecision) -> Void

    var body: some View {
        ApprovalView(
            prompt: prompt, phoneNotice: hosts.prompts.first { $0.id == prompt.id }?.phoneNotice ?? prompt.phoneNotice,
            answer: answer)
    }
}

/// Where the answer was given, shown a moment after the question closes.
struct ApprovalOutcomeView: View {
    let outcome: ApprovalOutcome

    var body: some View {
        Label {
            Text(outcome.text).font(.headline)
        } icon: {
            Image(systemName: outcome.approved ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(outcome.approved ? Theme.RX.Palette.positive.color : Theme.RX.Palette.warning.color)
                .font(.title2)
        }
        .padding(Theme.Space.xl)
        .frame(width: 460, alignment: .leading)
        .accessibilityIdentifier("approval.outcome")
    }
}

/// One question: approve a request, or pair a client. Who asks, what for, then the answers.
struct ApprovalView: View {
    let prompt: DeveloperPrompt
    /// "Envoyé à <iPhone>" or "iPhone indisponible : approuve ici", nil when the iPhone is not asked.
    var phoneNotice: String?
    let answer: (FfiDecision) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.l) {
            switch prompt.kind {
            case .approval(let request): approval(request)
            case .pairing(let client): pairing(client)
            }
        }
        .padding(Theme.Space.xl)
        .frame(width: 460, alignment: .leading)
        // A container: the buttons keep their own identifiers.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("approval.panel")
    }

    @ViewBuilder private func approval(_ r: FfiApprovalRequest) -> some View {
        Text(r.surface == "ssh" ? "Demande de l'agent SSH" : "Demande d'un agent IA")
            .font(.subheadline)
            .foregroundStyle(.secondary)
        AgentIdentity(name: r.client, verified: r.clientVerified)
        Text(Self.actionTitle(r.action)).font(.title3.weight(.semibold))
        if r.action == "external_action" {
            // The text is the agent's (or its hook's): read it before approving.
            StateNote(Text("agents.externalWarning"), tone: .warning)
                .font(.callout)
        }
        // A web fill: the site the values go to, in large type (spec 4).
        let isFill = r.action == "fill_login" || r.action == "fill_card"
        if isFill, let site = r.details.first(where: { $0.label == "site" })?.value {
            Text(site)
                .font(.largeTitle.weight(.bold))
                .lineLimit(1)
                .minimumScaleFactor(0.5)
                .textSelection(.enabled)
                .accessibilityIdentifier("approval.site")
        }
        if !r.targets.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                ForEach(Array(r.targets.enumerated()), id: \.offset) { _, t in
                    Text(verbatim: [t.vault, t.item, t.field].compactMap { $0 }.joined(separator: " › "))
                        .font(.callout)
                }
            }
        }
        let isMission = r.action == "open_mission"
        let merged = AgentRequestText.merged(r.details)
        let details = isFill ? merged.filter { $0.label != "site" } : merged
        if !details.isEmpty {
            let lines = Group {
                if isMission {
                    // The sites in large type, the quoted request and the duration (spec 3.1).
                    AgentMissionSummary(details: details)
                } else {
                    AgentDetails(details: details, appTarget: AgentRequestText.isAppTarget(r.details))
                }
            }
            // A long command or request scrolls inside the panel, so the answers stay on screen.
            ViewThatFits(in: .vertical) {
                lines
                ScrollView { lines }
            }
            .frame(maxHeight: Self.detailsHeight)
        }
        if r.action == "fill_card" {
            Text("developer.cardAskedEveryTime")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        if let phoneNotice {
            Text(verbatim: phoneNotice)
                .font(.callout)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("approval.phone")
        }
        HStack {
            Button("app.refuse", role: .cancel) { answer(.deny) }
                .keyboardShortcut(.cancelAction)
                .accessibilityIdentifier("approval.deny")
            Spacer()
            if r.rememberAllowed {
                Menu("developer.allowFor") {
                    Button("developer.n5Minutes") { answer(.allowForMinutes(minutes: 5)) }
                    Button("developer.n15Minutes") { answer(.allowForMinutes(minutes: 15)) }
                    Button("developer.n1Hour") { answer(.allowForMinutes(minutes: 60)) }
                }
                .fixedSize()
                .accessibilityIdentifier("approval.allowFor")
            }
            Button("developer.allowOnce") { answer(.allowOnce) }
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("approval.allowOnce")
        }
    }

    @ViewBuilder private func pairing(_ c: FfiMcpClient) -> some View {
        Text("developer.pairAiAgent").font(.title3.weight(.semibold))
        Text("developer.wantsToUseOnepass \(c.label)")
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Text("developer.verifiedIdentity").font(.caption).foregroundStyle(.secondary)
            Text(c.id).font(.callout.monospaced()).textSelection(.enabled)
        }
        Text("developer.oncePairedItSees")
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        HStack {
            Button("app.refuse", role: .cancel) { answer(.deny) }
                .keyboardShortcut(.cancelAction)
            Spacer()
            Button("developer.pair") { answer(.allowOnce) }
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("approval.pair")
        }
    }

    private static let detailsHeight: CGFloat = 260

    static func actionTitle(_ action: String) -> String { AgentRequestText.actionTitle(action) }
}
#endif
