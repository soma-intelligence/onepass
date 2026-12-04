import DesignKit
import SwiftUI
import VaultKit

/// "Agents IA" in an item's detail, below "Utilisation" (agent policy spec 2026-12-04): how AI
/// agents may use the item through the MCP server. One summary line, "Modifier les règles" (sheet)
/// and "Révoquer l'accès des agents". The journal of uses is the "Utilisation" section right above.
/// The MCP server enforces every rule; this screen only reads and writes them.
struct AgentPolicySection: View {
    let policy: FfiAgentPolicy?
    /// Editing is offered (not in Supprimés récemment, not in a read-only window).
    let editable: Bool
    /// Paired MCP agents known on this device (the Mac), offered as picks in the editor.
    let agents: [FfiAgent]
    let save: (FfiAgentPolicy) async -> Void
    let revoke: () async -> Void

    @State private var editing = false
    @State private var confirmRevoke = false

    var body: some View {
        if let policy {
            VStack(alignment: .leading, spacing: Theme.Space.s) {
                Text("item.agentPolicy")
                    .textCase(.uppercase)
                    .font(.caption.weight(.bold))
                    .tracking(0.6)
                    .foregroundStyle(.secondary)
                    .padding(.leading, Theme.Space.l)
                    .accessibilityAddTraits(.isHeader)
                EditorCard {
                    summaryRow(policy)
                    if let revoked = policy.revokedAt {
                        CardDivider()
                        HStack {
                            Text("item.agentPolicy.lastRevoked")
                                .font(.subheadline)
                            Spacer(minLength: 8)
                            Text(Date(timeIntervalSince1970: TimeInterval(revoked)), format: .relative(presentation: .named))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .editorRowPadding()
                        .accessibilityElement(children: .combine)
                    }
                    if editable, policy.state != .unreadable {
                        CardDivider()
                        Button("item.agentPolicy.edit") { editing = true }
                            .buttonStyle(.borderless)
                            .editorRowPadding()
                            .accessibilityIdentifier("item.agentPolicy.edit")
                        CardDivider()
                        Button("item.agentPolicy.revoke", role: .destructive) { confirmRevoke = true }
                            .buttonStyle(.borderless)
                            .editorRowPadding()
                            .accessibilityIdentifier("item.agentPolicy.revoke")
                    }
                }
            }
            .accessibilityIdentifier("item.agentPolicy")
            .sheet(isPresented: $editing) {
                AgentPolicyEditor(initial: policy, agents: agents) { edited in
                    await save(edited)
                }
            }
            .confirmationDialog("item.agentPolicy.revoke.title", isPresented: $confirmRevoke, titleVisibility: .visible) {
                Button("item.agentPolicy.revoke", role: .destructive) {
                    Task { await revoke() }
                }
                .accessibilityIdentifier("item.agentPolicy.revoke.confirm")
                Button("Annuler", role: .cancel) {}
            } message: {
                Text("item.agentPolicy.revoke.message")
            }
        }
    }

    private func summaryRow(_ policy: FfiAgentPolicy) -> some View {
        HStack(spacing: Theme.Space.m) {
            Image(systemName: Self.symbol(policy))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(.secondary)
                .frame(width: 20)
                .accessibilityHidden(true)
            Text(Self.summary(policy))
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
        }
        .editorRowPadding()
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("item.agentPolicy.summary")
    }

    static func symbol(_ p: FfiAgentPolicy) -> String {
        switch p.state {
        case .unreadable: return "exclamationmark.triangle"
        case .unset: return "sparkles"
        case .set: return p.blocked ? "hand.raised" : "sparkles"
        }
    }

    /// The one-line summary: the strongest rule first.
    static func summary(_ p: FfiAgentPolicy) -> LocalizedStringKey {
        switch p.state {
        case .unreadable: return "item.agentPolicy.summary.unreadable"
        case .unset: return "item.agentPolicy.summary.unset"
        case .set:
            if p.blocked { return "item.agentPolicy.summary.blocked" }
            if p.everyUse { return "item.agentPolicy.summary.everyUse" }
            let narrowed = p.grantTtlSecs != nil || p.grantMaxUses != nil || p.ratePerHour != nil
                || !p.clients.isEmpty || !p.tools.isEmpty || !p.programs.isEmpty || !p.hosts.isEmpty
            return narrowed ? "item.agentPolicy.summary.restricted" : "item.agentPolicy.summary.unset"
        }
    }
}

/// "Règles des agents": the editor of an item's agent policy. Every control only narrows what the
/// vault already allows; "Revenir aux règles du coffre" clears the policy (a revocation stays).
struct AgentPolicyEditor: View {
    @Environment(\.dismiss) private var dismiss
    let agents: [FfiAgent]
    let save: (FfiAgentPolicy) async -> Void

    @State private var draft: FfiAgentPolicy
    @State private var newClient = ""
    @State private var newProgram = ""
    @State private var newHost = ""
    @State private var saving = false

    static let ttlChoices: [UInt32?] = [nil, 300, 900, 1800, 3600]
    static let countChoices: [UInt32?] = [nil, 1, 3, 5, 10, 25, 100]

    init(initial: FfiAgentPolicy, agents: [FfiAgent], save: @escaping (FfiAgentPolicy) async -> Void) {
        self.agents = agents.filter { $0.surface == "mcp" }
        self.save = save
        _draft = State(initialValue: initial)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Toggle("agentPolicy.blocked", isOn: $draft.blocked)
                        .accessibilityIdentifier("agentPolicy.blocked")
                } footer: {
                    Text("agentPolicy.blocked.footer")
                }
                if !draft.blocked {
                    Section {
                        Toggle("agentPolicy.everyUse", isOn: $draft.everyUse)
                            .accessibilityIdentifier("agentPolicy.everyUse")
                        if !draft.everyUse {
                            Picker("agentPolicy.grantTtl", selection: $draft.grantTtlSecs) {
                                ForEach(Self.ttlChoices, id: \.self) { v in
                                    Text(Self.ttlLabel(v)).tag(v)
                                }
                            }
                            Picker("agentPolicy.maxUses", selection: $draft.grantMaxUses) {
                                ForEach(Self.countChoices, id: \.self) { v in
                                    Text(Self.countLabel(v)).tag(v)
                                }
                            }
                            Picker("agentPolicy.ratePerHour", selection: $draft.ratePerHour) {
                                ForEach(Self.countChoices, id: \.self) { v in
                                    Text(Self.countLabel(v)).tag(v)
                                }
                            }
                        }
                    } header: {
                        Text("agentPolicy.grant")
                    } footer: {
                        Text(draft.everyUse ? "agentPolicy.everyUse.footer" : "agentPolicy.grant.footer")
                    }
                    Section {
                        ForEach(Self.tools, id: \.self) { tool in
                            Toggle(Self.toolLabel(tool), isOn: toolBinding(tool))
                        }
                    } header: {
                        Text("agentPolicy.tools")
                    } footer: {
                        Text("agentPolicy.tools.footer")
                    }
                    listSection(
                        "agentPolicy.clients", footer: "agentPolicy.clients.footer",
                        list: $draft.clients, entry: $newClient, prompt: "team:ABCDE12345:com.example.agent",
                        picks: agents.map { ($0.id, $0.label) }
                    )
                    listSection(
                        "agentPolicy.programs", footer: "agentPolicy.programs.footer",
                        list: $draft.programs, entry: $newProgram, prompt: "stripe", picks: []
                    )
                    listSection(
                        "agentPolicy.hosts", footer: "agentPolicy.hosts.footer",
                        list: $draft.hosts, entry: $newHost, prompt: "github.com", picks: []
                    )
                }
                if draft.state != .unset {
                    Section {
                        Button("agentPolicy.reset", role: .destructive) {
                            Task { await commit(reset: true) }
                        }
                        .accessibilityIdentifier("agentPolicy.reset")
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text("agentPolicy.editor.title"))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Annuler") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Enregistrer") { Task { await commit(reset: false) } }
                        .disabled(saving)
                        .accessibilityIdentifier("agentPolicy.save")
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 560)
        #endif
    }

    private func listSection(
        _ title: LocalizedStringKey, footer: LocalizedStringKey, list: Binding<[String]>,
        entry: Binding<String>, prompt: String, picks: [(String, String)]
    ) -> some View {
        Section {
            ForEach(list.wrappedValue, id: \.self) { value in
                HStack {
                    Text(verbatim: picks.first { $0.0 == value }?.1 ?? value)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    Button {
                        list.wrappedValue.removeAll { $0 == value }
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .foregroundStyle(.red)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel(Text("agentPolicy.remove"))
                }
            }
            ForEach(picks.filter { !list.wrappedValue.contains($0.0) }, id: \.0) { pick in
                Button {
                    list.wrappedValue.append(pick.0)
                } label: {
                    Label { Text(verbatim: pick.1) } icon: { Image(systemName: "plus.circle") }
                }
                .buttonStyle(.borderless)
            }
            HStack {
                TextField(text: entry, prompt: Text(verbatim: prompt)) { Text(title) }
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .onSubmit { add(entry, to: list) }
                Button("Ajouter") { add(entry, to: list) }
                    .buttonStyle(.borderless)
                    .disabled(entry.wrappedValue.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        } header: {
            Text(title)
        } footer: {
            Text(footer)
        }
    }

    private func add(_ entry: Binding<String>, to list: Binding<[String]>) {
        let value = entry.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, !list.wrappedValue.contains(value), list.wrappedValue.count < 32 else { return }
        list.wrappedValue.append(value)
        entry.wrappedValue = ""
    }

    private func toolBinding(_ tool: FfiAgentTool) -> Binding<Bool> {
        Binding(
            get: { draft.tools.contains(tool) },
            set: { on in
                draft.tools.removeAll { $0 == tool }
                if on { draft.tools.append(tool) }
            }
        )
    }

    private func commit(reset: Bool) async {
        saving = true
        defer { saving = false }
        var out = draft
        out.state = reset ? .unset : .set
        await save(out)
        dismiss()
    }

    static let tools: [FfiAgentTool] = [.runWithSecrets, .fillTemplate, .revealSecret, .totpCode, .fillInBrowser]

    static func toolLabel(_ tool: FfiAgentTool) -> LocalizedStringKey {
        switch tool {
        case .runWithSecrets: "agentPolicy.tool.run"
        case .fillTemplate: "agentPolicy.tool.fillTemplate"
        case .revealSecret: "agentPolicy.tool.reveal"
        case .totpCode: "agentPolicy.tool.totp"
        case .fillInBrowser: "agentPolicy.tool.fill"
        }
    }

    static func ttlLabel(_ secs: UInt32?) -> String {
        guard let secs else { return String(localized: "agentPolicy.default") }
        return Duration.seconds(Int(secs)).formatted(.units(allowed: [.hours, .minutes], width: .abbreviated))
    }

    static func countLabel(_ n: UInt32?) -> String {
        guard let n else { return String(localized: "agentPolicy.unlimited") }
        return n.formatted()
    }
}
