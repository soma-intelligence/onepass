import DesignKit
import SwiftUI
import VaultKit

#if os(macOS)
/// The "Agents" card of Réglages > Développeur (agent identity spec 5): each paired program as an
/// identity, with its code identity, its rights, its lease and its last action, and the kill
/// switch. The actions write their audit lines in the core; the iPhones get the new roster.
struct AgentsSection: View {
    let agents: DeveloperAgents
    /// `DeveloperHosts.revision`: a server touched the clients, grants or audit log.
    let revision: Int
    @State private var revoking: FfiAgent?
    @State private var stopping = false

    var body: some View {
        Section {
            if agents.agents.isEmpty {
                Text("agents.none").foregroundStyle(.secondary)
            }
            ForEach(agents.agents, id: \.id) { agent in
                AgentRow(agent: agent, busy: agents.busy) { action in
                    switch action {
                    case .renew: Task { await agents.renew(agent) }
                    case .limit: Task { await agents.limit(agent) }
                    case .suspend: Task { await agents.suspend(agent) }
                    case .closeMission: Task { await agents.closeMission(agent) }
                    case .revoke: revoking = agent
                    }
                }
            }
            Picker("agents.leaseLength", selection: Binding(
                get: { agents.leaseDays },
                set: { days in Task { await agents.setLeaseDays(days) } }
            )) {
                ForEach(DeveloperAgents.leaseChoices, id: \.self) { days in
                    Text("agents.days \(days)").tag(days)
                }
            }
            .accessibilityIdentifier("settings.developer.agentLease")
            if !agents.agents.isEmpty {
                Button("agents.stopAll", role: .destructive) { stopping = true }
                    .disabled(agents.busy)
                    .accessibilityIdentifier("settings.developer.stopAllAgents")
            }
            if let error = agents.errorMessage {
                Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
            } else if let stopped = agents.lastStopped {
                Text("agents.stopped \(Int(stopped))").font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            Text("agents.title")
        } footer: {
            Text("agents.footer")
        }
        .accessibilityIdentifier("settings.developer.agents")
        .task(id: revision) { await agents.refresh() }
        .confirmationDialog(
            Text("agents.revokeConfirm \(revoking?.label ?? "")"),
            isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
            titleVisibility: .visible
        ) {
            Button("agents.revoke", role: .destructive) {
                if let agent = revoking { Task { await agents.revoke(agent) } }
                revoking = nil
            }
        } message: {
            Text("agents.revokeMessage")
        }
        .confirmationDialog(Text("agents.stopAllConfirm"), isPresented: $stopping, titleVisibility: .visible) {
            Button("agents.stopAll", role: .destructive) { Task { await agents.stopAll() } }
        } message: {
            Text("agents.stopAllMessage")
        }
    }
}

/// One agent: name, code identity, lease, last action, and its menu.
private struct AgentRow: View {
    enum Action { case renew, limit, suspend, closeMission, revoke }

    let agent: FfiAgent
    let busy: Bool
    let act: (Action) -> Void

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Space.m) {
            Image(systemName: agent.surface == "ssh" ? "key.horizontal" : "cpu")
                .font(.title3)
                .foregroundStyle(.secondary)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                HStack(spacing: Theme.Space.s) {
                    Text(agent.label).font(.body.weight(.medium))
                    LeaseBadge(agent: agent)
                }
                Text(agent.signed ? "agents.signed \(agent.code)" : "agents.unsigned \(agent.code)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                activity.font(.caption).foregroundStyle(.secondary)
                if !scopes.isEmpty {
                    Text(scopes).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
                if let mission = agent.mission {
                    MissionLine(mission: mission, busy: busy) { act(.closeMission) }
                }
            }
            Spacer(minLength: 0)
            Menu {
                if agent.leaseState == .unbounded {
                    Button("agents.limit") { act(.limit) }
                } else {
                    Button("agents.renew") { act(.renew) }
                }
                if agent.leaseState == .active {
                    Button("agents.suspend") { act(.suspend) }
                }
                Divider()
                Button("agents.revoke", role: .destructive) { act(.revoke) }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .disabled(busy)
            .accessibilityLabel(Text("agents.actionsFor \(agent.label)"))
        }
        .padding(.vertical, Theme.Space.xxs)
        .accessibilityElement(children: .combine)
    }

    private var activity: Text {
        var line: Text
        if let at = agent.lastActivityAt {
            let date = Date(timeIntervalSince1970: TimeInterval(at))
            let when = date.formatted(.relative(presentation: .named))
            line = Text("agents.lastAction \(agent.lastAction ?? "") \(when)")
        } else {
            line = Text("agents.neverActive")
        }
        line = line + Text(verbatim: " · ") + Text("agents.actions30d \(Int(agent.actions30d))")
        if agent.connections > 0 {
            line = line + Text(verbatim: " · ") + Text("agents.connected \(Int(agent.connections))")
        }
        return line
    }

    private var scopes: String {
        if let keys = agent.sshKeys {
            return keys.joined(separator: ", ")
        }
        return agent.scopes.map { "\($0.vaultName) (\($0.scopes.joined(separator: ", ")))" }
            .joined(separator: " · ")
    }
}

#endif

/// The live mission of an agent (Mac settings and the iPhone's "Mes agents", agent fill missions
/// spec 3.2): its sites and end, the request the agent quoted while the Mac still holds it, and
/// "Fermer la mission".
struct MissionLine: View {
    let mission: FfiMissionView
    let busy: Bool
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Label {
                Text("agents.mission \(sites) \(until)")
            } icon: {
                Image(systemName: "scope")
            }
            .font(.caption.weight(.medium))
            if let request = mission.userRequest {
                Text("agents.missionRequest \(request)")
                    .font(.caption)
                    .italic()
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }
            Button("agents.closeMission", role: .destructive, action: close)
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(busy)
                .accessibilityIdentifier("agents.closeMission")
        }
    }

    /// The sites, and how many more the roster left out.
    private var sites: String {
        let shown = mission.sites.joined(separator: ", ")
        guard mission.moreSites > 0 else { return shown }
        let more = String(localized: "agents.moreSites \(Int(mission.moreSites))")
        return shown.isEmpty ? more : "\(shown), \(more)"
    }

    private var until: String {
        Date(timeIntervalSince1970: TimeInterval(mission.expiresAt)).formatted(date: .omitted, time: .shortened)
    }
}

/// The lease state in one short badge (Mac settings and the iPhone's "Mes agents").
struct LeaseBadge: View {
    let state: FfiLeaseState
    let expiresAt: Int64?

    init(agent: FfiAgent) {
        state = agent.leaseState
        expiresAt = agent.leaseExpiresAt
    }

    init(state: FfiLeaseState, expiresAt: Int64?) {
        self.state = state
        self.expiresAt = expiresAt
    }

    var body: some View {
        label
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .foregroundStyle(tint)
            .background(tint.opacity(0.14), in: Capsule())
    }

    private var tint: Color {
        switch state {
        case .active: .green
        case .expired: .orange
        case .unbounded: .secondary
        }
    }

    private var label: Text {
        switch state {
        case .active:
            let date = Date(timeIntervalSince1970: TimeInterval(expiresAt ?? 0))
            return Text("agents.leaseUntil \(date.formatted(date: .abbreviated, time: .omitted))")
        case .expired: return Text("agents.leaseExpired")
        case .unbounded: return Text("agents.leaseNone")
        }
    }
}
