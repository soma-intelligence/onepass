import DesignKit
import SwiftUI
import VaultKit

#if os(macOS)
/// The "Agents" section of Réglages > Développeur (agent identity spec 5): each paired program with
/// its lease, its code identity, its rights and its last action, and the kill switch. The actions write their audit lines in the core; the iPhones get the new roster.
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
                StateNote(Text(error))
            } else if let stopped = agents.lastStopped {
                Text("agents.stopped \(Int(stopped))").font(.caption).foregroundStyle(.secondary)
            }
        } header: {
            SettingsHeader("agents.title")
        } footer: {
            SettingsFootnote("agents.footer")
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

/// One agent: name, lease, code identity, last action, rights, and its menu.
private struct AgentRow: View {
    enum Action { case renew, limit, suspend, closeMission, revoke }

    let agent: FfiAgent
    let busy: Bool
    let act: (Action) -> Void

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Space.m) {
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(agent.label).font(.body.weight(.medium))
                LeaseLine(state: agent.leaseState, expiresAt: agent.leaseExpiresAt)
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
                    .frame(minWidth: Theme.RX.Metrics.minTapTarget, minHeight: Theme.RX.Metrics.minTapTarget)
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
        guard let at = agent.lastActivityAt else { return Text("agents.neverActive") }
        let when = Date(timeIntervalSince1970: TimeInterval(at)).formatted(.relative(presentation: .named))
        return Text("agents.lastAction \(AgentRequestText.actionTitle(agent.lastAction ?? "")) \(when)")
    }

    private var scopes: String {
        if let keys = agent.sshKeys {
            return keys.joined(separator: ", ")
        }
        return agent.scopes.map { "\($0.vaultName) (\(AgentScope.names($0.scopes)))" }
            .joined(separator: ", ")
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
            Text("agents.mission \(sites) \(until)")
                .font(.caption.weight(.medium))
            if let request = mission.userRequest {
                Text("agents.missionRequest \(request)")
                    .font(.caption)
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

/// When the lease of an agent ends (Mac settings and the iPhone's "Mes agents"). Only an expired one
/// takes a color.
struct LeaseLine: View {
    let state: FfiLeaseState
    let expiresAt: Int64?

    var body: some View {
        label
            .font(.caption)
            .foregroundStyle(state == .expired ? Theme.RX.Palette.warning.color : Color.secondary)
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
