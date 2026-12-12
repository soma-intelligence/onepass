#if os(iOS)
import DesignKit
import SwiftUI
import VaultKit

/// Réglages > Agents > Mes agents (agent identity spec 4): the agents of each Mac, as its last
/// signed roster says, with their mission, "Fermer la mission", "Suspendre", "Révoquer" and
/// "Couper tous les agents". Each order is
/// signed by this iPhone and applied by the Mac at once (or at its next unlock). Renewing a lease
/// stays on the Mac, where the agent asks.
struct MyAgentsView: View {
    let agents: PhoneAgents
    @State private var busy = false
    @State private var error: String?
    @State private var revoking: (mac: String, agent: FfiRosterAgent)?
    @State private var stopping: FfiAgentRoster?

    var body: some View {
        Form {
            Group {
                if agents.rosters.isEmpty {
                    Section {
                        Label("agents.noRoster", systemImage: "laptopcomputer")
                            .foregroundStyle(.secondary)
                    } footer: {
                        SettingsFootnote("agents.noRosterFooter")
                    }
                }
                if let error {
                    Section {
                        Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                    }
                }
                ForEach(agents.rosters, id: \.mac) { roster in
                    macSection(roster)
                }
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("agents.mine")
        .disabled(busy)
        .task { await agents.refreshRosters() }
        .refreshable { await agents.refreshRosters() }
        .confirmationDialog(
            Text("agents.revokeConfirm \(revoking?.agent.label ?? "")"),
            isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } }),
            titleVisibility: .visible
        ) {
            Button("agents.revoke", role: .destructive) {
                if let target = revoking {
                    run { try await agents.revoke(agent: target.agent.id, on: target.mac) }
                }
                revoking = nil
            }
        } message: {
            Text("agents.revokeMessage")
        }
        .confirmationDialog(
            Text("agents.stopAllConfirm"),
            isPresented: Binding(get: { stopping != nil }, set: { if !$0 { stopping = nil } }),
            titleVisibility: .visible, presenting: stopping
        ) { roster in
            Button("agents.stopAll", role: .destructive) {
                run { try await agents.stopAll(on: roster.mac) }
            }
        } message: { _ in
            Text("agents.stopAllMessage")
        }
    }

    @ViewBuilder private func macSection(_ roster: FfiAgentRoster) -> some View {
        Section {
            if roster.agents.isEmpty {
                Text("agents.none").foregroundStyle(.secondary)
            }
            ForEach(roster.agents, id: \.id) { agent in
                row(agent, mac: roster.mac)
            }
            if !roster.agents.isEmpty {
                Button("agents.stopAll", role: .destructive) { stopping = roster }
                    .accessibilityIdentifier("agents.stopAll")
            }
        } header: {
            SettingsHeader(Text(verbatim: roster.macName))
        } footer: {
            let date = Date(timeIntervalSince1970: TimeInterval(roster.createdAt))
            SettingsFootnote("agents.rosterDate \(date.formatted(.relative(presentation: .named)))")
        }
    }

    private func row(_ agent: FfiRosterAgent, mac: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Space.m) {
            Image(systemName: agent.surface == "ssh" ? "key.horizontal" : "cpu")
                .font(.title3)
                .foregroundStyle(.secondary)
                .frame(width: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(verbatim: agent.label).font(.body.weight(.medium))
                LeaseBadge(state: agent.leaseState, expiresAt: agent.leaseExpiresAt)
                Text(agent.signed ? "agents.signed \(agent.code)" : "agents.unsigned \(agent.code)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                lastAction(agent).font(.caption).foregroundStyle(.secondary)
                if let mission = agent.mission {
                    MissionLine(mission: mission, busy: busy) {
                        run {
                            try await agents.closeMission(agent: agent.id, mission: mission.missionId, on: mac)
                        }
                    }
                }
                if agents.orderSent(agent: agent.id, on: mac) {
                    Label("agents.orderSent", systemImage: "paperplane")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
            Menu {
                if agent.leaseState == .active {
                    Button("agents.suspend") {
                        run { try await agents.suspend(agent: agent.id, on: mac) }
                    }
                }
                Button("agents.revoke", role: .destructive) { revoking = (mac, agent) }
            } label: {
                Image(systemName: "ellipsis.circle").font(.title3)
                    .frame(minWidth: 44, minHeight: 44)
            }
            .accessibilityLabel(Text("agents.actionsFor \(agent.label)"))
        }
        .accessibilityElement(children: .combine)
    }

    private func lastAction(_ agent: FfiRosterAgent) -> Text {
        guard let at = agent.lastActivityAt else { return Text("agents.neverActive") }
        let when = Date(timeIntervalSince1970: TimeInterval(at)).formatted(.relative(presentation: .named))
        return Text("agents.lastAction \(agent.lastAction ?? "") \(when)")
    }

    private func run(_ work: @escaping @MainActor () async throws -> Void) {
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                try await work()
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch let failure as RemoteResponderError {
                error = failure.message
            } catch {
                self.error = RemoteResponderError.unavailable.message
            }
        }
    }
}
#endif
