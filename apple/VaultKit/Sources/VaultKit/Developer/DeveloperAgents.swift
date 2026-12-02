import Foundation
import Observation
import OnePassCore
import os

/// The "Agents" card of Réglages > Développeur on the Mac (agent identity spec 5): every paired
/// agent as an identity (name, code identity, scopes, lease, last activity), with "Suspendre",
/// "Révoquer", "Renouveler le bail" and "Couper tous les agents". Each action writes its audit line
/// in the core; the phones get the new roster.
@MainActor
@Observable
public final class DeveloperAgents {
    public private(set) var agents: [FfiAgent] = []
    /// The last failure of an action of the card.
    public private(set) var errorMessage: String?
    public private(set) var busy = false
    /// Sessions ended by the last "Couper tous les agents".
    public private(set) var lastStopped: UInt32?

    @ObservationIgnored private let vault: VaultSession
    @ObservationIgnored private let hosts: DeveloperHosts
    @ObservationIgnored private let coordinator: RemoteUnlockCoordinator?
    @ObservationIgnored private let presence: any PresenceChecker
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "developer")

    public init(
        vault: VaultSession, hosts: DeveloperHosts, coordinator: RemoteUnlockCoordinator?,
        presence: any PresenceChecker = SystemPresenceChecker()
    ) {
        self.vault = vault
        self.hosts = hosts
        self.coordinator = coordinator
        self.presence = presence
        coordinator?.agentControl.changed = { [weak self] in
            Task { await self?.refresh() }
        }
    }

    public var leaseDays: Int { hosts.settings.agentLeaseDays }
    public static var leaseChoices: [Int] { DeveloperSettings.leaseChoices }

    /// Reads the agents (unlocked vault only; locked, the list stays as it was).
    public func refresh() async {
        guard vault.state == .unlocked, let core = vault.coreSession else { return }
        let dir = hosts.dataDirectory
        do {
            agents = try await CoreThread.run { try core.agents(dataDirPath: dir) }
        } catch {
            Self.log.error("agents not read")
        }
    }

    /// "Durée du bail": the length of the next pairings and renewals.
    public func setLeaseDays(_ days: Int) async {
        await hosts.update({ $0.agentLeaseDays = days }, session: vault)
    }

    /// "Suspendre": the lease ends now, its sessions close; renewing asks again.
    public func suspend(_ agent: FfiAgent) async {
        await run { core, dir in try core.suspendAgent(dataDirPath: dir, clientId: agent.id, origin: "mac") }
    }

    /// "Révoquer": unpaired, its grants and sessions end. Pairing again asks again.
    public func revoke(_ agent: FfiAgent) async {
        await run { core, dir in try core.revokeAgent(dataDirPath: dir, clientId: agent.id, origin: "mac") }
    }

    /// "Fermer la mission": the agent's mission ends now; the agent keeps its lease and asks again.
    public func closeMission(_ agent: FfiAgent) async {
        guard let mission = agent.mission?.missionId else { return }
        await run { core, dir in
            try core.closeAgentMission(dataDirPath: dir, clientId: agent.id, missionId: mission, origin: "mac")
        }
    }

    /// "Mettre un bail" on an agent paired before leases existed.
    public func limit(_ agent: FfiAgent) async {
        await run { core, dir in try core.limitAgentLease(dataDirPath: dir, clientId: agent.id) }
    }

    /// "Renouveler le bail": Touch ID first (a renewal gives rights back).
    public func renew(_ agent: FfiAgent) async {
        let prompt = String(localized: "agents.renewPrompt \(agent.label)", bundle: VaultKitStrings.bundle)
        guard await presence.confirm(prompt: prompt) else { return }
        await run { core, dir in try core.renewAgentLease(dataDirPath: dir, clientId: agent.id, origin: "mac") }
    }

    /// "Couper tous les agents": every lease ends, every grant and session goes.
    public func stopAll() async {
        if let stopped = await run({ core, dir in try core.stopAllAgents(dataDirPath: dir, origin: "mac") }) {
            lastStopped = stopped
        }
    }

    @discardableResult
    private func run<T: Sendable>(_ action: @escaping @Sendable (Session, String) throws -> T) async -> T? {
        guard vault.state == .unlocked, let core = vault.coreSession else {
            errorMessage = VaultError.passwordRequired.localizedMessage
            return nil
        }
        busy = true
        defer { busy = false }
        let dir = hosts.dataDirectory
        var result: T?
        do {
            result = try await CoreThread.run { try action(core, dir) }
            errorMessage = nil
        } catch {
            errorMessage = VaultError(error).localizedMessage
        }
        await refresh()
        await coordinator?.agentsChanged()
        return result
    }
}
