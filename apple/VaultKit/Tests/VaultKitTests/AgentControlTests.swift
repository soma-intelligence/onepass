import Foundation
import Testing

@testable import VaultKit

/// "Mes agents" (agent identity spec 4): the phone's signed orders reach the Mac through its one
/// mailbox and apply at once, or wait for the next session while locked (the gate refuses the
/// agents they name); the Mac's signed roster reaches the phone, one record per phone. Scripted
/// phone, in-memory channel: never CloudKit.
@MainActor
@Suite("Agent control", .timeLimit(.minutes(5)))
struct AgentControlTests {
    init() { VaultKitStrings.pinSourceLanguage() }

    private func make() async throws -> RemoteUnlockFixture {
        let f = try await RemoteUnlockFixture.make()
        f.coordinator.agentControl.roundLength = .milliseconds(400)
        return f
    }

    /// The phone signs an order for the Mac and posts it, as `RemoteResponder.order` does.
    private func phoneOrders(
        _ f: RemoteUnlockFixture, _ kind: FfiNoticeKind, client: String?, mission: String? = nil
    ) async throws {
        let responder = RemoteResponder(
            channel: f.channel, session: f.phone.session, keys: f.phone.keys, presence: FakePresence(),
            keyring: FakeUnlockKeyring())
        try await responder.order(kind, clientId: client, missionId: mission, mac: f.macId)
    }

    @Test func anOrderAppliesAtOnceOnAnUnlockedMac() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        try await phoneOrders(f, .stopAllAgents, client: nil)
        #expect(f.channel.stored().contains { $0.to == f.macId })
        await f.coordinator.checkAgentOrders()
        // Claimed and applied: nothing kept, the record is gone.
        #expect(f.coordinator.agentControl.pending.isEmpty)
        #expect(!f.channel.stored().contains { $0.to == f.macId })
        #expect(!f.coordinator.agentBlocked(f.client.id))
    }

    @Test func aLockedMacKeepsTheOrderAndTheGateRefusesTheAgent() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.lockMac()
        try await phoneOrders(f, .revokeAgent, client: f.client.id)
        await f.coordinator.checkAgentOrders()
        #expect(f.coordinator.agentControl.pending.count == 1)
        #expect(f.coordinator.agentBlocked(f.client.id))
        #expect(!f.coordinator.agentBlocked("team:OTHER:com.example.other"))
        // Refused before any remote unlock is asked.
        #expect(await f.coordinator.handleLockedRequest(client: f.client) == false)
        #expect(!f.channel.stored().contains { $0.to == f.phone.id })
        // The next unlock applies it (the agent is not paired here: nothing to undo, nothing kept).
        try await f.vault.unlock(password: testPassword)
        await f.coordinator.agentsUnlocked()
        #expect(f.coordinator.agentControl.pending.isEmpty)
        #expect(!f.coordinator.agentBlocked(f.client.id))
    }

    @Test func aStopWhileLockedBlocksEveryAgent() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.lockMac()
        try await phoneOrders(f, .stopAllAgents, client: nil)
        await f.coordinator.checkAgentOrders()
        #expect(f.coordinator.agentBlocked(f.client.id))
        #expect(f.coordinator.agentBlocked("team:OTHER:com.example.other"))
    }

    @Test func aMissionCloseWhileLockedIsKeptAndBlocksNoAgent() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.lockMac()
        try await phoneOrders(f, .closeMission, client: f.client.id, mission: "0123456789abcdef")
        await f.coordinator.checkAgentOrders()
        #expect(f.coordinator.agentControl.pending.count == 1)
        #expect(f.coordinator.agentControl.pending.first?.notice?.kind == .closeMission)
        #expect(f.coordinator.agentControl.pending.first?.notice?.missionId == "0123456789abcdef")
        // Only the mission goes: the agent itself is not refused.
        #expect(!f.coordinator.agentBlocked(f.client.id))
        // The next unlock applies it (no mission here: nothing to close, nothing kept).
        try await f.vault.unlock(password: testPassword)
        await f.coordinator.agentsUnlocked()
        #expect(f.coordinator.agentControl.pending.isEmpty)
    }

    @Test func aLockNoticeIsNotTakenAsAnOrder() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.lockMac()
        try await f.phoneSends(.lock)
        await f.coordinator.checkAgentOrders()
        // Unopened by the agent reader: it stays for the window's notice reader.
        #expect(f.coordinator.agentControl.pending.isEmpty)
        #expect(f.channel.stored().contains { $0.to == f.macId })
    }

    @Test func theRosterReachesThePhoneOneRecordAtATime() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.coordinator.agentsChanged()
        let first = f.channel.stored().filter { $0.to == f.phone.id && $0.id.hasPrefix("roster-") }
        #expect(first.count == 1)
        let phone = f.phone
        let blob = try #require(first.first).blob
        let roster = try await CoreThread.run { try phone.session.openAgentRoster(keys: phone.keys, blob: blob) }
        #expect(roster.mac == f.macId)
        #expect(roster.agents.isEmpty)
        let kept = try await CoreThread.run { try phone.session.agentRosters() }
        #expect(kept.map(\.mac) == [f.macId])
        // A new roster replaces the one waiting.
        await f.coordinator.agentsChanged()
        let second = f.channel.stored().filter { $0.to == f.phone.id && $0.id.hasPrefix("roster-") }
        #expect(second.count == 1)
        #expect(second.first?.id != first.first?.id)
    }

    @Test func aLockedMacSendsNoRoster() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        await f.lockMac()
        await f.coordinator.agentsChanged()
        #expect(!f.channel.stored().contains { $0.to == f.phone.id })
    }

    @Test func thePhoneReadsRostersThroughItsMailbox() async throws {
        let f = try await make()
        defer { f.cleanUp() }
        let responder = RemoteResponder(
            channel: f.channel, session: f.phone.session, keys: f.phone.keys, presence: FakePresence(),
            keyring: FakeUnlockKeyring())
        await responder.start()
        defer { Task { await responder.stop() } }
        await f.coordinator.agentsChanged()
        try await waitUntil { await !responder.rosters().isEmpty }
        #expect(await responder.rosters().first?.mac == f.macId)
        // Claimed: the record goes, the core keeps the roster.
        let channel = f.channel
        let phone = f.phone.id
        try await waitUntil { !channel.stored().contains { $0.to == phone } }
        // The approval reader saw nothing to answer.
        #expect(await responder.pending().isEmpty)
    }
}
