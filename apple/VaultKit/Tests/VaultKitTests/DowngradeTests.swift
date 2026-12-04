import Foundation
import Testing

@testable import VaultKit

struct DowngradeTests {
    private func e(_ tier: PlanTier, store: Bool = true) -> Entitlement {
        Entitlement(tier: tier, storeBuild: store)
    }

    private func plan(
        _ old: Entitlement, _ new: Entitlement, ssh: Bool = false, mcp: Bool = false, agents: Bool = false,
        look: Bool = false, server: Bool = false
    ) -> [DowngradeAction] {
        DowngradeAction.plan(
            old: old, new: new, sshOn: ssh, mcpOn: mcp, agentsOn: agents, customAppearance: look,
            onCleonServer: server)
    }

    @Test func proToFreeStopsDeveloperTools() {
        #expect(plan(e(.pro), e(.free), ssh: true, mcp: true) == [.stopSSH, .stopMCP])
        #expect(plan(e(.pro), e(.free), ssh: true, mcp: true, agents: true) == [.stopSSH, .stopMCP, .disableAgents])
        #expect(plan(e(.pro), e(.free), mcp: true) == [.stopMCP])
    }

    @Test func familyToProKeepsDeveloperTools() {
        #expect(plan(e(.family), e(.pro), ssh: true, mcp: true, agents: true, look: true, server: true).isEmpty)
    }

    @Test func sourceBuildNeverDowngrades() {
        #expect(plan(e(.pro, store: false), e(.free, store: false), ssh: true, mcp: true, agents: true, look: true, server: true).isEmpty)
    }

    @Test func serverSyncGetsOffer() {
        #expect(plan(e(.pro), e(.free), server: true) == [.offerICloudMigration])
        #expect(plan(e(.pro), e(.free), server: false).isEmpty)
    }

    @Test func appearanceReset() {
        #expect(plan(e(.pro), e(.free), look: true) == [.resetAppearance])
        #expect(plan(e(.pro), e(.free), look: false).isEmpty)
    }

    @Test func nothingChangesWhenThePlanDoesNotDrop() {
        #expect(plan(e(.free), e(.free), ssh: true, mcp: true, look: true, server: true).isEmpty)
        #expect(plan(e(.free), e(.pro), ssh: true, mcp: true).isEmpty)
    }

    @Test func fullOrderIsStable() {
        #expect(
            plan(e(.pro), e(.free), ssh: true, mcp: true, agents: true, look: true, server: true)
                == [.stopSSH, .stopMCP, .disableAgents, .resetAppearance, .offerICloudMigration])
    }
}
