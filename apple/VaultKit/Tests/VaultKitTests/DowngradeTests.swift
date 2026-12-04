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

@MainActor
private final class FakeEffects: DowngradeEffects {
    var sshOn = true, mcpOn = true, agentsOn = true, customAppearance = true, onCleonServer = true
    var calls: [String] = []
    func stopSSH() async { calls.append("ssh") }
    func stopMCP() async { calls.append("mcp") }
    func disableAgents() async { calls.append("agents") }
    func resetAppearance() async { calls.append("look") }
    func offerMigration() async { calls.append("offer") }
}

@MainActor
struct DowngradeRunnerTests {
    private let pro = Entitlement(tier: .pro, storeBuild: true)
    private let free = Entitlement(tier: .free, storeBuild: true)

    @Test func everyActionCallsItsEffect() async {
        let fx = FakeEffects()
        let ran = await DowngradeRunner.apply(from: pro, to: free, settled: { true }, current: { free }, effects: fx)
        #expect(ran == [.stopSSH, .stopMCP, .disableAgents, .resetAppearance, .offerICloudMigration])
        #expect(fx.calls == ["ssh", "mcp", "agents", "look", "offer"])
    }

    @Test func nothingRunsOnAnUnsettledPlan() async {
        let fx = FakeEffects()
        let ran = await DowngradeRunner.apply(from: pro, to: free, settled: { false }, current: { free }, effects: fx)
        #expect(ran.isEmpty)
        #expect(fx.calls.isEmpty)
        let launch = await DowngradeRunner.enforce(settled: { false }, current: { free }, effects: fx)
        #expect(launch.isEmpty)
        #expect(fx.calls.isEmpty)
    }

    @Test func aTransientFreeReadStopsNothing() async {
        let fx = FakeEffects()
        var reads = 0
        // Free at the first read, back to Pro after the delay.
        let ran = await DowngradeRunner.apply(
            from: pro, to: free, settled: { true },
            current: { reads += 1; return reads == 1 ? free : pro }, delay: .milliseconds(1), effects: fx)
        #expect(ran.isEmpty)
        #expect(fx.calls.isEmpty)
    }

    @Test func launchEnforcesWithoutAnObservedChange() async {
        let fx = FakeEffects()
        fx.agentsOn = false
        fx.customAppearance = false
        fx.onCleonServer = false
        let ran = await DowngradeRunner.enforce(settled: { true }, current: { free }, effects: fx)
        #expect(ran == [.stopSSH, .stopMCP])
        #expect(fx.calls == ["ssh", "mcp"])
    }

    @Test func launchOnAPaidPlanOrASourceBuildDoesNothing() async {
        let fx = FakeEffects()
        let paid = await DowngradeRunner.enforce(settled: { true }, current: { pro }, effects: fx)
        #expect(paid.isEmpty)
        let source = Entitlement(tier: .free, storeBuild: false)
        let built = await DowngradeRunner.enforce(settled: { true }, current: { source }, effects: fx)
        #expect(built.isEmpty)
        #expect(fx.calls.isEmpty)
    }
}
