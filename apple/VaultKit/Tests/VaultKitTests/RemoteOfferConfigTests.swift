import Foundation
import Testing

@testable import VaultKit

/// The server switch of the paid offer (OP-44): off by default and on any failure, and an offer
/// that goes off, or a read that fails, never switches anything off.
@MainActor
struct RemoteOfferConfigTests {
    private struct Boom: Error {}

    /// A fetch whose answers are set by the test, one per call (the last one repeats).
    private final class Script: @unchecked Sendable {
        private let lock = NSLock()
        private var answers: [Result<Bool, Error>]
        private(set) var calls = 0

        init(_ answers: [Result<Bool, Error>]) { self.answers = answers }

        func next() throws -> Bool {
            lock.lock()
            defer { lock.unlock() }
            calls += 1
            let answer = answers.count > 1 ? answers.removeFirst() : answers[0]
            return try answer.get()
        }

        var fetch: RemoteOfferConfig.Fetch { { try self.next() } }
    }

    // MARK: - The switch

    @Test func offByDefaultAndUnsettledBeforeTheFirstRead() {
        let config = RemoteOfferConfig(fetch: { true })
        #expect(config.proEnabled == false)
        #expect(config.settled == false)
    }

    @Test func onWhenTheServerSaysSo() async {
        let config = RemoteOfferConfig(fetch: { true })
        await config.refresh()
        #expect(config.proEnabled)
        #expect(config.settled)
    }

    @Test func anErrorReadsAsOff() async {
        let config = RemoteOfferConfig(fetch: { throw Boom() })
        await config.refresh()
        #expect(config.proEnabled == false)
        #expect(config.settled)
    }

    @Test func anErrorAfterOnTurnsItOff() async {
        let script = Script([.success(true), .failure(Boom())])
        let config = RemoteOfferConfig(fetch: script.fetch)
        await config.refresh()
        #expect(config.proEnabled)
        await config.refresh()
        #expect(config.proEnabled == false)
    }

    @Test func aTimeoutReadsAsOff() async {
        let config = RemoteOfferConfig(
            fetch: {
                try await Task.sleep(for: .seconds(30))
                return true
            }, timeout: .milliseconds(50))
        let started = ContinuousClock.now
        await config.refresh()
        #expect(config.proEnabled == false)
        #expect(config.settled)
        #expect(ContinuousClock.now - started < .seconds(10))
    }

    @Test func noServerStaysOffAndSettles() async {
        let config = RemoteOfferConfig(fetch: nil)
        await config.refresh()
        #expect(config.proEnabled == false)
        #expect(config.settled)
    }

    @Test func forcedIsOnWithoutAskingTheServer() async {
        let script = Script([.success(false)])
        let config = RemoteOfferConfig(fetch: script.fetch, forced: true)
        #expect(config.proEnabled)
        #expect(config.settled)
        await config.refresh()
        #expect(config.proEnabled)
        #expect(script.calls == 0)
    }

    @Test func concurrentRefreshesShareOneRead() async {
        let script = Script([.success(true)])
        let slow: RemoteOfferConfig.Fetch = {
            try await Task.sleep(for: .milliseconds(100))
            return try script.next()
        }
        let config = RemoteOfferConfig(fetch: slow)
        async let a: Void = config.refresh()
        async let b: Void = config.refresh()
        _ = await (a, b)
        #expect(script.calls == 1)
        #expect(config.proEnabled)
    }

    @Test func decodesOnlyAStrictBoolean() throws {
        #expect(try RemoteOfferConfig.decode(Data(#"{"proEnabled":true}"#.utf8)))
        #expect(try RemoteOfferConfig.decode(Data(#"{"proEnabled":false}"#.utf8)) == false)
        #expect(throws: (any Error).self) { try RemoteOfferConfig.decode(Data(#"{"proEnabled":"true"}"#.utf8)) }
        #expect(throws: (any Error).self) { try RemoteOfferConfig.decode(Data(#"{}"#.utf8)) }
        #expect(throws: (any Error).self) { try RemoteOfferConfig.decode(Data("<html>".utf8)) }
    }

    // MARK: - Gating

    @Test func storeBuildWithTheOfferOnGates() {
        let e = Entitlement.resolve(storeTier: .free, org: nil, storeBuild: true, offerOn: true)
        #expect(e.storeBuild)
        #expect(!e.allows(.travelMode))
        #expect(!e.allows(.developerTools))
        let pro = Entitlement.resolve(storeTier: .pro, org: nil, storeBuild: true, offerOn: true)
        #expect(pro.allows(.travelMode))
        #expect(!pro.allows(.familyVault))
    }

    @Test func storeBuildWithTheOfferOffUnlocksEverything() {
        let e = Entitlement.resolve(storeTier: .free, org: nil, storeBuild: true, offerOn: false)
        #expect(e.storeBuild == false)
        #expect(ProFeature.allCases.allSatisfy(e.allows))
    }

    @Test func sourceBuildIsNeverGated() {
        for offerOn in [false, true] {
            let e = Entitlement.resolve(storeTier: .free, org: nil, storeBuild: false, offerOn: offerOn)
            #expect(ProFeature.allCases.allSatisfy(e.allows))
            #expect(Entitlement.gated(storeBuild: false, offerOn: offerOn) == false)
        }
    }

    // MARK: - Transitions and downgrades

    private func entitlement(_ tier: PlanTier, offerOn: Bool, storeBuild: Bool = true) -> Entitlement {
        Entitlement.resolve(storeTier: tier, org: nil, storeBuild: storeBuild, offerOn: offerOn)
    }

    @Test func switchingTheOfferOffNeverDowngrades() async {
        for tier in PlanTier.allCases {
            let fx = OfferFakeEffects()
            let off = entitlement(tier, offerOn: false)
            let ran = await DowngradeRunner.apply(
                from: entitlement(tier, offerOn: true), to: off, settled: { true }, current: { off }, effects: fx)
            #expect(ran.isEmpty, "offer off from \(tier)")
            #expect(fx.calls.isEmpty)
        }
    }

    @Test func aFailedReadNeverDowngrades() async {
        let script = Script([.success(true), .failure(Boom())])
        let config = RemoteOfferConfig(fetch: script.fetch)
        await config.refresh()
        let before = entitlement(.free, offerOn: config.proEnabled)
        await config.refresh()
        let after = entitlement(.free, offerOn: config.proEnabled)
        let fx = OfferFakeEffects()
        let ran = await DowngradeRunner.apply(from: before, to: after, settled: { true }, current: { after }, effects: fx)
        #expect(ran.isEmpty)
        #expect(fx.calls.isEmpty)
    }

    @Test func launchEnforcementWithTheOfferOffDoesNothing() async {
        let fx = OfferFakeEffects()
        let off = entitlement(.free, offerOn: false)
        let ran = await DowngradeRunner.enforce(settled: { true }, current: { off }, effects: fx)
        #expect(ran.isEmpty)
        #expect(fx.calls.isEmpty)
    }

    @Test func switchingTheOfferOnBehavesLikeAStoreBuild() async {
        let fx = OfferFakeEffects()
        let on = entitlement(.free, offerOn: true)
        let ran = await DowngradeRunner.apply(
            from: entitlement(.free, offerOn: false), to: on, settled: { true }, current: { on }, effects: fx)
        #expect(ran == [.stopSSH, .stopMCP, .disableAgents, .resetAppearance, .offerICloudMigration])
        // A paid plan keeps everything its plan covers when the offer comes on.
        let fx2 = OfferFakeEffects()
        let proOn = entitlement(.business, offerOn: true)
        let ran2 = await DowngradeRunner.apply(
            from: entitlement(.business, offerOn: false), to: proOn, settled: { true }, current: { proOn },
            effects: fx2)
        #expect(ran2.isEmpty)
    }

    @Test func nothingRunsWhileTheOfferIsUnsettled() async {
        let config = RemoteOfferConfig(fetch: { true })
        let fx = OfferFakeEffects()
        let on = entitlement(.free, offerOn: true)
        // The app's planSettled holds the offer's `settled` (false before the first read).
        let ran = await DowngradeRunner.apply(
            from: entitlement(.free, offerOn: false), to: on, settled: { config.settled }, current: { on },
            effects: fx)
        #expect(ran.isEmpty)
        #expect(fx.calls.isEmpty)
    }

    @Test func aSourceBuildNeverDowngradesWhateverTheOffer() async {
        let fx = OfferFakeEffects()
        let now = entitlement(.free, offerOn: true, storeBuild: false)
        let ran = await DowngradeRunner.apply(
            from: entitlement(.pro, offerOn: false, storeBuild: false), to: now, settled: { true }, current: { now },
            effects: fx)
        #expect(ran.isEmpty)
        #expect(await DowngradeRunner.enforce(settled: { true }, current: { now }, effects: fx).isEmpty)
        #expect(fx.calls.isEmpty)
    }
}

@MainActor
private final class OfferFakeEffects: DowngradeEffects {
    var sshOn = true, mcpOn = true, agentsOn = true, customAppearance = true, onCleonServer = true
    var calls: [String] = []
    func stopSSH() async { calls.append("ssh") }
    func stopMCP() async { calls.append("mcp") }
    func disableAgents() async { calls.append("agents") }
    func resetAppearance() async { calls.append("look") }
    func offerMigration() async { calls.append("offer") }
}
