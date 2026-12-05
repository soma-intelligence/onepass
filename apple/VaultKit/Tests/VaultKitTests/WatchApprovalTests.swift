import Foundation
import Testing

@testable import VaultKit

/// "Watch tap to approve" (OP-42) on the iPhone side, with the real core: the Watch is played by a
/// `WatchApprover` in the same process and the transport by the coordinator's `send`.
@MainActor
struct WatchApprovalTests {
    /// The Watch half: its keys, then the host it pinned and `K_w` once paired.
    @MainActor final class FakeWatch {
        let keys = try! generateApproverKeys()
        var approver: WatchApprover?
        var kW: Data?
        var guardBytes = Data()
        /// What the next request gets: true approves, false declines, nil never answers.
        var answer: Bool? = true
        var prompts: [FfiWatchPrompt] = []
        var forgotten = false

        var card: Data { try! approverPublicCard(keys: keys) }

        func handle(_ message: WatchApprovalOutbound, coordinator: WatchApprovalCoordinator) {
            switch message {
            case .pair(let hostID, let hostCard, let blob):
                let approver = try! WatchApprover(watchKeys: keys, hostId: hostID, hostCard: hostCard)
                let prompt = try! approver.open(blob: blob, replayGuard: guardBytes)
                guardBytes = prompt.replayGuard
                kW = try! approver.acceptPair(blob: blob)
                self.approver = approver
            case .request(let blob):
                guard let approver, let answer else { return }
                let prompt = try! approver.open(blob: blob, replayGuard: guardBytes)
                guardBytes = prompt.replayGuard
                prompts.append(prompt)
                let reply = try! approver.answerUnlock(blob: blob, approve: answer, kW: answer ? kW : nil)
                coordinator.receive(answer: reply)
            case .forget:
                forgotten = true
                approver = nil
                kW = nil
            }
        }
    }

    struct Fixture {
        let h: SessionHarness
        let vault: VaultSession
        let coordinator: WatchApprovalCoordinator
        let watch: FakeWatch
    }

    private func fixture(enroll: Bool = true) async throws -> Fixture {
        let h = try SessionHarness()
        let vault = h.makeSession()
        _ = try await vault.createAccount(password: testPassword, displayName: "", mode: .personal)
        let coordinator = WatchApprovalCoordinator(
            vault: vault, approverKeys: ApproverKeyStore(keychain: InMemoryKeychain()),
            store: WatchUnlockKeyStore(keychain: InMemoryKeychain()), timeout: .seconds(60),
            sleep: { _ in })
        let watch = FakeWatch()
        coordinator.send = { [unowned coordinator] in watch.handle($0, coordinator: coordinator) }
        if enroll {
            try await coordinator.enroll(password: SecretBytes(utf8: testPassword), watchCard: watch.card)
        }
        return Fixture(h: h, vault: vault, coordinator: coordinator, watch: watch)
    }

    @Test func offByDefault() async throws {
        let f = try await fixture(enroll: false)
        defer { f.h.cleanUp() }
        #expect(!f.h.settings.watchApproval)
        #expect(!f.coordinator.isActive)
        f.vault.lock()
        await #expect(throws: WatchApprovalError.notEnrolled) {
            try await f.coordinator.unlock(device: "iPhone de Camille")
        }
        #expect(f.vault.state == .locked)
    }

    @Test func enrollmentPairsTheWatchAndTurnsTheSettingOn() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        #expect(f.coordinator.isEnrolled)
        #expect(f.h.settings.watchApproval)
        #expect(f.watch.kW?.count == 32)
        #expect(try f.vault.coreSession?.hasWatchApprover() == true)
    }

    @Test func aWrongPasswordEnrollsNothing() async throws {
        let f = try await fixture(enroll: false)
        defer { f.h.cleanUp() }
        await #expect(throws: VaultError.wrongPassword) {
            try await f.coordinator.enroll(password: SecretBytes(utf8: "not it"), watchCard: f.watch.card)
        }
        #expect(!f.coordinator.isEnrolled)
        #expect(!f.h.settings.watchApproval)
        #expect(f.watch.approver == nil)
    }

    @Test func oneTapUnlocks() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.vault.lock()
        try await f.coordinator.unlock(device: "iPhone de Camille")
        #expect(f.vault.state == .unlocked)
        #expect(f.vault.unlockedByWatch)
        #expect(!f.coordinator.isWaiting)
        let prompt = try #require(f.watch.prompts.first)
        #expect(prompt.kind == .unlock)
        #expect(prompt.body.details.contains { $0.label == "device" && $0.value == "iPhone de Camille" })
    }

    @Test func aFillRequestNamesTheSite() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.vault.lock()
        try await f.coordinator.unlock(reason: .fill(site: "example.com"), device: "iPhone de Camille")
        let prompt = try #require(f.watch.prompts.first)
        #expect(prompt.body.action == "fill")
        #expect(prompt.body.details.contains { $0.label == "site" && $0.value == "example.com" })
    }

    @Test func aDeclineStaysLocked() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.vault.lock()
        f.watch.answer = false
        await #expect(throws: WatchApprovalError.denied) {
            try await f.coordinator.unlock(device: "iPhone de Camille")
        }
        #expect(f.vault.state == .locked)
        #expect(f.coordinator.isEnrolled)
    }

    @Test func noAnswerTimesOut() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.vault.lock()
        f.watch.answer = nil
        await #expect(throws: WatchApprovalError.timedOut) {
            try await f.coordinator.unlock(device: "iPhone de Camille")
        }
        #expect(f.vault.state == .locked)
        #expect(!f.coordinator.isWaiting)
    }

    @Test func aPasswordUnlockClearsTheWatchMark() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.vault.lock()
        try await f.coordinator.unlock(device: "iPhone de Camille")
        #expect(f.vault.unlockedByWatch)
        f.vault.lock()
        #expect(!f.vault.unlockedByWatch)
        try await f.vault.unlock(password: testPassword)
        #expect(!f.vault.unlockedByWatch)
    }

    @Test func forgetRemovesEverything() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.coordinator.forget()
        #expect(!f.coordinator.isEnrolled)
        #expect(!f.h.settings.watchApproval)
        #expect(f.watch.forgotten)
        #expect(try f.vault.coreSession?.hasWatchApprover() == false)
        f.vault.lock()
        await #expect(throws: WatchApprovalError.notEnrolled) {
            try await f.coordinator.unlock(device: "iPhone de Camille")
        }
    }

    @Test func aDeclinedPairingForgets() async throws {
        let f = try await fixture()
        defer { f.h.cleanUp() }
        f.coordinator.pairingDeclined()
        #expect(!f.coordinator.isEnrolled)
        #expect(f.watch.forgotten)
    }

    @Test func storeRoundTrips() throws {
        let store = WatchUnlockKeyStore(keychain: InMemoryKeychain())
        #expect(try store.load() == nil)
        let entry = WatchUnlockKeyStore.Entry(device: "d-1", c: Data([1, 2, 3]))
        try store.save(entry)
        #expect(try store.load() == entry)
        try store.delete()
        #expect(try store.load() == nil)
        #expect(WatchUnlockKeyStore.decode(Data([0, 0, 0, 9])) == nil)
    }
}

/// Sensitive tiers after a Watch unlock (pure policy, no core).
struct WatchApprovalTierTests {
    @Test(arguments: [
        (FfiItemType.login, false, false),
        (FfiItemType.password, false, false),
        (FfiItemType.login, true, true),
        (FfiItemType.creditCard, false, true),
        (FfiItemType.bankAccount, false, true),
        (FfiItemType.identity, false, true),
        (FfiItemType.cryptoWallet, false, true),
    ])
    func sensitiveItemsAskAgain(type: FfiItemType, reprompt: Bool, expected: Bool) {
        #expect((PresenceTier(itemType: type, reprompt: reprompt) == .sensitive) == expected)
    }
}
