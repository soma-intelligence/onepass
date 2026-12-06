import Foundation
import Testing

@testable import VaultKit

/// The Swift driver against a scripted page: the same decisions as the lab's `driver.ts`. Synthetic
/// data only.
@MainActor
@Suite struct ChangeDriverTests {
    /// A one-frame site whose state moves on each action.
    final class Page: ChangeAgentFrame {
        var state: ChangePageState
        var onLogin: (Page) -> Void = { $0.state = .change }
        var onChange: (Page, String) -> Void = { p, _ in p.state = .success }
        var onOtp: (Page) -> Void = { $0.state = .change }
        var submits = 0
        var filledNext: [String] = []
        private var pending: (() -> Void)?

        init(_ state: ChangePageState) { self.state = state }

        func detect() async -> ChangeDetected? { ChangeDetected(state: state) }

        func fillLogin(username: String, password: String) async -> Bool {
            pending = { [unowned self] in onLogin(self) }
            return true
        }

        func fillChange(current: String, next: String) async -> Bool {
            filledNext.append(next)
            pending = { [unowned self] in onChange(self, next) }
            return true
        }

        func fillOtp(_ code: String) async -> Bool {
            pending = { [unowned self] in onOtp(self) }
            return true
        }

        func submit() async -> Bool {
            guard state != .captcha else { return false }
            submits += 1
            pending?()
            pending = nil
            return true
        }
    }

    final class Host: ChangeHost {
        let page: Page
        let username = "camille@exemple.fr"
        let current = "Ancien-mot-de-passe-1"
        let startURL = URL(string: "https://exemple.fr/.well-known/change-password")!
        var here = URL(string: "https://exemple.fr/.well-known/change-password")!
        var missionEnded = false
        var totp: String?
        var log: [String] = []
        var handOverAnswer = true
        var onHandOver: (ChangeHandOver, Page) -> Void = { _, _ in }
        var saveFails = false

        init(_ page: Page) { self.page = page }

        func goto(_ url: URL) async { here = url }
        func url() -> URL? { here }
        func frames() -> [any ChangeAgentFrame] { [page] }
        func sleep(milliseconds: Int) async {}
        func inMission(_ url: URL?) -> Bool { url?.host == "exemple.fr" }
        func newPassword(attempt: Int) -> String { "Nouveau-\(attempt)" }
        func otp() -> String? { totp }
        func save(_ next: String) async throws {
            if saveFails { throw CancellationError() }
            log.append("save \(next)")
        }
        func rollback() async { log.append("rollback") }
        func confirm() async { log.append("confirm") }
        func handOver(_ reason: ChangeHandOver) async -> Bool {
            log.append("handover \(reason.rawValue)")
            onHandOver(reason, page)
            return handOverAnswer
        }
    }

    @Test func loginThenChangeSavesBeforeSubmit() async {
        let page = Page(.login)
        let host = Host(page)
        var savedBeforeSubmit = false
        page.onChange = { [unowned host] p, _ in
            savedBeforeSubmit = host.log.contains("save Nouveau-1")
            p.state = .success
        }
        #expect(await ChangeDriver.run(host) == .changed)
        #expect(savedBeforeSubmit)
        #expect(host.log == ["save Nouveau-1", "confirm"])
    }

    @Test func rejectionRollsBackAndRetriesOnceThenHandsOver() async {
        let page = Page(.change)
        page.onChange = { p, _ in p.state = .error }
        let host = Host(page)
        #expect(await ChangeDriver.run(host) == .handedOver(.rejected))
        #expect(host.log == ["save Nouveau-1", "rollback", "save Nouveau-2", "rollback"])
        #expect(page.filledNext == ["Nouveau-1", "Nouveau-2"])
    }

    @Test func secondAttemptAccepted() async {
        let page = Page(.change)
        page.onChange = { p, next in p.state = next == "Nouveau-2" ? .success : .error }
        let host = Host(page)
        #expect(await ChangeDriver.run(host) == .changed)
        #expect(host.log == ["save Nouveau-1", "rollback", "save Nouveau-2", "confirm"])
    }

    @Test func captchaHandsOverWithoutTouchingTheVault() async {
        let page = Page(.captcha)
        let host = Host(page)
        host.handOverAnswer = false
        #expect(await ChangeDriver.run(host) == .handedOver(.captcha))
        #expect(host.log == ["handover captcha"])
        #expect(page.submits == 0)
    }

    @Test func captchaSolvedThenEmailLeavesThePendingChange() async {
        let page = Page(.captcha)
        page.onChange = { p, _ in p.state = .emailWait }
        let host = Host(page)
        host.onHandOver = { _, p in p.state = .change }
        #expect(await ChangeDriver.run(host) == .pending(.email))
        // No rollback, no confirm: the new password stays current with its tag.
        #expect(host.log == ["handover captcha", "save Nouveau-1"])
    }

    @Test func otpFilledFromTheItemElseHandedOver() async {
        let page = Page(.otp)
        let host = Host(page)
        host.totp = "123456"
        #expect(await ChangeDriver.run(host) == .changed)

        let page2 = Page(.otp)
        let host2 = Host(page2)
        host2.handOverAnswer = false
        #expect(await ChangeDriver.run(host2) == .handedOver(.otp))
        #expect(host2.log == ["handover otp"])
    }

    @Test func leavingTheSiteRollsBackAnUnsubmittedSave() async {
        let page = Page(.change)
        let host = Host(page)
        page.onChange = { [unowned host] _, _ in host.here = URL(string: "https://ailleurs.example/")! }
        // Submitted, then the page went elsewhere: the site may have the new password, keep it.
        #expect(await ChangeDriver.run(host) == .handedOver(.leftSite))
        #expect(host.log == ["save Nouveau-1"])
    }

    @Test func vaultRefusalStopsBeforeTheSite() async {
        let page = Page(.change)
        let host = Host(page)
        host.saveFails = true
        #expect(await ChangeDriver.run(host) == .failed("vault_refused"))
        #expect(page.submits == 0)
    }

    @Test func noFormHandsOver() async {
        let page = Page(.unknown)
        let host = Host(page)
        #expect(await ChangeDriver.run(host) == .handedOver(.noForm))
    }

    @Test func expiredMissionEndsTheRun() async {
        let page = Page(.login)
        let host = Host(page)
        host.missionEnded = true
        #expect(await ChangeDriver.run(host) == .handedOver(.expired))
    }

    @Test func missionStaysOnItsSite() throws {
        let m = try #require(ChangeMission(itemURL: "https://accounts.exemple.fr/login", itemID: "abc"))
        #expect(m.site == "exemple.fr")
        #expect(m.startURL.absoluteString == "https://accounts.exemple.fr/.well-known/change-password")
        #expect(m.allows(URL(string: "https://exemple.fr/x")))
        #expect(m.allows(URL(string: "https://id.exemple.fr/x")))
        #expect(!m.allows(URL(string: "https://exemple.fr.evil.example/")))
        #expect(!m.allows(URL(string: "http://exemple.fr/")))
        #expect(ChangeMission(itemURL: "http://exemple.fr", itemID: "abc") == nil)
        #expect(m.expired(at: Date().addingTimeInterval(601)))
        #expect(m.requestHash.count == 64)
    }
}
