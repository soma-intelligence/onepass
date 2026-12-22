import Foundation
import Synchronization
import Testing

@testable import VaultKit

/// A clock moved by hand, for the wait behind a locked screen.
private final class ManualInstant: Sendable {
    private let instant = Mutex(ContinuousClock.now)
    var now: ContinuousClock.Instant { instant.withLock { $0 } }
    func advance(_ d: Duration) { instant.withLock { $0 = $0.advanced(by: d) } }
}

@MainActor
@Suite("Screen lock grace")
struct ScreenLockGraceTests {
    private final class Counter { var count = 0 }

    private func make() -> (ScreenLockGrace, ManualInstant, ManualTimer) {
        let clock = ManualInstant()
        let timer = ManualTimer()
        return (ScreenLockGrace(now: { clock.now }, timer: { try await timer.sleep($0) }), clock, timer)
    }

    private func eventually(_ done: () -> Bool) async {
        for _ in 0..<500 where !done() { try? await Task.sleep(for: .milliseconds(5)) }
    }

    @Test func theTimerLocksAtTheDeadline() async {
        let (grace, clock, timer) = make()
        let locked = Counter()
        grace.begin(.seconds(300)) { locked.count += 1 }
        #expect(grace.isRunning)
        await eventually { timer.requested == [.seconds(300)] }
        #expect(timer.requested == [.seconds(300)])
        clock.advance(.seconds(300))
        timer.fire()
        await eventually { locked.count == 1 }
        #expect(locked.count == 1)
        #expect(!grace.isRunning)
        // Once only.
        #expect(!grace.check())
        #expect(locked.count == 1)
    }

    @Test func aTimerThatFiresEarlyWaitsForTheRest() async {
        let (grace, clock, timer) = make()
        let locked = Counter()
        grace.begin(.seconds(300)) { locked.count += 1 }
        await eventually { timer.requested.count == 1 }
        clock.advance(.seconds(200))
        timer.fire()
        await eventually { timer.requested.count == 2 }
        #expect(timer.requested == [.seconds(300), .seconds(100)])
        #expect(locked.count == 0)
        #expect(grace.isRunning)
        clock.advance(.seconds(100))
        timer.fire()
        await eventually { locked.count == 1 }
        #expect(locked.count == 1)
    }

    /// App Nap or a sleeping Mac: the timer never fired, the clock went on.
    @Test func theClockDecidesWhenTheTimerIsLate() {
        let (grace, clock, _) = make()
        let locked = Counter()
        grace.begin(.seconds(300)) { locked.count += 1 }
        clock.advance(.seconds(299))
        #expect(!grace.check())
        #expect(locked.count == 0)
        clock.advance(.seconds(3600))
        #expect(grace.check())
        #expect(locked.count == 1)
    }

    @Test func aScreenOpenedBeforeTheEndLocksNothing() async {
        let (grace, clock, timer) = make()
        let locked = Counter()
        grace.begin(.seconds(300)) { locked.count += 1 }
        await eventually { timer.requested.count == 1 }
        clock.advance(.seconds(120))
        #expect(!grace.check())
        grace.cancel()
        clock.advance(.seconds(3600))
        timer.fire()
        try? await Task.sleep(for: .milliseconds(50))
        #expect(!grace.check())
        #expect(locked.count == 0)

        // The next screen lock has its own five minutes.
        grace.begin(.seconds(300)) { locked.count += 1 }
        clock.advance(.seconds(299))
        #expect(!grace.check())
        clock.advance(.seconds(1))
        #expect(grace.check())
        #expect(locked.count == 1)
    }

    @Test func aSecondScreenLockKeepsTheFirstDeadline() {
        let (grace, clock, _) = make()
        let locked = Counter()
        grace.begin(.seconds(300)) { locked.count += 1 }
        clock.advance(.seconds(200))
        grace.begin(.seconds(300)) { locked.count += 10 }
        clock.advance(.seconds(100))
        #expect(grace.check())
        #expect(locked.count == 1)
    }
}

@MainActor
@Suite("Screen lock and accounts", .serialized)
struct ScreenLockAccountsTests {
    private func twoAccounts(_ h: AccountsHarness) async throws -> (VaultSession, VaultSession) {
        try await h.createAccount(in: "primary", name: "Camille")
        let work = try h.accounts.beginAdding(kind: .business, label: "Atlas", color: .orange)
        try await h.createAccount(in: work, name: "Camille, Atlas")
        return (h.accounts.primary, try #require(h.accounts.session(for: work)))
    }

    @Test func openAccountsWaitFiveMinutesByDefault() async throws {
        let h = try AccountsHarness()
        defer { h.cleanUp() }
        let (personal, business) = try await twoAccounts(h)
        #expect(h.accounts.screenLocked() == .seconds(300))
        #expect(personal.state == .unlocked)
        #expect(business.state == .unlocked)
        h.accounts.lockAll()
        #expect(h.accounts.screenLocked() == nil)
    }

    @Test func eachAccountFollowsItsOwnSetting() async throws {
        let h = try AccountsHarness()
        defer { h.cleanUp() }
        let (personal, business) = try await twoAccounts(h)
        business.environment.settings.screenLockDelay = .immediately
        #expect(h.accounts.screenLocked() == .seconds(300))
        #expect(personal.state == .unlocked)
        #expect(business.state == .locked)
        // "Immediately" as the auto-lock delay locks with the screen, whatever the other setting.
        personal.environment.settings.autoLockDelay = .immediately
        #expect(h.accounts.screenLocked() == nil)
        #expect(personal.state == .locked)
    }

    /// A copied value is not left to the processes that run behind the locked screen.
    @Test func aCopiedValueGoesWithTheScreen() async throws {
        let h = try AccountsHarness()
        defer { h.cleanUp() }
        let (personal, _) = try await twoAccounts(h)
        let pasteboard = try #require(personal.environment.pasteboard as? FakePasteboard)
        personal.copy("motdepasse-fictif", concealed: true)
        #expect(h.accounts.screenLocked() == .seconds(300))
        #expect(pasteboard.snapshot.contents == nil)
        #expect(personal.state == .unlocked)
        // Something copied since is the user's own.
        personal.copy("motdepasse-fictif", concealed: true)
        pasteboard.externalWrite("autre chose")
        #expect(h.accounts.screenLocked() == .seconds(300))
        #expect(pasteboard.snapshot.contents == "autre chose")
    }

    /// The idle delay goes on behind the locked screen.
    @Test func idleDelayGoesOnDuringTheWait() async throws {
        let h = try AccountsHarness()
        defer { h.cleanUp() }
        let (personal, _) = try await twoAccounts(h)
        #expect(h.accounts.screenLocked() == .seconds(300))
        personal.environment.settings.autoLockDelay = .oneMinute
        personal.noteActivity()
        h.clock.advance(59)
        personal.checkAutoLock()
        #expect(personal.state == .unlocked)
        h.clock.advance(1)
        personal.checkAutoLock()
        #expect(personal.state == .locked)
    }
}

/// What the unlock after a system lock may bring back.
@MainActor
@Suite("Place kept through a lock")
struct BrowsePlaceTests {
    private enum Page: Hashable { case items, watchtower }
    private typealias Place = BrowsePlace<Page>

    private func vault(_ session: VaultSession, _ name: String) async throws -> String {
        try await session.createVault(
            FfiVaultMeta(name: name, icon: "folder", color: "blue", travelSafe: true, mcpAccess: false))
        return try #require(session.allVaults.first { $0.meta.name == name }?.id)
    }

    @Test func thePlaceComesBackWhole() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        let atlas = try await vault(session, "Atlas")
        let id = try await addItem(session, title: "Serveur", vaultID: atlas, tags: ["infra"]).id
        let place = Place(
            page: .items, filter: .vault(atlas), item: .init(vaultID: atlas, itemID: id), listSearch: "serv",
            flagged: .init(title: "Codes manquants", itemIDs: [id], check: "missing_2fa"))
        session.lock()
        // Locked: nothing can be shown.
        #expect(place.stillShown(in: session).item == nil)
        try await session.unlock(password: testPassword)
        #expect(place.stillShown(in: session) == place)
        let tagged = Place(page: .items, filter: .tag("infra"))
        #expect(tagged.stillShown(in: session) == tagged)
        let page = Place(page: .watchtower, filter: .trash, homeSearch: "x")
        #expect(page.stillShown(in: session) == page)
    }

    @Test func whatLeftTheVaultIsDropped() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        let atlas = try await vault(session, "Atlas")
        let kept = try await addItem(session, title: "Serveur", vaultID: atlas).id
        let gone = Place(
            page: .items, filter: .tag("infra"), item: .init(vaultID: atlas, itemID: "ffff"), listSearch: "serv",
            flagged: .init(title: "Codes manquants", itemIDs: [kept, "ffff"], check: nil))
        let shown = gone.stillShown(in: session)
        // A tag nobody uses any more: the whole list, the search kept.
        #expect(shown.filter == .all)
        #expect(shown.item == nil)
        #expect(shown.listSearch == "serv")
        #expect(shown.flagged?.itemIDs == [kept])
        // A vault this account does not hold (deleted, or away with Travel Mode).
        #expect(Place(page: .items, filter: .vault("ffff")).stillShown(in: session).filter == .all)
        let empty = Place(page: .items, flagged: .init(title: "Codes manquants", itemIDs: ["ffff"], check: nil))
        #expect(empty.stillShown(in: session).flagged == nil)
    }

    @Test func aHiddenVaultIsNeverBroughtBack() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        let atlas = try await vault(session, "Atlas")
        let id = try await addItem(session, title: "Serveur", vaultID: atlas, tags: ["infra"]).id
        session.setVaultHidden(atlas, hidden: true)
        let item = Place.Item(vaultID: atlas, itemID: id)
        let place = Place(
            page: .items, filter: .vault(atlas), item: item, flagged: .init(title: "x", itemIDs: [id], check: nil))
        #expect(place.stillShown(in: session) == Place(page: .items))
        #expect(Place(page: .items, filter: .tag("infra")).stillShown(in: session).filter == .all)
        session.setVaultHidden(atlas, hidden: false)
        #expect(place.stillShown(in: session) == place)
    }
}
