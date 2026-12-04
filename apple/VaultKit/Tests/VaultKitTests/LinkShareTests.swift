import Foundation
import Synchronization
import Testing
@testable import VaultKit

/// Temporary share links, owner side (OP-40): registry, poll, notification, revoke.
@MainActor
struct LinkShareTests {
    private static let server = URL(string: "https://mailbox.exemple.fr/functions/v1/mailbox")!

    private final class Clock: Sendable {
        let t = Mutex(Date(timeIntervalSince1970: 1_800_000_000))
        func now() -> Date { t.withLock { $0 } }
        func advance(_ s: TimeInterval) { t.withLock { $0 = $0.addingTimeInterval(s) } }
    }

    private func share(id: String = "a", opens: Int = 0, maxOpens: Int = 2, expires: TimeInterval = 3600) -> ActiveLinkShare {
        ActiveLinkShare(
            id: id, ownerToken: Data(repeating: 1, count: 32), itemID: "i", vaultID: "v", title: "Wi-Fi invités",
            server: Self.server, createdAt: Date(timeIntervalSince1970: 0),
            expiresAt: Date(timeIntervalSince1970: expires), maxOpens: maxOpens, opens: opens)
    }

    @Test func applyNotifiesOnlyWhenTheCountGrows() {
        var r = LinkShareRegistry()
        r.add(share())
        let now = Date(timeIntervalSince1970: 10)
        let status = LinkShareStatus(opens: 1, maxOpens: 2, expiresAt: Date(timeIntervalSince1970: 3600), state: .active)
        #expect(r.apply(status, to: "a", at: now) == LinkShareOpened(id: "a", title: "Wi-Fi invités", opens: 1, maxOpens: 2))
        #expect(r.apply(status, to: "a", at: now) == nil)
        // A lower count never hides an open.
        let stale = LinkShareStatus(opens: 0, maxOpens: 2, expiresAt: Date(timeIntervalSince1970: 3600), state: .active)
        #expect(r.apply(stale, to: "a", at: now) == nil)
        #expect(r.shares[0].opens == 1)
        #expect(r.apply(status, to: "unknown", at: now) == nil)
    }

    @Test func lastOpenClosesTheLink() {
        var r = LinkShareRegistry()
        r.add(share())
        let now = Date(timeIntervalSince1970: 10)
        let used = LinkShareStatus(opens: 2, maxOpens: 2, expiresAt: Date(timeIntervalSince1970: 3600), state: .usedUp)
        #expect(r.apply(used, to: "a", at: now)?.opens == 2)
        #expect(r.shares[0].state == .usedUp)
        #expect(r.shares[0].closedAt == now)
        #expect(r.live(at: now).isEmpty)
    }

    @Test func revokedAndGoneAreDeadAndPrunedAfterSevenDays() {
        var r = LinkShareRegistry()
        r.add(share(id: "a"))
        r.add(share(id: "b"))
        r.add(share(id: "c", expires: 1_000_000))
        let now = Date(timeIntervalSince1970: 10)
        r.markRevoked("a", at: now)
        r.markGone("b", at: now)
        #expect(r.shares.first { $0.id == "a" }?.state == .revoked)
        #expect(r.shares.first { $0.id == "b" }?.state == .expired)
        #expect(r.live(at: now).map(\.id) == ["c"])
        r.prune(at: now.addingTimeInterval(LinkShareRegistry.keepClosed - 1))
        #expect(r.shares.count == 3)
        r.prune(at: now.addingTimeInterval(LinkShareRegistry.keepClosed + 1))
        #expect(r.shares.map(\.id) == ["c"])
    }

    @Test func addPutsNewestFirstWithoutDuplicates() {
        var r = LinkShareRegistry()
        r.add(share(id: "a"))
        r.add(share(id: "b"))
        r.add(share(id: "a"))
        #expect(r.shares.map(\.id) == ["a", "b"])
    }

    @Test func centerPollsNotifiesAndRevokes() async throws {
        let clock = Clock()
        let client = InMemoryLinkShareClient(now: { clock.now() })
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("links-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        var seen: [LinkShareOpened] = []
        let center = LinkShareCenter(client: client, store: LinkShareStore(url: file), now: { clock.now() }) {
            seen.append($0)
        }
        let created = try client.make(maxOpens: 3, ttl: 86_400)
        center.record(created, itemID: "i", vaultID: "v", title: "Code alarme", server: Self.server)
        #expect(center.live.count == 1)

        await center.refresh()
        #expect(seen.isEmpty)
        client.open(created.linkID)
        client.open(created.linkID)
        await center.refresh()
        #expect(seen == [LinkShareOpened(id: created.linkID, title: "Code alarme", opens: 2, maxOpens: 3)])

        // Saved: a new center reads the same list.
        let reloaded = LinkShareCenter(client: client, store: LinkShareStore(url: file), now: { clock.now() }) { _ in }
        #expect(reloaded.registry.shares.first?.opens == 2)

        try await center.revoke(created.linkID)
        #expect(center.live.isEmpty)
        #expect(!client.open(created.linkID))
        #expect(center.registry.shares.first?.state == .revoked)
    }

    @Test func centerMarksExpiredLinks() async throws {
        let clock = Clock()
        let client = InMemoryLinkShareClient(now: { clock.now() })
        let center = LinkShareCenter(client: client, store: nil, now: { clock.now() }) { _ in }
        let created = try client.make(maxOpens: 1, ttl: 3600)
        center.record(created, itemID: "i", vaultID: "v", title: "Wi-Fi", server: Self.server)
        clock.advance(3601)
        #expect(center.live.isEmpty)
        #expect(!client.open(created.linkID))
    }

    @Test func emergencyCandidatesSkipUnshowableAndEmptyFields() {
        let fields: [FfiField] = [
            FfiField(id: "code", label: "Code", kind: .concealed, value: .concealed(value: "1234"), required: false,
                     repeatable: false, autofill: false),
            FfiField(id: "otp", label: "OTP", kind: .otp, value: .otp(value: "JBSWY3DPEHPK3PXP"), required: false,
                     repeatable: false, autofill: false),
            FfiField(id: "empty", label: "Vide", kind: .text, value: .text(value: "  "), required: false,
                     repeatable: false, autofill: false),
            FfiField(id: "code", label: "Code bis", kind: .text, value: .text(value: "x"), required: false,
                     repeatable: false, autofill: false),
        ]
        #expect(EmergencyFields.isShowable(.concealed(value: "1")))
        #expect(!EmergencyFields.isShowable(.otp(value: "x")))
        #expect(!EmergencyFields.isShowable(.empty))
        let ids = fields.filter { EmergencyFields.isShowable($0.value) }.map(\.id)
        #expect(ids == ["code", "code"])
    }
}
