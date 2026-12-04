import Foundation
import Observation
import OnePassCore
import Synchronization

/// What a new link needs from the server side: created on the server, its link (with the key in
/// the fragment, shown once) and the owner token.
public struct CreatedLinkShare: Sendable, Equatable {
    public let linkID: String
    public let ownerToken: Data
    public let url: String
    public let expiresAt: Date
    public let maxOpens: Int

    public init(linkID: String, ownerToken: Data, url: String, expiresAt: Date, maxOpens: Int) {
        self.linkID = linkID
        self.ownerToken = ownerToken
        self.url = url
        self.expiresAt = expiresAt
        self.maxOpens = maxOpens
    }
}

/// The three server calls of a link's owner. `status` throws `OnePassError.NotFound` for an
/// unknown id or a wrong token.
public protocol LinkShareClient: Sendable {
    func create(
        session: VaultSession, itemID: String, vaultID: String, fieldIDs: [String], expiry: FfiLinkExpiry,
        maxOpens: Int, server: URL
    ) async throws -> CreatedLinkShare
    func status(linkID: String, ownerToken: Data, server: URL) async throws -> LinkShareStatus
    func revoke(linkID: String, ownerToken: Data, server: URL) async throws
}

/// `LinkShareClient` over the core (`link_share_create`, `link_share_status`, `link_share_revoke`).
public struct CoreLinkShareClient: LinkShareClient {
    private let viewerURL: String
    private let extraCaPem: String?

    public init(viewerURL: String = LinkShareFeature.viewerURL, extraCaPem: String? = nil) {
        self.viewerURL = viewerURL
        self.extraCaPem = extraCaPem
    }

    public func create(
        session: VaultSession, itemID: String, vaultID: String, fieldIDs: [String], expiry: FfiLinkExpiry,
        maxOpens: Int, server: URL
    ) async throws -> CreatedLinkShare {
        guard let limit = UInt8(exactly: maxOpens) else { throw OnePassError.InvalidInput(what: "open limit") }
        let viewer = viewerURL
        let ca = extraCaPem
        let created = try await session.read { core in
            try core.linkShareCreate(
                vaultId: vaultID, itemId: itemID, fieldIds: fieldIDs, expiry: expiry, maxOpens: limit,
                viewerUrl: viewer, baseUrl: server.absoluteString, extraCaPem: ca)
        }
        return CreatedLinkShare(
            linkID: created.linkId, ownerToken: created.ownerToken, url: created.url,
            expiresAt: Date(timeIntervalSince1970: TimeInterval(created.expiresAt)),
            maxOpens: Int(created.maxOpens))
    }

    public func status(linkID: String, ownerToken: Data, server: URL) async throws -> LinkShareStatus {
        let ca = extraCaPem
        let s = try await CoreThread.run {
            try linkShareStatus(baseUrl: server.absoluteString, linkId: linkID, ownerToken: ownerToken, extraCaPem: ca)
        }
        return LinkShareStatus(
            opens: Int(s.opens), maxOpens: Int(s.maxOpens),
            expiresAt: Date(timeIntervalSince1970: TimeInterval(s.expiresAt)), state: LinkShareState(s.state))
    }

    public func revoke(linkID: String, ownerToken: Data, server: URL) async throws {
        let ca = extraCaPem
        try await CoreThread.run {
            try linkShareRevoke(baseUrl: server.absoluteString, linkId: linkID, ownerToken: ownerToken, extraCaPem: ca)
        }
    }
}

extension LinkShareState {
    init(_ state: FfiLinkState) {
        switch state {
        case .active: self = .active
        case .expired: self = .expired
        case .usedUp: self = .usedUp
        case .revoked: self = .revoked
        }
    }
}

/// The owner's side of every link this device made: the list, the poll that notices opens, and
/// one-gesture revoke (spec 2026-12-04, section 5). Notifications carry the item title and the
/// count, never a value.
@MainActor
@Observable
public final class LinkShareCenter {
    public private(set) var registry: LinkShareRegistry

    @ObservationIgnored private let client: any LinkShareClient
    @ObservationIgnored private let store: LinkShareStore?
    @ObservationIgnored private let notify: @MainActor (LinkShareOpened) -> Void
    @ObservationIgnored private let now: @Sendable () -> Date

    public init(
        client: any LinkShareClient, store: LinkShareStore?, now: @escaping @Sendable () -> Date = { .now },
        notify: @escaping @MainActor (LinkShareOpened) -> Void
    ) {
        self.client = client
        self.store = store
        self.now = now
        self.notify = notify
        self.registry = store?.load() ?? LinkShareRegistry()
    }

    public var live: [ActiveLinkShare] { registry.live(at: now()) }

    /// Seals the chosen fields and uploads a new link; returns the link to share (once).
    public func create(
        session: VaultSession, item: FfiItem, fieldIDs: [String], expiry: FfiLinkExpiry, maxOpens: Int, server: URL
    ) async throws -> String {
        let created = try await client.create(
            session: session, itemID: item.id, vaultID: item.vaultId, fieldIDs: fieldIDs, expiry: expiry,
            maxOpens: maxOpens, server: server)
        record(created, itemID: item.id, vaultID: item.vaultId, title: item.title, server: server)
        return created.url
    }

    /// Lists a link the server just accepted.
    public func record(_ created: CreatedLinkShare, itemID: String, vaultID: String, title: String, server: URL) {
        registry.add(
            ActiveLinkShare(
                id: created.linkID, ownerToken: created.ownerToken, itemID: itemID, vaultID: vaultID,
                title: title, server: server, createdAt: now(), expiresAt: created.expiresAt,
                maxOpens: created.maxOpens))
        persist()
    }

    /// Asks the server about every live link; notifies each one opened since the last look.
    /// A failed call leaves that link as it was (offline, rate limited).
    public func refresh() async {
        for share in registry.toPoll(at: now()) {
            do {
                let status = try await client.status(linkID: share.id, ownerToken: share.ownerToken, server: share.server)
                if let opened = registry.apply(status, to: share.id, at: now()) { notify(opened) }
            } catch OnePassError.NotFound {
                registry.markGone(share.id, at: now())
            } catch {
                continue
            }
        }
        registry.prune(at: now())
        persist()
    }

    /// Revokes a link: the server deletes its bytes at once. An unknown id counts as done.
    public func revoke(_ id: String) async throws {
        guard let share = registry.shares.first(where: { $0.id == id }) else { return }
        do {
            try await client.revoke(linkID: share.id, ownerToken: share.ownerToken, server: share.server)
        } catch OnePassError.NotFound {
            // Already gone on the server.
        }
        registry.markRevoked(id, at: now())
        persist()
    }

    private func persist() {
        try? store?.save(registry)
    }
}

/// `LinkShareClient` in memory, for tests and previews: counts opens like the server.
public final class InMemoryLinkShareClient: LinkShareClient {
    private struct Link {
        var token: Data
        var opens: Int
        var maxOpens: Int
        var expiresAt: Date
        var revoked: Bool
    }

    private let links = Mutex<[String: Link]>([:])
    private let counter = Mutex(0)
    private let clock: @Sendable () -> Date

    public init(now: @escaping @Sendable () -> Date = { .now }) {
        self.clock = now
    }

    public func create(
        session: VaultSession, itemID: String, vaultID: String, fieldIDs: [String], expiry: FfiLinkExpiry,
        maxOpens: Int, server: URL
    ) async throws -> CreatedLinkShare {
        try make(maxOpens: maxOpens, ttl: TimeInterval(linkExpirySecs(expiry: expiry)))
    }

    /// `create` without a session (tests of the registry and the center).
    public func make(maxOpens: Int, ttl: TimeInterval) throws -> CreatedLinkShare {
        guard (1...10).contains(maxOpens) else { throw OnePassError.InvalidInput(what: "link") }
        let n = counter.withLock { c in
            c += 1
            return c
        }
        let id = String(format: "%032x", n)
        let token = Data(repeating: UInt8(truncatingIfNeeded: n), count: 32)
        let expires = clock().addingTimeInterval(ttl)
        links.withLock { $0[id] = Link(token: token, opens: 0, maxOpens: maxOpens, expiresAt: expires, revoked: false) }
        return CreatedLinkShare(
            linkID: id, ownerToken: token, url: "\(LinkShareFeature.viewerURL)#1.test\(n)", expiresAt: expires,
            maxOpens: maxOpens)
    }

    /// A guest opens the link: `false` once it is dead.
    @discardableResult
    public func open(_ id: String) -> Bool {
        let now = clock()
        return links.withLock { all in
            guard var link = all[id], !link.revoked, link.expiresAt > now, link.opens < link.maxOpens else {
                return false
            }
            link.opens += 1
            all[id] = link
            return true
        }
    }

    public func status(linkID: String, ownerToken: Data, server: URL) async throws -> LinkShareStatus {
        let now = clock()
        guard let link = links.withLock({ $0[linkID] }), link.token == ownerToken else { throw OnePassError.NotFound }
        let state: LinkShareState =
            link.revoked ? .revoked : link.opens >= link.maxOpens ? .usedUp : link.expiresAt <= now ? .expired : .active
        return LinkShareStatus(opens: link.opens, maxOpens: link.maxOpens, expiresAt: link.expiresAt, state: state)
    }

    public func revoke(linkID: String, ownerToken: Data, server: URL) async throws {
        try links.withLock { all in
            guard var link = all[linkID], link.token == ownerToken else { throw OnePassError.NotFound }
            link.revoked = true
            all[linkID] = link
        }
    }
}
