import Foundation

/// Temporary share links (OP-40, spec 2026-12-04, section 4).
///
/// The UI stays off until the viewer page is hosted and the mailbox migration deployed (spec
/// ruling): a link nobody can open must not reach users.
public enum LinkShareFeature {
    public static let isEnabled = false
    /// The page that opens links. Not hosted yet (spec ruling on the viewer).
    public static let viewerURL = "https://somalabs.me/s"
}

/// Why a link is or is no longer readable, as the server last said.
public enum LinkShareState: String, Codable, Sendable, Equatable {
    case active, expired, usedUp, revoked
}

/// One link this device made. The owner token reads the count and revokes; the content key is
/// never kept (spec ruling): a lost link is revoked and made again.
public struct ActiveLinkShare: Codable, Sendable, Equatable, Identifiable {
    /// The link id (32 hex characters).
    public let id: String
    public let ownerToken: Data
    public let itemID: String
    public let vaultID: String
    public var title: String
    public let server: URL
    public let createdAt: Date
    public let expiresAt: Date
    public let maxOpens: Int
    public var opens: Int
    public var state: LinkShareState
    /// When it was seen dead (expired, used up or revoked); pruned 7 days later.
    public var closedAt: Date?

    public init(
        id: String, ownerToken: Data, itemID: String, vaultID: String, title: String, server: URL,
        createdAt: Date, expiresAt: Date, maxOpens: Int, opens: Int = 0, state: LinkShareState = .active,
        closedAt: Date? = nil
    ) {
        self.id = id
        self.ownerToken = ownerToken
        self.itemID = itemID
        self.vaultID = vaultID
        self.title = title
        self.server = server
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.maxOpens = maxOpens
        self.opens = opens
        self.state = state
        self.closedAt = closedAt
    }

    /// Still readable by its holder, as far as this device knows.
    public func isLive(at now: Date) -> Bool {
        state == .active && expiresAt > now && opens < maxOpens
    }
}

/// A link was opened since the last look: what the notification says (no content, ever).
public struct LinkShareOpened: Equatable, Sendable {
    public let id: String
    public let title: String
    public let opens: Int
    public let maxOpens: Int
}

/// The status the server answered for one link.
public struct LinkShareStatus: Equatable, Sendable {
    public var opens: Int
    public var maxOpens: Int
    public var expiresAt: Date
    public var state: LinkShareState

    public init(opens: Int, maxOpens: Int, expiresAt: Date, state: LinkShareState) {
        self.opens = opens
        self.maxOpens = maxOpens
        self.expiresAt = expiresAt
        self.state = state
    }
}

/// The links this device made, newest first. Pure value: `LinkShareCenter` loads, polls and saves.
public struct LinkShareRegistry: Codable, Sendable, Equatable {
    public private(set) var shares: [ActiveLinkShare]

    /// Dead links stay listed this long, so the owner sees why they died.
    public static let keepClosed: TimeInterval = 7 * 86_400

    public init(shares: [ActiveLinkShare] = []) {
        self.shares = shares
    }

    public mutating func add(_ share: ActiveLinkShare) {
        shares.removeAll { $0.id == share.id }
        shares.insert(share, at: 0)
    }

    public func live(at now: Date) -> [ActiveLinkShare] {
        shares.filter { $0.isLive(at: now) }
    }

    /// The links worth asking the server about: live ones.
    public func toPoll(at now: Date) -> [ActiveLinkShare] {
        live(at: now)
    }

    /// Applies a status. Returns what to notify when the count grew. A count never goes down
    /// (a hostile or stale answer cannot hide an open).
    public mutating func apply(_ status: LinkShareStatus, to id: String, at now: Date) -> LinkShareOpened? {
        guard let index = shares.firstIndex(where: { $0.id == id }) else { return nil }
        var share = shares[index]
        let before = share.opens
        share.opens = max(share.opens, min(status.opens, share.maxOpens))
        if share.state == .active || status.state == .revoked {
            share.state = status.state
        }
        if share.opens >= share.maxOpens, share.state == .active { share.state = .usedUp }
        if !share.isLive(at: now), share.closedAt == nil { share.closedAt = now }
        shares[index] = share
        guard share.opens > before else { return nil }
        return LinkShareOpened(id: share.id, title: share.title, opens: share.opens, maxOpens: share.maxOpens)
    }

    /// The server said the link is gone (unknown id): it is dead for this device.
    public mutating func markGone(_ id: String, at now: Date) {
        guard let index = shares.firstIndex(where: { $0.id == id }) else { return }
        if shares[index].state == .active { shares[index].state = .expired }
        if shares[index].closedAt == nil { shares[index].closedAt = now }
    }

    public mutating func markRevoked(_ id: String, at now: Date) {
        guard let index = shares.firstIndex(where: { $0.id == id }) else { return }
        shares[index].state = .revoked
        if shares[index].closedAt == nil { shares[index].closedAt = now }
    }

    /// Drops dead links closed more than `keepClosed` ago, and live ones past their expiry by as
    /// much (never polled since).
    public mutating func prune(at now: Date) {
        shares.removeAll { share in
            let closed = share.closedAt ?? (share.expiresAt > now ? nil : share.expiresAt)
            guard let closed else { return false }
            return now.timeIntervalSince(closed) > Self.keepClosed
        }
    }
}

/// The registry on disk, one JSON file per account, complete file protection. It holds owner
/// tokens (status and revoke only), never a content key.
public struct LinkShareStore: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    /// `Application Support/LinkShares/<account>.json`.
    public static func forAccount(_ accountID: String, fileManager: FileManager = .default) throws -> LinkShareStore {
        let base = try fileManager.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        let dir = base.appendingPathComponent("LinkShares", isDirectory: true)
        try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        let safe = accountID.filter { $0.isLetter || $0.isNumber }
        return LinkShareStore(url: dir.appendingPathComponent("\(safe).json"))
    }

    public func load() -> LinkShareRegistry {
        guard let data = try? Data(contentsOf: url),
              let registry = try? JSONDecoder().decode(LinkShareRegistry.self, from: data)
        else { return LinkShareRegistry() }
        return registry
    }

    public func save(_ registry: LinkShareRegistry) throws {
        let data = try JSONEncoder().encode(registry)
        #if os(macOS)
        try data.write(to: url, options: .atomic)
        #else
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        #endif
    }
}
