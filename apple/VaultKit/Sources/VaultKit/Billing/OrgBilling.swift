import Foundation

/// What the hosted server says about an organization's subscription. Business is granted to its
/// members only while the organization is paid up (spec D1).
public struct OrgBillingStanding: Codable, Equatable, Sendable {
    public enum Status: String, Codable, Sendable { case active, pastDue = "past_due", canceled }

    public var status: Status
    /// End of the 14 day grace after a cancellation. Nil when the server sends none.
    public var graceUntil: Date?
    public var periodEnd: Date?

    public init(status: Status, graceUntil: Date?, periodEnd: Date?) {
        self.status = status
        self.graceUntil = graceUntil
        self.periodEnd = periodEnd
    }

    private enum CodingKeys: String, CodingKey {
        case status
        case graceUntil = "grace_until"
        case periodEnd = "period_end"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        status = try container.decode(Status.self, forKey: .status)
        graceUntil = try Self.date(in: container, forKey: .graceUntil)
        periodEnd = try Self.date(in: container, forKey: .periodEnd)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(status, forKey: .status)
        try container.encode(graceUntil.map(Self.string), forKey: .graceUntil)
        try container.encode(periodEnd.map(Self.string), forKey: .periodEnd)
    }

    /// Active and past due grant Business; a canceled organization keeps it until its grace ends.
    public func grantsBusiness(now: Date) -> Bool {
        switch status {
        case .active, .pastDue: return true
        case .canceled: return graceUntil.map { now < $0 } ?? false
        }
    }

    /// The next instant after `now` at which one of `standings` stops granting Business on its own,
    /// with no new answer from the server: the grace end of a canceled organization still in its
    /// grace. nil when none will change by itself. The app recomputes the entitlement then.
    public static func nextChange(of standings: some Sequence<OrgBillingStanding>, after now: Date) -> Date? {
        standings.compactMap { standing -> Date? in
            guard standing.status == .canceled, let end = standing.graceUntil, end > now else { return nil }
            return end
        }.min()
    }

    /// Decodes the server body.
    public static func decode(_ data: Data) throws -> OrgBillingStanding {
        try JSONDecoder().decode(OrgBillingStanding.self, from: data)
    }

    /// The server sends `Date.toISOString()` (milliseconds); plain seconds are accepted too.
    private static func date(in container: KeyedDecodingContainer<CodingKeys>, forKey key: CodingKeys) throws -> Date? {
        guard let text = try container.decodeIfPresent(String.self, forKey: key) else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: text) { return date }
        if let date = ISO8601DateFormatter().date(from: text) { return date }
        throw DecodingError.dataCorruptedError(
            forKey: key, in: container, debugDescription: "Not an ISO 8601 date")
    }

    private static func string(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }
}

/// Where the billing standing of an organization lives.
public enum OrgBillingEndpoint {
    /// nil unless `serverURL` equals `hosted` and `orgMailboxID` is 32 hex characters (D1). The
    /// last path component of the hosted URL (`mailbox`) is replaced by the billing function.
    public static func standingURL(serverURL: URL, orgMailboxID: String, hosted: URL?) -> URL? {
        guard let hosted, normalized(serverURL) == normalized(hosted),
            orgMailboxID.utf8.count == 32,
            orgMailboxID.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x46) || ($0 >= 0x61 && $0 <= 0x66) }),
            var parts = URLComponents(url: hosted, resolvingAgainstBaseURL: false),
            hosted.lastPathComponent == "mailbox"
        else { return nil }
        let base = hosted.deletingLastPathComponent().path
        let trimmed = base.hasSuffix("/") ? String(base.dropLast()) : base
        parts.path = "\(trimmed)/org-billing/v1/orgs/\(orgMailboxID.lowercased())/standing"
        return parts.url
    }

    /// Scheme, host and path, with no trailing slash.
    private static func normalized(_ url: URL) -> String {
        var path = url.path
        while path.hasSuffix("/") { path.removeLast() }
        return "\(url.scheme?.lowercased() ?? "")://\(url.host()?.lowercased() ?? "")\(path)"
    }
}

/// Reads the standing from the hosted server.
public struct OrgBillingClient: Sendable {
    public struct BadStatus: Error, Equatable { public let code: Int }

    private let session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    /// nil on 404 (the organization has no billing); throws on transport errors and other statuses.
    public func standing(at url: URL) async throws -> OrgBillingStanding? {
        var request = URLRequest(url: url)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        switch http.statusCode {
        case 200: return try OrgBillingStanding.decode(data)
        case 404: return nil
        default: throw BadStatus(code: http.statusCode)
        }
    }
}

/// Remembers the last standing read per organization, so the app asks the server at most once an
/// hour and keeps the answer offline.
public struct OrgBillingCache {
    private static let keyPrefix = "cleon.orgBilling."
    private static let interval: TimeInterval = 3_600

    private struct Entry: Codable {
        var standing: OrgBillingStanding?
        var checkedAt: Date
    }

    private let defaults: UserDefaults

    public init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    private func key(_ orgMailboxID: String) -> String { Self.keyPrefix + orgMailboxID.lowercased() }

    /// nil when the organization was never checked. A nil `standing` means the server said it has
    /// no billing.
    public func read(orgMailboxID: String) -> (standing: OrgBillingStanding?, checkedAt: Date)? {
        guard let data = defaults.data(forKey: key(orgMailboxID)),
            let entry = try? JSONDecoder().decode(Entry.self, from: data)
        else { return nil }
        return (entry.standing, entry.checkedAt)
    }

    public func write(_ standing: OrgBillingStanding?, orgMailboxID: String, checkedAt: Date) {
        guard let data = try? JSONEncoder().encode(Entry(standing: standing, checkedAt: checkedAt)) else { return }
        defaults.set(data, forKey: key(orgMailboxID))
    }

    /// True when never checked or checked over an hour ago. A check date in the future (a clock set
    /// ahead) counts as due.
    public func isDue(orgMailboxID: String, now: Date) -> Bool {
        guard let checkedAt = read(orgMailboxID: orgMailboxID)?.checkedAt else { return true }
        let age = now.timeIntervalSince(checkedAt)
        return age < 0 || age >= Self.interval
    }
}
