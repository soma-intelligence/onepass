import Foundation

/// Decides what the app knows of one organization's billing: the cached standing, refreshed from
/// the hosted server at most once an hour. Only the hosted server counts (spec D1): any other
/// server gets no request and no standing. A failed request keeps the last standing; a 404 clears it.
@MainActor
public struct OrgBillingRefresher {
    public typealias Fetch = (URL) async throws -> OrgBillingStanding?

    private let cache: OrgBillingCache
    private let hosted: URL?
    private let fetch: Fetch

    public init(cache: OrgBillingCache, hosted: URL?, fetch: @escaping Fetch) {
        self.cache = cache
        self.hosted = hosted
        self.fetch = fetch
    }

    /// The standing remembered for the organization, with no request. nil off the hosted server.
    public func cached(serverURL: URL, orgMailboxID: String) -> OrgBillingStanding? {
        guard url(serverURL, orgMailboxID) != nil else { return nil }
        return cache.read(orgMailboxID: orgMailboxID)?.standing
    }

    /// The standing after a refresh when one is due, else the cached one.
    public func standing(serverURL: URL, orgMailboxID: String, now: Date) async -> OrgBillingStanding? {
        guard let url = url(serverURL, orgMailboxID) else { return nil }
        guard cache.isDue(orgMailboxID: orgMailboxID, now: now) else {
            return cache.read(orgMailboxID: orgMailboxID)?.standing
        }
        do {
            let fresh = try await fetch(url)
            cache.write(fresh, orgMailboxID: orgMailboxID, checkedAt: now)
            return fresh
        } catch {
            // Offline or a server error: the last answer stands, and the next pass asks again.
            return cache.read(orgMailboxID: orgMailboxID)?.standing
        }
    }

    private func url(_ serverURL: URL, _ orgMailboxID: String) -> URL? {
        OrgBillingEndpoint.standingURL(serverURL: serverURL, orgMailboxID: orgMailboxID, hosted: hosted)
    }
}
