import Foundation
import Synchronization
import Testing

@testable import VaultKit

/// Answers every request with one fixed status and body.
final class OrgBillingStub: URLProtocol, @unchecked Sendable {
    private static let state = Mutex<(status: Int, body: Data)>((200, Data()))

    static func serve(status: Int, body: String = "") {
        state.withLock { $0 = (status, Data(body.utf8)) }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let (status, body) = Self.state.withLock { $0 }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Suite("OrgBilling", .serialized)
struct OrgBillingTests {
    private let day: TimeInterval = 86_400
    private let t = Date(timeIntervalSince1970: 1_800_000_000)
    private let hosted = URL(string: "https://aixgegcostjptashxlzf.supabase.co/functions/v1/mailbox")!
    private let orgID = "0123456789abcdef0123456789abcdef"

    private func standing(_ status: OrgBillingStanding.Status, grace: Date? = nil) -> OrgBillingStanding {
        OrgBillingStanding(status: status, graceUntil: grace, periodEnd: nil)
    }

    @Test func grants_active_and_past_due() {
        #expect(standing(.active).grantsBusiness(now: t))
        #expect(standing(.pastDue).grantsBusiness(now: t))
    }

    @Test func canceled_within_grace_grants() {
        #expect(standing(.canceled, grace: t.addingTimeInterval(day)).grantsBusiness(now: t))
    }

    @Test func canceled_after_grace_denies() {
        #expect(standing(.canceled, grace: t).grantsBusiness(now: t) == false)
        #expect(standing(.canceled, grace: t.addingTimeInterval(-day)).grantsBusiness(now: t) == false)
    }

    @Test func canceled_without_grace_denies() {
        #expect(standing(.canceled).grantsBusiness(now: t) == false)
    }

    @Test func decodes_server_json() throws {
        let json = #"{"status":"past_due","grace_until":null,"period_end":"2027-12-04T00:00:00Z"}"#
        let decoded = try OrgBillingStanding.decode(Data(json.utf8))
        #expect(decoded.status == .pastDue)
        #expect(decoded.graceUntil == nil)
        #expect(decoded.periodEnd == Date(timeIntervalSince1970: 1_827_878_400))
    }

    @Test func decodes_fractional_seconds() throws {
        let json = #"{"status":"canceled","grace_until":"2027-12-18T00:00:00.000Z","period_end":"2027-12-04T00:00:00.000Z"}"#
        let decoded = try OrgBillingStanding.decode(Data(json.utf8))
        #expect(decoded.periodEnd == Date(timeIntervalSince1970: 1_827_878_400))
        #expect(decoded.graceUntil == Date(timeIntervalSince1970: 1_827_878_400 + 14 * day))
    }

    @Test func unknown_status_fails() {
        let json = #"{"status":"unpaid","grace_until":null,"period_end":null}"#
        #expect(throws: (any Error).self) { try OrgBillingStanding.decode(Data(json.utf8)) }
    }

    @Test func standing_url_hosted() {
        let url = OrgBillingEndpoint.standingURL(serverURL: hosted, orgMailboxID: orgID, hosted: hosted)
        #expect(url?.absoluteString
            == "https://aixgegcostjptashxlzf.supabase.co/functions/v1/org-billing/v1/orgs/\(orgID)/standing")
    }

    @Test func standing_url_lowercases_and_ignores_trailing_slash() {
        let slash = URL(string: hosted.absoluteString + "/")!
        let url = OrgBillingEndpoint.standingURL(serverURL: slash, orgMailboxID: orgID.uppercased(), hosted: hosted)
        #expect(url?.absoluteString
            == "https://aixgegcostjptashxlzf.supabase.co/functions/v1/org-billing/v1/orgs/\(orgID)/standing")
    }

    @Test func standing_url_self_hosted_nil() {
        let other = URL(string: "https://mail.example.com/functions/v1/mailbox")!
        #expect(OrgBillingEndpoint.standingURL(serverURL: other, orgMailboxID: orgID, hosted: hosted) == nil)
        #expect(OrgBillingEndpoint.standingURL(serverURL: hosted, orgMailboxID: orgID, hosted: nil) == nil)
    }

    @Test func standing_url_bad_id_nil() {
        for bad in ["", "abc", orgID + "0", String(orgID.dropLast()) + "g", "../" + orgID.dropFirst(3)] {
            #expect(OrgBillingEndpoint.standingURL(serverURL: hosted, orgMailboxID: bad, hosted: hosted) == nil, "\(bad)")
        }
    }

    private func client() -> OrgBillingClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [OrgBillingStub.self]
        return OrgBillingClient(session: URLSession(configuration: configuration))
    }

    @Test func client_200_decodes() async throws {
        OrgBillingStub.serve(status: 200, body: #"{"status":"active","grace_until":null,"period_end":null}"#)
        let result = try await client().standing(at: hosted)
        #expect(result?.status == .active)
    }

    @Test func client_404_is_nil() async throws {
        OrgBillingStub.serve(status: 404)
        #expect(try await client().standing(at: hosted) == nil)
    }

    @Test func client_500_throws() async {
        OrgBillingStub.serve(status: 500)
        await #expect(throws: (any Error).self) { try await client().standing(at: hosted) }
    }

    private func freshCache() -> OrgBillingCache {
        OrgBillingCache(defaults: UserDefaults(suiteName: "OrgBillingTests-\(UUID())")!)
    }

    @Test func cache_roundtrip() {
        let cache = freshCache()
        #expect(cache.read(orgMailboxID: orgID) == nil)
        let value = OrgBillingStanding(status: .canceled, graceUntil: t, periodEnd: t.addingTimeInterval(-day))
        cache.write(value, orgMailboxID: orgID, checkedAt: t)
        let read = cache.read(orgMailboxID: orgID)
        #expect(read?.standing == value)
        #expect(read?.checkedAt == t)
        // A 404 is remembered too: no billing, nil standing.
        cache.write(nil, orgMailboxID: orgID, checkedAt: t)
        let none = cache.read(orgMailboxID: orgID)
        #expect(none != nil)
        #expect(none?.standing == nil)
        #expect(cache.read(orgMailboxID: "other") == nil)
    }

    @Test func cache_due_after_one_hour() {
        let cache = freshCache()
        #expect(cache.isDue(orgMailboxID: orgID, now: t))
        cache.write(standing(.active), orgMailboxID: orgID, checkedAt: t)
        #expect(cache.isDue(orgMailboxID: orgID, now: t.addingTimeInterval(3_599)) == false)
        #expect(cache.isDue(orgMailboxID: orgID, now: t.addingTimeInterval(3_600)))
        // A check date in the future (clock set ahead) is due, not trusted.
        #expect(cache.isDue(orgMailboxID: orgID, now: t.addingTimeInterval(-60)))
    }

    @Test func next_change_is_earliest_grace_end_still_ahead() {
        let soon = t.addingTimeInterval(2 * day)
        let later = t.addingTimeInterval(9 * day)
        let standings = [
            standing(.active), standing(.pastDue), standing(.canceled, grace: later),
            standing(.canceled, grace: soon),
            // Already past: Business is already off for it, nothing left to wait for.
            standing(.canceled, grace: t.addingTimeInterval(-day)),
            standing(.canceled),
        ]
        #expect(OrgBillingStanding.nextChange(of: standings, after: t) == soon)
        // Once the first grace ends, the next one is the later grace.
        #expect(OrgBillingStanding.nextChange(of: standings, after: soon) == later)
        #expect(OrgBillingStanding.nextChange(of: standings, after: later) == nil)
    }

    @Test func next_change_nil_without_a_grace() {
        #expect(OrgBillingStanding.nextChange(of: [OrgBillingStanding](), after: t) == nil)
        #expect(OrgBillingStanding.nextChange(of: [standing(.active), standing(.pastDue), standing(.canceled)], after: t) == nil)
        // An active standing with a grace date (not sent today) does not change by itself.
        #expect(OrgBillingStanding.nextChange(of: [standing(.active, grace: t.addingTimeInterval(day))], after: t) == nil)
    }

    @Test func next_change_matches_grants_business() {
        let end = t.addingTimeInterval(day)
        let s = standing(.canceled, grace: end)
        let next = OrgBillingStanding.nextChange(of: [s], after: t)
        #expect(next == end)
        #expect(s.grantsBusiness(now: end.addingTimeInterval(-1)))
        #expect(!s.grantsBusiness(now: end))
    }
}
