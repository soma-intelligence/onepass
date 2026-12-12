import Foundation
import Testing

@testable import VaultKit

@MainActor
struct OrgBillingRefresherTests {
    private let t = Date(timeIntervalSince1970: 1_800_000_000)
    private let hosted = URL(string: "https://aixgegcostjptashxlzf.supabase.co/functions/v1/mailbox")!
    private let orgID = "0123456789abcdef0123456789abcdef"

    private final class Calls { var urls: [URL] = [] }

    private func cache() -> OrgBillingCache {
        OrgBillingCache(defaults: UserDefaults(suiteName: "OrgBillingRefresherTests-\(UUID())")!)
    }

    private func standing(_ status: OrgBillingStanding.Status) -> OrgBillingStanding {
        OrgBillingStanding(status: status, graceUntil: nil, periodEnd: nil)
    }

    private func refresher(
        _ cache: OrgBillingCache, _ calls: Calls, result: @escaping () throws -> OrgBillingStanding?
    ) -> OrgBillingRefresher {
        OrgBillingRefresher(cache: cache, hosted: hosted) { url in
            calls.urls.append(url)
            return try result()
        }
    }

    @Test func paid_org_grants_business() async {
        let calls = Calls()
        let r = refresher(cache(), calls) { standing(.active) }
        let got = await r.standing(serverURL: hosted, orgMailboxID: orgID, now: t)
        #expect(got?.grantsBusiness(now: t) == true)
        #expect(calls.urls.count == 1)
    }

    @Test func unpaid_org_does_not() async {
        let calls = Calls()
        let expired = OrgBillingStanding(status: .canceled, graceUntil: t.addingTimeInterval(-1), periodEnd: nil)
        let r = refresher(cache(), calls) { expired }
        let got = await r.standing(serverURL: hosted, orgMailboxID: orgID, now: t)
        #expect(got?.grantsBusiness(now: t) == false)
    }

    @Test func self_hosted_org_never_grants() async {
        let calls = Calls()
        let c = cache()
        c.write(standing(.active), orgMailboxID: orgID, checkedAt: t)
        let r = refresher(c, calls) { standing(.active) }
        let other = URL(string: "https://mail.example.org/functions/v1/mailbox")!
        #expect(await r.standing(serverURL: other, orgMailboxID: orgID, now: t.addingTimeInterval(7_200)) == nil)
        #expect(r.cached(serverURL: other, orgMailboxID: orgID) == nil)
        #expect(calls.urls.isEmpty)
    }

    @Test func fetch_error_keeps_last_standing() async {
        let calls = Calls()
        let c = cache()
        c.write(standing(.active), orgMailboxID: orgID, checkedAt: t)
        let r = refresher(c, calls) { throw URLError(.notConnectedToInternet) }
        let got = await r.standing(serverURL: hosted, orgMailboxID: orgID, now: t.addingTimeInterval(7_200))
        #expect(got == standing(.active))
        #expect(calls.urls.count == 1)
        #expect(c.read(orgMailboxID: orgID)?.checkedAt == t)
    }

    @Test func fetch_404_clears_standing() async {
        let calls = Calls()
        let c = cache()
        c.write(standing(.active), orgMailboxID: orgID, checkedAt: t)
        let r = refresher(c, calls) { nil }
        let got = await r.standing(serverURL: hosted, orgMailboxID: orgID, now: t.addingTimeInterval(7_200))
        #expect(got == nil)
        #expect(c.read(orgMailboxID: orgID)?.standing == nil)
        #expect(c.read(orgMailboxID: orgID) != nil)
    }

    @Test func refresh_skips_when_not_due() async {
        let calls = Calls()
        let c = cache()
        c.write(standing(.pastDue), orgMailboxID: orgID, checkedAt: t)
        let r = refresher(c, calls) { standing(.active) }
        let got = await r.standing(serverURL: hosted, orgMailboxID: orgID, now: t.addingTimeInterval(600))
        #expect(got == standing(.pastDue))
        #expect(calls.urls.isEmpty)
    }
}
