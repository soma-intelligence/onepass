import Foundation
import Testing

@testable import VaultKit

struct ProOfferRuleTests {
    private let day: TimeInterval = 86_400
    private let firstUse = Date(timeIntervalSince1970: 1_800_000_000)

    private func shown(
        after days: Double = 14, items: Int = 20, tier: PlanTier = .free, storeBuild: Bool = true,
        dismissed: Bool = false
    ) -> Bool {
        ProOfferRule.shouldShow(
            firstUse: firstUse, now: firstUse.addingTimeInterval(days * day), itemCount: items, tier: tier,
            storeBuild: storeBuild, dismissed: dismissed)
    }

    @Test func hiddenBefore14Days() {
        #expect(!shown(after: 13.99))
        #expect(!shown(after: 0))
    }

    @Test func hiddenUnder20Items() {
        #expect(!shown(items: 19))
        #expect(!shown(items: 0))
    }

    @Test func shownAt14DaysAnd20Items() {
        #expect(shown())
        #expect(shown(after: 400, items: 500))
    }

    @Test func hiddenWhenDismissed() {
        #expect(!shown(dismissed: true))
    }

    @Test func hiddenWhenPaid() {
        #expect(!shown(tier: .pro))
        #expect(!shown(tier: .family))
        #expect(!shown(tier: .business))
    }

    @Test func hiddenInSourceBuild() {
        #expect(!shown(storeBuild: false))
    }

    @Test func hiddenWhenFirstUseUnknown() {
        #expect(!ProOfferRule.shouldShow(
            firstUse: nil, now: firstUse, itemCount: 50, tier: .free, storeBuild: true, dismissed: false))
    }

    @Test func firstUseIsStoredOnceAtTheFirstUnlock() {
        let record = FirstUseRecord(defaults: UserDefaults(suiteName: "ProOfferRuleTests-\(UUID())")!)
        #expect(record.read() == nil)
        record.recordIfAbsent(now: firstUse)
        record.recordIfAbsent(now: firstUse.addingTimeInterval(5 * day))
        #expect(record.read() == firstUse)
    }
}
