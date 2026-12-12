import Foundation
import Testing

@testable import VaultKit

struct CleonProductTests {
    private let day: TimeInterval = 86_400
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func idsMatchSpec() {
        #expect(CleonProduct.allCases.map(\.rawValue) == [
            "me.somalabs.onepass.pro.monthly",
            "me.somalabs.onepass.pro.annual",
            "me.somalabs.onepass.pro.lifetime",
            "me.somalabs.onepass.family.monthly",
            "me.somalabs.onepass.family.annual",
            "me.somalabs.onepass.family.lifetime",
        ])
    }

    @Test func pricesMatchSpec() {
        #expect(CleonProduct.proMonthly.fallbackPrice == Decimal(string: "3.99"))
        #expect(CleonProduct.proAnnual.fallbackPrice == Decimal(string: "34.99"))
        #expect(CleonProduct.proLifetime.fallbackPrice == Decimal(string: "119.99"))
        #expect(CleonProduct.familyMonthly.fallbackPrice == Decimal(string: "6.99"))
        #expect(CleonProduct.familyAnnual.fallbackPrice == Decimal(string: "59.99"))
        #expect(CleonProduct.familyLifetime.fallbackPrice == Decimal(string: "199.99"))
    }

    @Test func tiersAndKinds() {
        #expect(CleonProduct.proLifetime.tier == .pro)
        #expect(CleonProduct.familyMonthly.tier == .family)
        #expect(CleonProduct.proMonthly.kind == .monthly)
        #expect(CleonProduct.familyAnnual.kind == .annual)
        #expect(CleonProduct.familyLifetime.kind == .lifetime)
    }

    @Test func trialOnlyOnAnnual() {
        for product in CleonProduct.allCases {
            #expect(product.hasTrial == (product.kind == .annual))
        }
    }

    @Test func storeTierPicksHighestLive() {
        let owned = [
            OwnedProduct(productID: CleonProduct.proLifetime.rawValue, revoked: false, expires: nil),
            OwnedProduct(productID: CleonProduct.familyMonthly.rawValue, revoked: false, expires: now.addingTimeInterval(-day)),
        ]
        #expect(CleonProduct.storeTier(owned, now: now) == .pro)

        let withFamily = owned + [
            OwnedProduct(productID: CleonProduct.familyAnnual.rawValue, revoked: false, expires: now.addingTimeInterval(day))
        ]
        #expect(CleonProduct.storeTier(withFamily, now: now) == .family)
        #expect(CleonProduct.storeTier([], now: now) == .free)
    }

    @Test func revokedIsIgnored() {
        let owned = [OwnedProduct(productID: CleonProduct.familyLifetime.rawValue, revoked: true, expires: nil)]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
    }

    @Test func unknownIdIgnored() {
        let owned = [OwnedProduct(productID: "me.somalabs.onepass.business.monthly", revoked: false, expires: nil)]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
    }

    @Test func ownedProductIsTheHighestTierThenTheLongestPeriod() {
        let live = now.addingTimeInterval(day)
        let proAndFamily = [
            OwnedProduct(productID: CleonProduct.proLifetime.rawValue, revoked: false, expires: nil),
            OwnedProduct(productID: CleonProduct.familyMonthly.rawValue, revoked: false, expires: live),
        ]
        #expect(CleonProduct.ownedProduct(proAndFamily, now: now) == .familyMonthly)
        let proTwice = [
            OwnedProduct(productID: CleonProduct.proMonthly.rawValue, revoked: false, expires: live),
            OwnedProduct(productID: CleonProduct.proLifetime.rawValue, revoked: false, expires: nil),
            OwnedProduct(productID: CleonProduct.proAnnual.rawValue, revoked: false, expires: live),
        ]
        #expect(CleonProduct.ownedProduct(proTwice, now: now) == .proLifetime)
        #expect(CleonProduct.ownedProduct([], now: now) == nil)
        let expired = [OwnedProduct(productID: CleonProduct.proAnnual.rawValue, revoked: false, expires: now.addingTimeInterval(-day))]
        #expect(CleonProduct.ownedProduct(expired, now: now) == nil)
    }

    // MARK: - Offer above what is owned (final review I4)

    @Test func nothingOwnedOffersEverySixProducts() {
        #expect(CleonProduct.offered(above: nil) == CleonProduct.allCases)
    }

    @Test func ranksAscendByPlanThenPeriod() {
        let ranks = CleonProduct.allCases.map(\.rank)
        #expect(ranks == ranks.sorted())
        #expect(Set(ranks).count == 6)
    }

    @Test func ownedProMonthlyOffersEverythingAboveIt() {
        #expect(
            CleonProduct.offered(above: .proMonthly)
                == [.proAnnual, .proLifetime, .familyMonthly, .familyAnnual, .familyLifetime])
    }

    @Test func ownedProLifetimeOffersOnlyFamily() {
        #expect(CleonProduct.offered(above: .proLifetime) == [.familyMonthly, .familyAnnual, .familyLifetime])
    }

    @Test func ownedProAnnualDoesNotOfferProMonthly() {
        let offered = CleonProduct.offered(above: .proAnnual)
        #expect(!offered.contains(.proMonthly))
        #expect(!offered.contains(.proAnnual))
        #expect(offered.contains(.proLifetime))
    }

    @Test func ownedFamilyAnnualOffersOnlyFamilyLifetime() {
        #expect(CleonProduct.offered(above: .familyAnnual) == [.familyLifetime])
    }

    @Test func topProductOffersNothing() {
        #expect(CleonProduct.offered(above: .familyLifetime).isEmpty)
    }

    @Test func onlyAnOwnSubscriptionCanBeManaged() {
        #expect(CleonProduct.isManageable(.proMonthly, familyShared: false))
        #expect(CleonProduct.isManageable(.familyAnnual, familyShared: false))
        #expect(!CleonProduct.isManageable(.proLifetime, familyShared: false))
        #expect(!CleonProduct.isManageable(.familyLifetime, familyShared: false))
        #expect(!CleonProduct.isManageable(.familyAnnual, familyShared: true))
        #expect(!CleonProduct.isManageable(nil, familyShared: false))
    }

    // MARK: - Renewal failures (OP-35)

    @Test func gracePeriodKeepsThePlan() {
        let owned = [
            OwnedProduct(
                productID: CleonProduct.proAnnual.rawValue, revoked: false, expires: now.addingTimeInterval(-day),
                graceUntil: now.addingTimeInterval(5 * day))
        ]
        #expect(CleonProduct.storeTier(owned, now: now) == .pro)
        #expect(CleonProduct.ownedProduct(owned, now: now) == .proAnnual)
    }

    @Test func gracePeriodOverEndsThePlan() {
        let owned = [
            OwnedProduct(
                productID: CleonProduct.familyMonthly.rawValue, revoked: false, expires: now.addingTimeInterval(-10 * day),
                graceUntil: now.addingTimeInterval(-day))
        ]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
        #expect(CleonProduct.ownedProduct(owned, now: now) == nil)
    }

    @Test func billingRetryWithoutGraceIsOff() {
        let owned = [OwnedProduct(productID: CleonProduct.proMonthly.rawValue, revoked: false, expires: now.addingTimeInterval(-1))]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
    }

    @Test func refundDuringGraceIsOff() {
        let owned = [
            OwnedProduct(
                productID: CleonProduct.proAnnual.rawValue, revoked: true, expires: now.addingTimeInterval(-day),
                graceUntil: now.addingTimeInterval(day))
        ]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
    }

    @Test func expiryIsExclusive() {
        let owned = [OwnedProduct(productID: CleonProduct.proMonthly.rawValue, revoked: false, expires: now)]
        #expect(CleonProduct.storeTier(owned, now: now) == .free)
        #expect(CleonProduct.storeTier(owned, now: now.addingTimeInterval(-1)) == .pro)
    }

    @Test func nextChangeIsTheEarliestEnd() {
        let owned = [
            OwnedProduct(productID: CleonProduct.proLifetime.rawValue, revoked: false, expires: nil),
            OwnedProduct(productID: CleonProduct.familyMonthly.rawValue, revoked: false, expires: now.addingTimeInterval(3 * day)),
            OwnedProduct(
                productID: CleonProduct.proAnnual.rawValue, revoked: false, expires: now.addingTimeInterval(-day),
                graceUntil: now.addingTimeInterval(2 * day)),
            OwnedProduct(productID: CleonProduct.proMonthly.rawValue, revoked: true, expires: now.addingTimeInterval(day)),
        ]
        #expect(CleonProduct.nextChange(owned, now: now) == now.addingTimeInterval(2 * day))
        #expect(CleonProduct.nextChange([owned[0]], now: now) == nil)
    }

    // MARK: - Cleon.storekit matches the catalog

    private func storekit() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Cleon.storekit")
        let data = try Data(contentsOf: url)
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    @Test func storekitConfigurationHasEveryProductAndNoOther() throws {
        let config = try storekit()
        let oneTime = (config["products"] as? [[String: Any]] ?? []).compactMap { $0["productID"] as? String }
        let groups = config["subscriptionGroups"] as? [[String: Any]] ?? []
        let subscriptions = groups.flatMap { $0["subscriptions"] as? [[String: Any]] ?? [] }
        let renewable = subscriptions.compactMap { $0["productID"] as? String }
        #expect(groups.count == 1, "one subscription group, so an upgrade replaces the plan instead of adding one")
        #expect(Set(oneTime) == Set(CleonProduct.allCases.filter { $0.kind == .lifetime }.map(\.rawValue)))
        // Soma One's subscriptions share the group (OP-2): one plan at a time across Cléon and Soma One.
        #expect(
            Set(renewable)
                == Set(CleonProduct.allCases.filter { $0.kind != .lifetime }.map(\.rawValue))
                .union(SomaOneProduct.allCases.map(\.rawValue)))
        // Famille ranks above Pro in the group (level 1 is the highest).
        func level(_ product: CleonProduct) -> Int? {
            subscriptions.first { $0["productID"] as? String == product.rawValue }?["groupNumber"] as? Int
        }
        let family = try #require(level(.familyAnnual))
        let pro = try #require(level(.proAnnual))
        #expect(family < pro)
        #expect(level(.familyMonthly) == family)
        #expect(level(.proMonthly) == pro)
        // A free trial exists only where the app may word one (annual products).
        for subscription in subscriptions {
            let id = try #require(subscription["productID"] as? String)
            if SomaOneProduct(rawValue: id) != nil { continue }
            let product = try #require(CleonProduct(rawValue: id))
            if subscription["introductoryOffer"] is [String: Any] {
                #expect(product.hasTrial, "\(id) has a trial the paywall does not expect")
            }
        }
    }
}
