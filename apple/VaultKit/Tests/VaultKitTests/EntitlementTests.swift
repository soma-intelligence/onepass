import Foundation
import Testing

@testable import VaultKit

struct EntitlementTests {
    private let day: TimeInterval = 86_400
    private let t = Date(timeIntervalSince1970: 1_800_000_000)

    private func freshCache() -> EntitlementCache {
        EntitlementCache(defaults: UserDefaults(suiteName: "EntitlementTests-\(UUID())")!)
    }

    @Test func featureTableMatchesSpec() {
        #expect(ProFeature.travelMode.minimumTier == .pro)
        #expect(ProFeature.familyVault.minimumTier == .family)
        #expect(ProFeature.familyRecovery.minimumTier == .family)
        #expect(ProFeature.organizations.minimumTier == .business)
        #expect(ProFeature.sharing.minimumTier == .pro)
        #expect(ProFeature.appearance.minimumTier == .pro)
        #expect(ProFeature.allCases.count == 12)
    }

    @Test func sourceBuildUnlocksEverything() {
        let e = Entitlement.resolve(storeTier: .free, org: nil, storeBuild: false)
        for f in ProFeature.allCases { #expect(e.allows(f)) }
    }

    @Test func storeBuildFreeLocksPro() {
        let e = Entitlement.resolve(storeTier: .free, org: nil, storeBuild: true)
        #expect(e.allows(.travelMode) == false)
    }

    @Test func familyCoversPro() {
        let e = Entitlement.resolve(storeTier: .family, org: nil, storeBuild: true)
        #expect(e.allows(.travelMode))
        #expect(e.allows(.familyVault))
        #expect(e.allows(.organizations) == false)
    }

    @Test func activePaidOrgGivesBusiness() {
        let org = OrgStanding(memberActive: true, billingActive: true)
        #expect(Entitlement.resolve(storeTier: .free, org: org, storeBuild: true).tier == .business)
    }

    @Test func unpaidOrgGivesNothing() {
        let unpaid = OrgStanding(memberActive: true, billingActive: false)
        let removed = OrgStanding(memberActive: false, billingActive: true)
        #expect(Entitlement.resolve(storeTier: .free, org: unpaid, storeBuild: true).tier == .free)
        #expect(Entitlement.resolve(storeTier: .free, org: removed, storeBuild: true).tier == .free)
    }

    @Test func highestSourceWins() {
        let org = OrgStanding(memberActive: true, billingActive: true)
        #expect(Entitlement.resolve(storeTier: .family, org: org, storeBuild: true).tier == .business)
    }

    @Test func cacheHolds30Days() {
        let cache = freshCache()
        cache.write(.pro, checkedAt: t)
        #expect(cache.read(now: t.addingTimeInterval(29 * day)) == .pro)
        #expect(cache.read(now: t.addingTimeInterval(30 * day)) == .free)
    }

    @Test func missingCacheIsFree() {
        #expect(freshCache().read(now: t) == .free)
    }

    @Test func cacheFromTheFutureCountsFromNow() {
        let cache = freshCache()
        cache.write(.pro, checkedAt: t.addingTimeInterval(400 * day))
        #expect(cache.read(now: t) == .pro)
        #expect(cache.read(now: t.addingTimeInterval(30 * day)) == .free)
    }

    @Test func storeBuildFlagDefaultsToFalseAndRoundTrips() {
        let cache = freshCache()
        #expect(cache.readStoreBuild() == false)
        cache.writeStoreBuild(true)
        #expect(cache.readStoreBuild() == true)
        cache.writeStoreBuild(false)
        #expect(cache.readStoreBuild() == false)
    }

    @Test func sharedFamilyRevocationDropsTier() {
        let owned = [
            OwnedProduct(
                productID: CleonProduct.familyAnnual.rawValue, revoked: true,
                expires: t.addingTimeInterval(day))
        ]
        #expect(CleonProduct.storeTier(owned, now: t) == .free)
    }
}
