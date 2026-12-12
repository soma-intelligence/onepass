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
        #expect(ProFeature.privacySuite.minimumTier == .pro)
        #expect(ProFeature.allCases.count == 13)
    }

    /// The whole table, spelled out: a feature moving plan must change this test too.
    @Test func everyFeatureHasItsPlan() {
        let table: [ProFeature: PlanTier] = [
            .sharing: .pro, .shareLink: .pro, .travelMode: .pro, .attachments: .pro, .maskedEmail: .pro,
            .developerTools: .pro, .continuousWatchtower: .pro, .cleonServerSync: .pro, .appearance: .pro,
            .familyVault: .family, .familyRecovery: .family, .organizations: .business,
            .privacySuite: .pro,
        ]
        #expect(table.count == ProFeature.allCases.count)
        for feature in ProFeature.allCases { #expect(feature.minimumTier == table[feature], "\(feature)") }
    }

    // MARK: - Org standing across accounts (final review I2, I3)

    @Test func bestStandingTakesAnyGrantingMembership() {
        let granting = OrgStanding(memberActive: true, billingActive: true)
        let removed = OrgStanding(memberActive: false, billingActive: true)
        let unpaid = OrgStanding(memberActive: true, billingActive: false)
        #expect(OrgStanding.best(of: [removed, granting, unpaid]) == granting)
        #expect(OrgStanding.best(of: [granting, removed]) == granting)
    }

    @Test func bestStandingWithoutAGrantKeepsTheFirst() {
        let removed = OrgStanding(memberActive: false, billingActive: true)
        let unpaid = OrgStanding(memberActive: true, billingActive: false)
        #expect(OrgStanding.best(of: [removed, unpaid]) == removed)
        #expect(OrgStanding.best(of: []) == nil)
    }

    @Test func switchingToAPersonalAccountKeepsBusinessWhileAnotherAccountIsAMember() {
        let member = OrgStanding(memberActive: true, billingActive: true)
        // The shown account is personal (no standing); the org account is another slot.
        let org = OrgStanding.best(of: [member])
        #expect(Entitlement.resolve(storeTier: .free, org: org, storeBuild: true).allows(.developerTools))
        #expect(Entitlement.resolve(storeTier: .free, org: OrgStanding.best(of: []), storeBuild: true).allows(.developerTools) == false)
    }

    @Test func memberOfUnpaidOrgGetsNothingInAStoreBuild() {
        let member = OrgStanding(memberActive: true, billingActive: false)
        let e = Entitlement.resolve(storeTier: .free, org: member, storeBuild: true)
        #expect(e.tier == .free)
        #expect(e.allows(.developerTools) == false)
    }

    @Test func memberOfPaidOrgGetsBusinessInAStoreBuild() {
        let member = OrgStanding(memberActive: true, billingActive: true)
        let e = Entitlement.resolve(storeTier: .free, org: member, storeBuild: true)
        #expect(e.tier == .business)
        #expect(e.allows(.developerTools))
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
