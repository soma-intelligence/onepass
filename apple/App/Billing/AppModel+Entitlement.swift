import Foundation
import VaultKit

extension AppModel {
    /// What this app may unlock now: the store plan, the organisation seat, and whether this is a
    /// store build (every other build has everything unlocked).
    var entitlement: Entitlement {
        Entitlement.resolve(
            storeTier: store.storeTier, org: orgStanding, storeBuild: CleonProduct.isStoreBuild)
    }

    /// The shown organisation session's standing; nil without an organisation.
    private var orgStanding: OrgStanding? {
        guard let me = shownOrgSession?.me else { return nil }
        // billingActive stays true until the organisation billing plan exists (spec step 5).
        return OrgStanding(memberActive: me.state == .active, billingActive: true)
    }
}
