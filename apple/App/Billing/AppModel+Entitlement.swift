import Foundation
import VaultKit

extension AppModel {
    /// What this app may unlock now: the store plan, the organisation seat, and whether this is a
    /// store build (every other build has everything unlocked).
    var entitlement: Entitlement {
        Entitlement.resolve(
            storeTier: store.storeTier, org: orgStanding, storeBuild: CleonProduct.isStoreBuild)
    }

    /// Watches the entitlement for the life of the model: when it changes, the downgrade controller
    /// switches off what the new plan lacks. The first value is only remembered (a launch seeded
    /// from the cache is not a change), so a plan that merely loads never stops anything.
    func trackEntitlement() {
        knownEntitlement = entitlement
        observeEntitlement()
    }

    private func observeEntitlement() {
        withObservationTracking {
            _ = entitlement
        } onChange: { [weak self] in
            // Called before the change: the new plan is read on the next main actor turn.
            Task { @MainActor in
                guard let self else { return }
                // A change that lands while the switches run is handled in the same turn.
                var new = self.entitlement
                while let old = self.knownEntitlement, old != new {
                    self.knownEntitlement = new
                    await self.downgrade.apply(from: old, to: new)
                    new = self.entitlement
                }
                self.knownEntitlement = new
                self.observeEntitlement()
            }
        }
    }

    /// The shown organisation session's standing; nil without an organisation.
    private var orgStanding: OrgStanding? {
        guard let me = shownOrgSession?.me else { return nil }
        // billingActive stays true until the organisation billing plan exists (spec step 5).
        return OrgStanding(memberActive: me.state == .active, billingActive: true)
    }
}
