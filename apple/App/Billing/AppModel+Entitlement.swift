import Foundation
import VaultKit

extension AppModel {
    /// What this app may unlock now: the store plan, the organisation seat, and whether this is a
    /// store build (every other build has everything unlocked).
    var entitlement: Entitlement {
        Entitlement.resolve(
            storeTier: store.storeTier, org: orgStanding, storeBuild: CleonProduct.isStoreBuild)
    }

    /// Whether the plan can be trusted to switch things off: the store finished its first check this
    /// launch (before that the tier is only the cache), and a managed account's organisation session
    /// has loaded (while it loads, Business reads as free).
    var planSettled: Bool {
        guard store.firstCheckDone else { return false }
        guard case .managed? = accounts.activeProfile?.kind else { return true }
        switch shownOrgSession?.phase {
        case .ready?, .notJoined?, .unfinishedCreation?: return true
        default: return false
        }
    }

    /// Whether this account syncs through the Cleon server (not iCloud, a self-hosted server or an
    /// organisation server): the sync backend is the hosted endpoint of this build.
    var onCleonServer: Bool {
        mailbox != nil && syncBackendName == MailboxEndpoints.hostedName
    }

    /// Watches the plan for the life of the model. Every change of the entitlement, of whether it is
    /// settled, or of the active account runs one enforcement pass (`DowngradeController`): state
    /// against the current plan, so a lapse found at launch is handled as a lapse seen live. The
    /// pass does nothing on an unsettled plan and waits for the plan to hold still.
    func trackEntitlement() {
        observeEntitlement()
        Task { await downgrade.enforce() }
    }

    private func observeEntitlement() {
        withObservationTracking {
            _ = entitlement
            _ = planSettled
            _ = accounts.activeSlot
        } onChange: { [weak self] in
            // Called before the change: the new plan is read on the next main actor turn.
            Task { @MainActor in
                guard let self else { return }
                // Registered again first, so a change during the pass starts the next one.
                self.observeEntitlement()
                await self.downgrade.enforce()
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
