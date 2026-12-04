import Foundation
import VaultKit

extension AppModel {
    /// What this app may unlock now: the store plan (Soma One bought here included), the
    /// organisation seat, Soma One bought in another app, and whether this is a store build (every
    /// other build has everything unlocked).
    var entitlement: Entitlement {
        Entitlement.resolve(
            storeTier: store.storeTier, org: orgStanding, somaOne: somaOneAccount.grantsSomaOne,
            storeBuild: CleonProduct.isStoreBuild)
    }

    /// Whether the plan can be trusted to switch things off: the store finished its first check this
    /// launch (before that the tier is only the cache), and the organisation session of every
    /// managed account of the device has loaded (while one loads, Business reads as free).
    var planSettled: Bool {
        guard store.firstCheckDone else { return false }
        if case .managed? = accounts.activeProfile?.kind, !Self.orgPhaseSettled(shownOrgSession) { return false }
        // A managed account that is not shown counts too: it may hold the Business membership.
        // One whose session cannot be made is unknown, so the plan stays unsettled and nothing is
        // switched off: a Business seat must never be lost to an account the app cannot read.
        return otherManagedSlots.allSatisfy { slot in
            orgSession(for: slot).map { Self.orgPhaseSettled($0) } ?? false
        }
    }

    private static func orgPhaseSettled(_ org: OrgSession?) -> Bool {
        switch org?.phase {
        case .ready?, .notJoined?, .unfinishedCreation?: true
        default: false
        }
    }

    /// The managed accounts of the device other than the one shown.
    private var otherManagedSlots: [String] {
        accounts.profiles.filter { $0.isManaged && $0.slot != accounts.activeSlot }.map(\.slot)
    }

    /// Starts reading the organisation of the managed accounts that are not shown, so a Business
    /// membership held by another account is known without opening that account. The shown
    /// account's own page loads its session.
    private func loadOtherOrgSessions() {
        for slot in otherManagedSlots {
            guard let org = orgSession(for: slot), case .loading = org.phase, !orgLoading.contains(slot) else { continue }
            orgLoading.insert(slot)
            Task {
                await org.load()
                orgLoading.remove(slot)
            }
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
        loadOtherOrgSessions()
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
                self.loadOtherOrgSessions()
                await self.downgrade.enforce()
            }
        }
    }

    /// The standing that counts on this device: Business is granted to the person, so the best active
    /// membership across all the managed accounts wins, not only the shown one. Nil without any
    /// organisation. Billing is not live yet (spec step 5), so no membership grants anything in a
    /// store build until `OrgStanding.businessBillingExists` turns true.
    private var orgStanding: OrgStanding? {
        var sessions: [OrgSession] = []
        if let shown = shownOrgSession { sessions.append(shown) }
        sessions += otherManagedSlots.compactMap { orgSession(for: $0) }
        let standings = sessions.compactMap { org in
            org.me.map {
                OrgStanding(memberActive: $0.state == .active, billingActive: OrgStanding.businessBillingExists)
            }
        }
        return OrgStanding.best(of: standings)
    }
}
