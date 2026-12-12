import Foundation
import GlanceKit
import VaultKit

extension AppModel {
    /// What this app may unlock now: the store plan (Soma One bought here included), the
    /// organisation seat, Soma One bought in another app, and whether limits apply at all: a store
    /// build with the offer switched on by the server (`CleonOffer`). Every other build, and a store
    /// build while the offer is off, has everything unlocked.
    var entitlement: Entitlement {
        Entitlement.resolve(
            storeTier: store.storeTier, org: orgStanding, somaOne: somaOneAccount.grantsSomaOne,
            storeBuild: Entitlement.gated(storeBuild: CleonProduct.isStoreBuild, offerOn: CleonOffer.remote.proEnabled))
    }

    /// Whether the plan can be trusted to switch things off: the store finished its first check this
    /// launch (before that the tier is only the cache), and the organisation session of every
    /// managed account of the device has loaded (while one loads, Business reads as free).
    var planSettled: Bool {
        guard store.firstCheckDone else { return false }
        // The offer switch has answered (or failed) once this launch: before that it reads off, and
        // a plan read against an unknown offer must not switch anything off.
        guard CleonOffer.remote.settled else { return false }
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
        Task { await refreshOrgBilling() }
        // A long-running app (a Mac kept in front for days) reads the standing again every hour,
        // the most the spec allows; the cache keeps it to one request per organisation an hour.
        Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(3_600))
                guard let self else { return }
                await self.refreshOrgBilling()
            }
        }
        CleonOffer.refresh()
        loadOtherOrgSessions()
        observeEntitlement()
        store.noteGated(entitlement.storeBuild)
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
                self.store.noteGated(self.entitlement.storeBuild)
                self.loadOtherOrgSessions()
                await self.downgrade.enforce()
            }
        }
    }

    /// The standing that counts on this device: Business is granted to the person, so the best active
    /// membership across all the managed accounts wins, not only the shown one. Nil without any
    /// organisation.
    private var orgStanding: OrgStanding? {
        // Read so a grace that ends while the app runs recomputes the plan (`scheduleGraceRecompute`).
        _ = orgBillingEpoch
        let standings = managedOrgSlots.compactMap { slot, org -> OrgStanding? in
            guard let me = org.me else { return nil }
            let mailboxID = orgMailboxID(for: slot)
            let paid = mailboxID.flatMap { orgBilling[$0] }?.grantsBusiness(now: .now) ?? false
            return OrgStanding(memberActive: me.state == .active, billingActive: paid)
        }
        return OrgStanding.best(of: standings)
    }

    /// The org sessions of the shown account (when managed) and of the other managed accounts.
    private var managedOrgSlots: [(slot: String, org: OrgSession)] {
        var pairs: [(slot: String, org: OrgSession)] = []
        if let shown = shownOrgSession { pairs.append((accounts.activeSlot, shown)) }
        pairs += otherManagedSlots.compactMap { slot in orgSession(for: slot).map { (slot, $0) } }
        return pairs
    }

    /// The org mailbox id of a managed slot, once its org mailbox is set up.
    private func orgMailboxID(for slot: String) -> String? {
        accounts.session(for: slot)?.environment.settings.orgMailboxID
    }

    /// The server of a managed slot.
    private func managedServerURL(for slot: String) -> URL? {
        guard case .managed(let serverURL, _)? = accounts.profile(slot)?.kind else { return nil }
        return URL(string: serverURL)
    }

    /// Reads the billing standing of every managed organisation of the device: Business follows it
    /// (spec D1, hosted server only). Remembered standings show at once; the server is asked at
    /// most once an hour per organisation, and an unreachable server keeps the last answer.
    func refreshOrgBilling() async {
        let defaults = UserDefaults(suiteName: AppGroup.identifier) ?? .standard
        let client = OrgBillingClient()
        let refresher = OrgBillingRefresher(
            cache: OrgBillingCache(defaults: defaults), hosted: MailboxEndpoints.hosted(),
            fetch: { try await client.standing(at: $0) })
        var targets: [(serverURL: URL, mailboxID: String)] = []
        for slot in accounts.profiles.filter(\.isManaged).map(\.slot) {
            guard let serverURL = managedServerURL(for: slot), let mailboxID = orgMailboxID(for: slot) else { continue }
            targets.append((serverURL, mailboxID))
            setOrgBilling(refresher.cached(serverURL: serverURL, orgMailboxID: mailboxID), for: mailboxID)
        }
        for target in targets {
            let standing = await refresher.standing(serverURL: target.serverURL, orgMailboxID: target.mailboxID, now: .now)
            setOrgBilling(standing, for: target.mailboxID)
        }
    }

    private func setOrgBilling(_ standing: OrgBillingStanding?, for mailboxID: String) {
        guard orgBilling[mailboxID] != standing else { return }
        orgBilling[mailboxID] = standing
        scheduleGraceRecompute()
    }

    /// Wakes when the earliest grace of a canceled organization ends and bumps `orgBillingEpoch`, so
    /// Business goes on a long-running app without a relaunch or a trip to the background.
    private func scheduleGraceRecompute() {
        orgBillingGraceTimer?.cancel()
        orgBillingGraceTimer = nil
        guard let end = OrgBillingStanding.nextChange(of: orgBilling.values, after: .now) else { return }
        orgBillingGraceTimer = Task { @MainActor [weak self] in
            // One second past the end: `grantsBusiness` is true strictly before it.
            let delay = end.timeIntervalSinceNow + 1
            if delay > 0 { try? await Task.sleep(for: .seconds(delay)) }
            guard !Task.isCancelled, let self else { return }
            self.orgBillingEpoch &+= 1
            self.scheduleGraceRecompute()
        }
    }
}

/// Whether this install sells Cleon Pro right now (OP-44): a store build (`CLEON_STORE_BUILD`)
/// whose offer the hosted server switched on (`GET <hosted>/v1/offer`, `RemoteOfferConfig`). While
/// it is off, a store build behaves exactly like a build from source: every feature unlocked, no
/// paywall, no plan rows in Réglages, no Pro badge, nothing switched off.
@MainActor
enum CleonOffer {
    /// The server switch, one per process, read at launch and on each return to the foreground.
    /// Builds from source never ask (they are never gated), UI tests and the Debug item helpers
    /// never reach the hosted server, and `-CleonProForce YES` (Debug only) turns it on offline.
    static let remote: RemoteOfferConfig = {
        #if DEBUG
        let isolated = TestIsolation.isActive
        #else
        let isolated = false
        #endif
        let hosted = CleonProduct.isStoreBuild && !isolated ? MailboxEndpoints.hosted() : nil
        return RemoteOfferConfig(
            fetch: hosted.map { RemoteOfferConfig.hostedFetch(base: $0) },
            forced: RemoteOfferConfig.forcedByLaunchArgument)
    }()

    /// The paywall, the plan rows and the limits are live.
    static var active: Bool {
        Entitlement.gated(storeBuild: CleonProduct.isStoreBuild, offerOn: remote.proEnabled)
    }

    /// Reads the switch again (launch, return to the foreground).
    static func refresh() {
        Task { await remote.refresh() }
    }
}
