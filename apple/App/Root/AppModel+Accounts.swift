import DesignKit
import SwiftUI
import VaultKit
import os

/// What ties the account sessions to the app model: made before the model exists (the environment
/// factory of `AccountSessions` is built in the model's `init`), told the model at the end of it.
@MainActor
final class AccountModelLink {
    weak var model: AppModel?
    /// The sync of each added account, by slot.
    var syncs: [String: AccountSync] = [:]
    /// The sync of each managed account (its mailbox on the org server), by slot.
    var managedSyncs: [String: ManagedAccountSync] = [:]
    /// The zone transport of each added personal account, by slot, once its sync is made.
    var zones: [String: AccountZones] = [:]
}

/// An account being added: its slot, the account shown before, and whether the user signs in to an
/// account that exists (else creates one).
struct AddingAccount: Equatable {
    let slot: String
    let previous: String
    let signIn: Bool
}

/// An added account of this iCloud whose Secret Key is in iCloud Keychain, offered on the first
/// screen of a new device. `owner`: the first name stored beside the key.
struct ICloudFoundAccount: Identifiable, Equatable, Sendable {
    let id: String
    let owner: String?
}

extension AppModel {
    private static var accountsLog: Logger { Logger(subsystem: "me.somalabs.onepass", category: "accounts") }

    /// The environment of an added account: the primary environment (keychain, biometrics, clock,
    /// pasteboard, presence) with the account's store, its settings scope and its own sync. Nothing of it
    /// is published to the system identity store (ruling P6).
    static func accountEnvironment(
        primary: VaultEnvironment, remote: (any RemoteRecordStore)?, containerIdentifier: String,
        link: AccountModelLink, store: AccountDirectoryStore
    ) -> AccountSessions.EnvironmentFactory {
        { slot, url, settings in
            var environment = primary
            environment.databaseURL = url
            environment.settings = settings
            environment.identityStore = NoIdentityStore()
            // A managed account syncs with its own mailbox on the org server, whatever the build's
            // iCloud flag (outside `#if ONEPASS_CLOUDKIT`).
            // The kind from the directory file (the model may not be linked yet at launch).
            if case .managed? = (try? store.load())?.entries.first(where: { $0.slot == slot })?.kind {
                let sync = ManagedAccountSync()
                link.managedSyncs[slot] = sync
                environment.sync = sync
                if let store = try? openSyncStore(dbPath: url.path),
                    case .mailbox(let home)? = try? SyncBackendState.readNow(store: store)
                {
                    let keychain = primary.keychain
                    Task { @MainActor in
                        link.model?.attachManagedMailbox(home: home, databaseURL: url, keychain: keychain, slot: slot)
                    }
                }
                return environment
            }
            #if ONEPASS_CLOUDKIT
            if remote != nil {
                let path = url.path
                let keychain = primary.keychain
                let sync = AccountSync(
                    syncsWithServer: true,
                    make: { accountID in
                        guard let store = try? openSyncStore(dbPath: path) else { return nil }
                        // Its contacts and shared vaults through the hosted mailbox (decision 15).
                        let zones = AccountZones.make(store: store, keychain: keychain)
                        Task { @MainActor in link.zones[slot] = zones }
                        return SyncCoordinator(
                            store: store,
                            remote: CloudKitRemote(
                                containerIdentifier: containerIdentifier,
                                zoneName: CloudKitMapping.zoneName(forAccount: accountID)),
                            zones: zones?.sync)
                    },
                    made: { coordinator in
                        Task { @MainActor in link.model?.listen(to: coordinator, slot: slot) }
                    })
                link.syncs[slot] = sync
                environment.sync = sync
            } else {
                environment.sync = NoSync()
            }
            #else
            environment.sync = NoSync()
            #endif
            return environment
        }
    }

    /// Reloads an added account's session after each change set of its zone.
    func listen(to coordinator: SyncCoordinator, slot: String) {
        let task = Task { [weak self] in
            for await _ in await coordinator.remoteChanges() {
                guard let self else { return }
                await self.accounts.session(for: slot)?.reload()
                if self.accounts.activeSlot == slot { self.remoteRevision &+= 1 }
            }
        }
        accountTasks[slot, default: []].append(task)
        Task { await coordinator.syncNow() }
    }

    /// The sync coordinator of the account shown. An added account has one once its account is known;
    /// `forSignIn` while signing in to an account on a new device: the iCloud zone of the account the
    /// Emergency Kit names (`signInAccountID`), or the only zone of an account this device does not
    /// have yet. Two such zones and no account id: `needsAccountID`, never a guess (ruling P8).
    func activeCoordinator(forSignIn: Bool = false) async throws(AccountsError) -> SyncCoordinator? {
        let slot = accounts.activeSlot
        if slot == AccountDirectoryStore.primarySlot { return coordinator }
        guard let sync = accountLink.syncs[slot] else { return nil }
        let signingIn = forSignIn && addingAccount?.slot == slot && addingAccount?.signIn == true
        if let current = await sync.current {
            // A kit of another account than the zone already fetched: start the add again.
            if signingIn, let wanted = signInAccountID.flatMap(SignInZone.accountID),
                await sync.accountID != wanted
            {
                throw .needsAccountID
            }
            return current
        }
        guard signingIn else { return nil }
        let known = Set(accounts.profiles.compactMap(\.accountID))
        let zones: [String]
        do {
            zones = try await CloudKitRemote.accountZones(containerIdentifier: Self.cloudKitContainer)
        } catch {
            return nil
        }
        signInNeedsAccountID = false
        switch SignInZone.choose(zones: zones, known: known, kitAccountID: signInAccountID) {
        case .zone(let id):
            return await sync.attach(accountID: id)
        case .needsAccountID:
            signInNeedsAccountID = true
            throw .needsAccountID
        case .alreadyOnDevice:
            throw .alreadyOnDevice
        case .notFound:
            throw .notInICloud
        }
    }

    // MARK: - Switching and locking

    /// Shows another account. The one left keeps its own lock delay (ruling P13).
    func switchAccount(to slot: String) {
        guard slot != accounts.activeSlot else { return }
        forgetPlace()
        resetNavigation()
        dropPendingOtpLink()
        selection = .all
        page = .items
        do {
            try accounts.switchTo(slot)
        } catch {
            showToast(error.message, kind: .error)
            return
        }
        // The account left keeps none of its decrypted chosen icons here, even when the one shown
        // is already unlocked (`sessionStateChanged` purges only on a lock).
        purgeChosenIcons()
        sessionStateChanged(session.state)
    }

    /// Every account of the device. Only a lock of the system keeps the place of the one shown.
    func lockAll(_ reason: LockReason) {
        settlePlace(reason)
        dropPendingOtpLink()
        #if os(macOS)
        screenLockGrace.cancel()
        let served = primarySession.state == .unlocked
        #endif
        accounts.lockAll()
        #if os(macOS)
        // Not left to the root view: the window may be closed.
        if served { developer.sessionLocked() }
        #endif
    }

    // MARK: - Adding

    /// Starts adding an account: its slot, then the sign up (or the Emergency Kit sign in) of the
    /// onboarding on that account. A managed account is refused unless its server is usable
    /// (`OrgServers.isUsable`).
    func beginAddingAccount(kind: FfiAccountKind, label: String, color: FfiAccountColor, signIn: Bool)
        throws(AccountsError)
    {
        let previous = accounts.activeSlot
        let slot = try accounts.beginAdding(kind: kind, label: label, color: color)
        addingAccount = AddingAccount(slot: slot, previous: previous, signIn: signIn)
        switchAccount(to: slot)
        onboardingStart = signIn ? .restore : nil
        onboardingInProgress = true
    }

    /// The new account has no account yet: the user may still leave its sign up.
    var canCancelAddingAccount: Bool {
        guard let adding = addingAccount, accounts.activeSlot == adding.slot else { return false }
        return session.environment.settings.accountID == nil && session.state != .unlocked
    }

    /// Leaves the sign up of the new account: its slot goes, the account shown before comes back.
    func cancelAddingAccount() {
        guard let adding = addingAccount, canCancelAddingAccount else { return }
        addingAccount = nil
        onboardingInProgress = false
        onboardingStart = nil
        switchAccount(to: adding.previous)
        stopAccountTasks(adding.slot)
        forgetAccountLinks(adding.slot)
        accounts.cancelAdding(adding.slot)
    }

    /// The onboarding of the new account ended: its account is bound to its slot. The same account
    /// already on this device is refused (M5) and the account shown before comes back.
    func finishAddingAccountIfNeeded() {
        guard let adding = addingAccount else { return }
        guard accounts.session(for: adding.slot)?.environment.settings.accountID != nil else {
            // Left without an account (the onboarding closed on its own): nothing was added.
            if accounts.activeSlot == adding.slot { cancelAddingAccount() }
            addingAccount = nil
            return
        }
        addingAccount = nil
        do {
            try accounts.finishAdding(adding.slot)
        } catch {
            if error == .alreadyOnDevice {
                stopAccountTasks(adding.slot)
                forgetAccountLinks(adding.slot)
                switchAccount(to: adding.previous)
            }
            showToast(error.message, kind: .error)
        }
    }

    // MARK: - Accounts found in iCloud

    /// The added accounts of this iCloud (zones `OnePass.<id>`) that this device does not have and
    /// whose Secret Key is in iCloud Keychain: the first screen offers them beside the main account.
    /// Empty on any doubt (no iCloud, no synced key store, a zone list refused).
    func iCloudAddedAccounts() async -> [ICloudFoundAccount] {
        #if ONEPASS_CLOUDKIT
        guard cloudKitEnabled, let synced = session.environment.syncedSecretKeys else { return [] }
        let known = Set(accounts.profiles.compactMap(\.accountID))
        guard let zones = try? await CloudKitRemote.accountZones(containerIdentifier: Self.cloudKitContainer)
        else { return [] }
        return await Task.detached {
            zones.filter { !known.contains($0) }.compactMap { id -> ICloudFoundAccount? in
                guard var key = try? synced.read(accountID: id) else { return nil }
                key.resetBytes(in: 0..<key.count)
                return ICloudFoundAccount(id: id, owner: try? synced.owner(accountID: id))
            }
        }.value
        #else
        return []
        #endif
    }

    /// Opens on this device an added account found in iCloud: its slot, its zone fetched, its Secret
    /// Key from iCloud Keychain and `password`. The account shown does not change. On any failure the
    /// slot goes and the error is thrown (a wrong password: `VaultError.restoreMessage` says so).
    func joinICloudAccount(_ found: ICloudFoundAccount, position: Int, password: SecretBytes) async throws {
        let colors: [FfiAccountColor] = [.green, .orange, .purple, .pink, .teal, .indigo]
        let label = found.owner ?? String(localized: "Compte \(position + 2)")
        let slot = try accounts.beginAdding(kind: .personal, label: label, color: colors[position % colors.count])
        do {
            guard let added = accounts.session(for: slot), let sync = accountLink.syncs[slot],
                let coordinator = await sync.attach(accountID: found.id)
            else { throw OnePassError.Store }
            guard try await coordinator.remoteHasAccount() else { throw OnePassError.Store }
            await added.reload()
            try await added.restoreFromICloudKeychain(password: password)
            try accounts.finishAdding(slot)
        } catch {
            stopAccountTasks(slot)
            forgetAccountLinks(slot)
            accounts.cancelAdding(slot)
            throw error
        }
        settingsChanged()
    }

    /// Takes an added account off this device (M8), after the user confirmed.
    func removeAccount(_ slot: String) {
        if navigationMemory?.slot == slot { forgetPlace() }
        do {
            if accounts.activeSlot == slot { switchAccount(to: AccountDirectoryStore.primarySlot) }
            stopAccountTasks(slot)
            forgetAccountLinks(slot)
            try accounts.remove(slot)
            settingsChanged()
        } catch {
            showToast(error.message, kind: .error)
        }
    }

    /// The sync and org objects the app holds for `slot`.
    func forgetAccountLinks(_ slot: String) {
        accountLink.syncs[slot] = nil
        accountLink.managedSyncs[slot] = nil
        accountLink.zones[slot] = nil
        orgSessions[slot] = nil
        orgBackends[slot] = nil
        if managedOnboarding?.slot == slot { managedOnboarding = nil }
    }

    func stopAccountTasks(_ slot: String) {
        accountTasks[slot]?.forEach { $0.cancel() }
        accountTasks[slot] = nil
    }

    // MARK: - Look

    /// The profile of the account shown.
    var activeProfile: AccountProfile? { accounts.activeProfile }

    /// The color of the account shown (its avatar, its lock screen). A device with one account looks
    /// as before: the accent.
    var accountTint: Color {
        guard accounts.hasSeveralAccounts, let profile = activeProfile else { return Theme.accent }
        return AccountStyle.color(profile.color)
    }

    /// The kind badge of the account shown, none for a personal account.
    var accountBadge: String? { activeProfile.flatMap(AccountStyle.badge) }

    /// The name the apps show for an account: its label, else the profile name of its session.
    func displayName(of profile: AccountProfile) -> String {
        if !profile.label.isEmpty { return profile.label }
        let name = accounts.madeSession(profile.slot)?.environment.settings.displayName ?? ""
        return name.isEmpty ? String(localized: "accounts.name.default") : name
    }

    /// Initials of an account ("Soma Labs" gives "SL").
    func initials(of profile: AccountProfile) -> String {
        let source = profile.isPrimary || profile.label.isEmpty
            ? (accounts.madeSession(profile.slot)?.environment.settings.displayName ?? "") : profile.label
        let words = source.split(whereSeparator: { $0.isWhitespace || $0 == "-" })
        return words.prefix(2).compactMap { $0.first.map { String($0).uppercased() } }.joined()
    }
}

/// Colors and badges of the accounts (multi-account spec 7): the system palette, one per account.
enum AccountStyle {
    static func color(_ color: FfiAccountColor) -> Color {
        switch color {
        case .blue: .blue
        case .green: .green
        case .orange: .orange
        case .purple: .purple
        case .pink: .pink
        case .teal: .teal
        case .indigo: .indigo
        case .graphite: .gray
        }
    }

    static let palette: [FfiAccountColor] = [.blue, .green, .orange, .purple, .pink, .teal, .indigo, .graphite]

    /// The badge on the avatar of a non personal account: a briefcase, a building.
    static func badge(_ profile: AccountProfile) -> String? {
        switch profile.kind {
        case .personal: nil
        case .business: "briefcase.fill"
        case .managed: "building.2.fill"
        }
    }

    /// The color's name, for VoiceOver.
    static func colorName(_ color: FfiAccountColor) -> LocalizedStringKey {
        switch color {
        case .blue: "accounts.color.blue"
        case .green: "accounts.color.green"
        case .orange: "accounts.color.orange"
        case .purple: "accounts.color.purple"
        case .pink: "accounts.color.pink"
        case .teal: "accounts.color.teal"
        case .indigo: "accounts.color.indigo"
        case .graphite: "accounts.color.graphite"
        }
    }

    /// The kind as a short label.
    static func kindName(_ kind: FfiAccountKind) -> String {
        switch kind {
        case .personal: String(localized: "accounts.kind.personal")
        case .business: String(localized: "accounts.kind.business")
        case .managed: String(localized: "accounts.kind.managed")
        }
    }
}


/// Password-only join of the accounts whose Secret Key copy is in iCloud Keychain (spec 2026-12-05,
/// OP-43): the first one in the onboarding, the others one after the other, each in its slot.
extension AppModel {
    private static var foundLog: Logger { Logger(subsystem: "me.somalabs.onepass", category: "found-accounts") }

    /// The accounts this device already holds, by account id.
    var accountIDsOnDevice: Set<String> {
        var ids = Set(accounts.profiles.compactMap(\.accountID))
        if let primary = settings.accountID { ids.insert(primary) }
        return ids
    }

    /// The slot kind an account found in iCloud Keychain opens in. Nil: an organisation label that
    /// names no server or org (not joinable here).
    static func slotKind(for entry: SyncedSecretKeyEntry) -> FfiAccountKind? {
        guard entry.label.kind == .org else { return .personal }
        guard let server = entry.label.server, URL(string: server) != nil, let orgID = entry.label.orgID,
            SyncedSecretKeyEntry.isAccountID(orgID)
        else { return nil }
        return .managed(serverUrl: server, orgId: orgID)
    }

    /// Opens a new slot for `entry` and its onboarding on the password step (the Emergency Kit sign
    /// in of "Ajouter un compte", the key coming from iCloud Keychain instead).
    func beginFoundAccountJoin(_ entry: SyncedSecretKeyEntry) throws(AccountsError) {
        guard let kind = Self.slotKind(for: entry) else { throw .directory(.notFound) }
        // A personal account while the primary slot is still empty (an organisation account opened
        // first): the primary slot takes it.
        if case .personal = kind, primarySession.state == .noAccount,
            primarySession.environment.settings.accountID == nil
        {
            switchAccount(to: AccountDirectoryStore.primarySlot)
            foundAccountToJoin = entry
            onboardingInProgress = true
            return
        }
        let name = entry.label.kind == .org ? entry.label.orgName : entry.label.owner
        try beginAddingAccount(
            kind: kind, label: name ?? "", color: AccountProfile.defaultColor(for: kind), signIn: true)
        // The iCloud zone of a personal account (ruling P8): named by its id, never guessed.
        signInAccountID = entry.accountID
        foundAccountToJoin = entry
    }

    /// After an onboarding ended: the account picked on "C'est prêt" opens next, if still not here.
    func joinQueuedFoundAccount() {
        guard let entry = queuedFoundAccount else { return }
        queuedFoundAccount = nil
        otherFoundAccounts.removeAll { $0.accountID == entry.accountID }
        guard !accountIDsOnDevice.contains(entry.accountID) else { return }
        do {
            try beginFoundAccountJoin(entry)
        } catch {
            showToast(error.message, kind: .error)
        }
    }

    /// An organisation account found in iCloud Keychain, in the managed slot shown: its mailbox on
    /// the org server is found by the Secret Key's locator and fetched with the recovery credential,
    /// then `password` unlocks it and this device gets its own credential (spec D.4, the Emergency
    /// Kit restore with the key from iCloud Keychain). `FoundAccountJoinError` when the server does
    /// not know the account or cannot be reached.
    func restoreFoundManagedAccount(_ entry: SyncedSecretKeyEntry, password: SecretBytes) async throws {
        let slot = accounts.activeSlot
        guard let vault = accounts.session(for: slot), case .managed(let serverURL, _)? = accounts.profile(slot)?.kind,
            let server = URL(string: serverURL)
        else { throw VaultError.notFound }
        let databaseURL = vault.environment.databaseURL
        let keychain = vault.environment.keychain
        guard let store = try? openSyncStore(dbPath: databaseURL.path) else { throw OnePassError.Store }
        let key = try vault.iCloudKeychainSecretKey(accountID: entry.accountID)
        defer { key.wipe() }
        // The org server only: the account never lives on the Cleon server nor in iCloud.
        let restore = MailboxRestore(
            provisioning: FfiMailboxProvisioning(databasePath: databaseURL.path),
            credentials: MailboxCredentialStore(keychain: keychain), hosted: nil)
        switch await restore.locate(secretKey: key, kitServer: server, iCloudHasAccount: { false }) {
        case .mailbox(let home):
            _ = try await vault.restoreMailbox(restore, home: home, secretKey: key, store: store) {
                try await vault.restore(secretKeyBytes: key, password: password)
            }
            attachManagedMailbox(home: home, databaseURL: databaseURL, keychain: keychain, slot: slot)
        case .offline:
            throw FoundAccountJoinError.offline
        case .notFound, .iCloud:
            Self.foundLog.error("found organisation account not on its server")
            throw FoundAccountJoinError.notFound
        }
    }
}

/// Why an account found in iCloud Keychain could not be fetched (said with "Réessayer").
enum FoundAccountJoinError: Error, Equatable {
    case notFound, offline

    var message: String {
        switch self {
        case .notFound: String(localized: "onboarding.restore.notFound")
        case .offline: String(localized: "onboarding.restore.offline")
        }
    }
}
