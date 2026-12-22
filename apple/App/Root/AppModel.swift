import DesignKit
import Foundation
import GlanceKit
import ImageIO
import LocalAuthentication
import Observation
import Security
import SwiftUI
import VaultKit
import os

/// An item of a vault, for navigation (the full item is loaded by the detail view only).
struct ItemRef: Hashable, Sendable {
    var vaultID: String
    var itemID: String
}

/// Owns the vault session, the sync coordinator, the site icon loader and the navigation state.
/// One per process: every window of the app shares it (spec 6.3).
@MainActor
@Observable
final class AppModel {
    /// Every account of the device and their sessions (multi-account spec 6).
    let accounts: AccountSessions
    /// The session of the account shown. Process-wide services (widgets, watch, agents, phone
    /// approvals) stay on the primary account (ruling P7); the browser bridge serves every unlocked
    /// account, under the primary account's lock (ruling C).
    var session: VaultSession { accounts.active }
    /// Bumped when the app comes to the front and after an unlock: item icon tasks follow it, so a
    /// view that stayed on screen through a purge (`purgeChosenIcons`) loads its chosen icon again.
    /// Never bumped by the purge itself: a load in the background would undo it.
    private(set) var iconEpoch = 0
    /// The primary account's session.
    var primarySession: VaultSession { accounts.primary }
    @ObservationIgnored let accountLink: AccountModelLink
    /// The account being added (its onboarding is on screen), nil otherwise.
    var addingAccount: AddingAccount? {
        didSet { if addingAccount == nil { signInAccountID = nil; signInNeedsAccountID = false } }
    }
    /// The managed account being made in the onboarding (its slot, create or join), nil otherwise.
    var managedOnboarding: ManagedOnboarding?
    /// "Join an organisation" or "Create an organisation", shown by the root (`presentOrgSheet`).
    var orgSheet: OrgSheet?
    /// The organisation being created, until its publish (it holds the org id and secrets).
    @ObservationIgnored var orgDraft: OrgDraft?
    /// The org session of each managed slot, made on first use (`orgSession(for:)`).
    @ObservationIgnored var orgSessions: [String: OrgSession] = [:]
    /// The org client of each managed slot, under its org session.
    @ObservationIgnored var orgBackends: [String: any OrgBackend] = [:]
    /// The billing standing of each managed organisation, by org mailbox id (`refreshOrgBilling`).
    /// Observed: the entitlement recomputes when one changes.
    var orgBilling: [String: OrgBillingStanding] = [:]
    /// Bumped when a grace period ends (`scheduleGraceRecompute`): observed, so the entitlement
    /// recomputes on a long-running app although no standing changed.
    var orgBillingEpoch = 0
    /// Sleeps until the earliest grace end of `orgBilling`, then bumps `orgBillingEpoch`.
    @ObservationIgnored var orgBillingGraceTimer: Task<Void, Never>?
    /// Managed slots whose org session a background load is reading (`loadOtherOrgSessions`).
    @ObservationIgnored var orgLoading: Set<String> = []
    #if DEBUG
    /// Screenshots (`-OnePassDemoOrg`): a fake organisation the Organisation page shows for the
    /// personal demo account (`shownOrgSession`). Never set outside the demo.
    var demoOrgSession: OrgSession?
    #endif
    /// Signing in to an added account: the account id of its Emergency Kit (scanned from a version 2
    /// QR code, or typed from the printed kit), which names its iCloud zone (ruling P8).
    var signInAccountID: String?
    /// Several accounts of this iCloud are missing from this device: the restore step asks the id.
    var signInNeedsAccountID = false
    /// The sync listeners of the added accounts, by slot.
    @ObservationIgnored var accountTasks: [String: [Task<Void, Never>]] = [:]
    /// The iCloud coordinator, for an account that syncs with iCloud (nil on the mailbox).
    @ObservationIgnored let coordinator: SyncCoordinator?
    /// The mailbox coordinator, for an account on a Cleon server (cross-platform spec D.3).
    @ObservationIgnored private(set) var mailbox: MailboxSyncCoordinator?
    /// The primary account's zone transport (shared vaults, contacts, family), handed to its sync
    /// coordinators; nil without a sync store, with demo data, in UI tests, or without a hosted
    /// server in this build.
    @ObservationIgnored let zones: AccountZones?
    /// What the session's sync goes through: the current coordinator of either kind.
    @ObservationIgnored let router: SyncRouter?
    /// "Serveur Cleon", the host of a self-host, or "iCloud" (Réglages > Sync).
    private(set) var syncBackendName: String
    /// The sync store and its database, for the mailbox setup.
    @ObservationIgnored private let syncStore: SyncStoreHandle?
    @ObservationIgnored private let syncDatabaseURL: URL?
    /// The choice a new account's setup resumes with (`SyncBackendState.pendingSetup`).
    @ObservationIgnored private var pendingSetupChoice: SyncChoice?
    /// Widget snapshot (and, from Task 8, the watch payload) while unlocked.
    @ObservationIgnored let companion: CompanionCoordinator
    @ObservationIgnored let iconLoader: ItemIconResolver
    /// The SSH agent and the MCP server the Mac app serves (milestone 7), and their questions.
    let developer = DeveloperHosts()
    #if os(macOS)
    /// The browser extensions' bridge (Safari, Chrome, Firefox): signed builds with their App Group
    /// container only; never with demo data or a UI test store.
    let browserBridge: BrowserBridge?
    @ObservationIgnored private var approvalPanel: ApprovalPanelController?
    /// The iPhone that approves the agents' requests and unlocks for them (agent-ready spec 5 to 7),
    /// with the remote unlock coordinator (CloudKit builds only).
    let phoneApprovals: PhoneApprovals
    /// Réglages > Développeur > Agents: the paired programs as identities (agent identity spec 5).
    let developerAgents: DeveloperAgents
    /// "Installer dans un agent": the bundled relay's `install` (spec 8).
    let agentInstaller: AgentInstaller
    #endif
    @ObservationIgnored private let remote: (any RemoteRecordStore)?
    #if os(iOS)
    /// The requests of the Mac's agents this iPhone answers (agent-ready spec 5 to 7). Its transport
    /// exists in the CloudKit build only; the Agents page says so otherwise.
    let phoneAgents: PhoneAgents?
    #endif

    /// Built with `ONEPASS_CLOUDKIT` (signed Release-CloudKit configuration, ruling R8).
    let cloudKitEnabled: Bool
    private(set) var syncStatus: SyncStatus = .disabled {
        didSet { syncNotice.update(syncStatus) }
    }
    /// How loud the iPhone's offline and failed-sync notices are (a card once per session, then a
    /// quiet line). Kept for the life of the process.
    let syncNotice = SyncNoticeCenter()
    /// Remote deletions the store refused (core log, 100 at most), for Réglages > Sync.
    private(set) var ignoredDeletionCount = 0
    /// Where the onboarding starts after "Restaurer avec mon Emergency Kit" (read once by the
    /// onboarding model).
    var onboardingStart: OnboardingPath?
    /// An account found in iCloud Keychain that opens in its own slot (an organisation account, or
    /// a personal account in its own iCloud zone): the onboarding of that slot asks its password at
    /// once (read once by the onboarding model, password-only join).
    var foundAccountToJoin: SyncedSecretKeyEntry?
    /// The other accounts found in iCloud Keychain, offered one after the other once the first one
    /// is open (each skippable). `queuedFoundAccount`: the one picked on "C'est prêt", joined once
    /// that onboarding has ended.
    var otherFoundAccounts: [SyncedSecretKeyEntry] = []
    var queuedFoundAccount: SyncedSecretKeyEntry?

    /// The onboarding stays on screen until "Ouvrir Cleon", even though the account creation
    /// already unlocked the session.
    var onboardingInProgress = false
    #if DEBUG
    /// Demo data (`-OnePassDemoData`): its account is being made and filled. The root shows a
    /// plain progress screen meanwhile, never the onboarding (the creation takes seconds with the
    /// real Argon2id, minutes on a busy Mac).
    var demoPreparing = false
    #endif
    /// A guest session lent by another device (spec 2b 5.4): its own root, nothing on disk.
    var publicSession: PublicSession?

    // Navigation (filled by the browse screens).
    var selection: ItemFilter = .all {
        // Another filter ends a Watchtower list ("Voir les éléments").
        didSet { if selection != oldValue { watchtowerFilter = nil } }
    }
    /// "Voir les éléments" of a Watchtower card: the list shows only these items (within
    /// `selection`, set to `.all`). Cleared by any other filter, a reveal or a lock.
    var watchtowerFilter: WatchtowerListFilter?
    /// Watchtower report, computed off the main actor and kept until the data changes. Its site
    /// checks read the site pack shipped in the app, or a newer signed one (docs/site-pack.md).
    let watchtower = WatchtowerModel(sitePack: .live())
    /// Watch-only crypto balances of this account (spec 2026-11-02-crypto-watch). Emptied on lock.
    let cryptoWatch = CryptoWatch()
    /// "Are you travelling?" (spec 2026-11-02): learned places and the suggestion card.
    let travel = TravelDetection()
    /// Expiry and rotation reminders of API keys (OP-26).
    let secretRotationReminders: any SecretRotationReminderCenter = SystemSecretRotationReminderCenter()
    @ObservationIgnored private var secretRotationRunning = false
    /// "Wi-Fi automatique" (spec 2026-11-04-wifi-auto): the vault's networks on the device, and on
    /// the Mac the networks it joins in the vault.
    let wifi = WifiAutoController()
    /// The papers' expiry reminders (spec 2026-12-04 documents-ready): local notifications of the
    /// primary account's papers, rescheduled after each unlock and change.
    let documents = DocumentReminderScheduler()
    /// The paper shown full screen ("Présenter"), closed by the lock.
    var presentedDocument: ItemRef?
    /// The Travel Mode sheet, opened by the suggestion card ("Oui", "Désactiver").
    var travelSheet: TravelSheetRequest?
    var selectedItem: ItemRef?
    /// The list beside the detail shows its own empty state: the detail stays blank then.
    var listIsEmpty = false
    /// The secrets the selected item holds, by kind only (`readSelectionSecrets`): the copy commands
    /// of the Élément menu are off for one it has not.
    private(set) var selectionSecrets: Set<SelectedSecret> = []
    /// Where the user was at the last lock, restored by the next unlock of the same account.
    @ObservationIgnored var navigationMemory: NavigationMemory?
    /// The lock in progress already kept or dropped the place: its report (`sessionStateChanged`),
    /// which comes once the navigation was emptied, leaves it alone.
    @ObservationIgnored private var placeSettled = false
    /// The search fields of the item list and of Accueil (Mac), as typed. In memory only: they last
    /// as long as their page, or until the unlock that follows a system lock (`PlaceSearch`).
    var listSearch = ""
    var homeSearch = ""
    var editing = false
    /// A new item's editor, shown in place of the detail until saved or cancelled.
    var newItemDraft: ItemDraft?
    /// iPhone: the passport scan flow on screen (camera, NFC read, reveal), for a new passport or
    /// to read the chip of one the vault holds (NFC documents spec 6.1).
    var scanRequest: ScanRequest?
    /// Bumped when a scan saved an item, so its detail reads it again.
    private(set) var scanRevision = 0
    /// "Scanner" in the new item sheet: the scan flow, presented once that sheet has gone
    /// (`newItemSheetDismissed`).
    private var scanAfterSheet: ScanRequest?
    /// "Garder les données de la MRZ": the passport for the editor, opened once the scan flow has
    /// gone (`scanCoverDismissed`).
    private var draftAfterScan: FfiItem?
    /// What the main window shows right of the sidebar: the item list and detail, or a full page
    /// (Watchtower, Développeur). Choosing an item filter in the sidebar goes back to `.items`.
    var page: BrowsePage = .items {
        didSet {
            guard page != oldValue else { return }
            if oldValue == .items { listSearch = "" }
            if oldValue == .home { homeSearch = "" }
        }
    }
    /// Reported by the editor on screen: its draft has unsaved changes.
    var editorDirty = false
    /// An action that would drop a dirty draft, waiting for "Abandonner les modifications ?".
    var pendingDiscard: GuardedAction?
    /// "Enregistrer" in that confirmation: the action runs once the editor's save succeeds
    /// (`editorSaveFinished`), and is dropped if the save fails (the editor shows why).
    private(set) var afterSave: GuardedAction?
    #if os(macOS)
    /// Set once the user chose to quit from the unsaved changes confirmation: the next
    /// `applicationShouldTerminate` lets the app go.
    private(set) var quitConfirmed = false
    /// `applicationShouldTerminate` answered `.terminateLater`: AppKit waits for
    /// `reply(toApplicationShouldTerminate:)`, sent once the user chose (`answerQuit`).
    private var quitReplyPending = false
    #endif
    /// iPhone and iPad: the settings sheet (the Mac has its own `Settings` window).
    var showSettings = false
    /// iPhone: how many account panels are open (each tab has its own account button); the tabs dim
    /// behind an open one so its glass stays readable.
    var accountPanelsOpen = 0
    /// The settings page to show next time the settings open (Développeur page cards).
    var settingsPageRequest: SettingsPage?
    /// The section of that page to scroll to (Profil > Mode d'appareil), taken by the page.
    var settingsFocusRequest: String?
    /// Bumped on every settings change made through `updateSettings`, so views that show a setting
    /// (stored in `UserDefaults`, not observable) redraw.
    private(set) var settingsRevision = 0
    /// ⌘N: the type picker of a new item.
    var showNewItemPicker = false
    /// ⌘⇧I (Fichier > Importer…): the import sheet.
    var showImport = false
    /// Account panel > Ajouter un compte: the sheet of a new account (multi-account spec 7).
    var showAddAccount = false
    /// Account panel > Rechercher dans tous les comptes (when the user chose the unified view).
    var showAllAccountsSearch = false
    /// Mac account menu > Configurer un appareil…: the invite the new device scans.
    var showDeviceSetup = false
    #if DEBUG
    /// `-OnePassDebugImport <path>`: the file the import sheet reads once it opens.
    var debugImportURL: URL?
    #endif
    /// Fichier > Restaurer une sauvegarde… (and Réglages > Général).
    var showRestore = false
    /// Fichier > Configurer un appareil… (Mac): the window that shows the pairing code.
    var showHostDevice = false
    // Menu commands handled by the views on screen (bumped, observed with `onChange`).
    var editRequest = 0
    /// iPhone Profil: the item whose detail, once pushed and loaded, opens straight in its editor.
    var editOnOpen: ItemRef?
    var saveRequest = 0
    var searchFocusRequest = 0 {
        // ⌘F searches the items: a full page gives way to the list, except Home (Mac), which has
        // its own search field.
        didSet { if page != .home { page = .items } }
    }
    /// Bumped after each remote change set is applied: an open item detail reloads (or warns its
    /// editor) on it.
    var remoteRevision = 0
    /// Short confirmation shown at the bottom of the browse screens ("Déplacé vers Supprimés récemment").
    private(set) var toast: Toast?
    /// RX look: the buttons of the toasts handed to the DesignBridgeKit host, by toast id. The host
    /// only gets a lookup into this table, so a lock drops every handler at once, with any value an
    /// Undo captured (a removed password field, an OTP seed).
    @ObservationIgnored private var toastActions: [UUID: ToastAction] = [:]
    @ObservationIgnored private var toastActionOrder: [UUID] = []
    /// RX look: the last toast handed to the host, so a bridge that appears again never sends it twice.
    @ObservationIgnored private var forwardedToastID: UUID?
    /// Cleon is the system AutoFill provider; nil until the first read. Read again on every return
    /// to the foreground and after an activation request.
    private(set) var autofillEnabled: Bool?

    // Routes from outside the app (widgets, Controls, App Intents).
    /// A route that arrived while locked: runs right after the next unlock.
    private(set) var pendingRoute: AppRoute?
    /// The standalone password generator ("Générer un mot de passe" Control).
    var showGenerator = false
    /// "Copier le code à usage unique" without biometrics: the item whose code waits for the
    /// master password.
    var totpPasswordRequest: ItemRef?
    /// The master password sheet of `totpPasswordRequest` actually appeared.
    @ObservationIgnored var totpPromptShown = false
    /// The accounts of a verification code link, shown by the "Ajouter un code" sheet.
    var otpLinkRequest: OtpLinkRequest?
    /// The camera reading a verification code QR code (iPhone account menu).
    var showOtpScanner = false
    /// The waiting route was queued while locked, so the coming unlock is made for it (ruling W13).
    @ObservationIgnored private var pendingRouteFresh = false
    /// When the waiting route was queued (an abandoned copy request or code link expires).
    @ObservationIgnored private var pendingRouteAt = Date.distantPast
    /// Drops a waiting code link once expired, so its secret does not stay in memory while locked.
    @ObservationIgnored private var pendingRouteExpiry: Task<Void, Never>?
    /// When the session last became unlocked (lock requests from a Control older than this are spent).
    @ObservationIgnored private(set) var lastUnlockAt: Date?
    /// What the browse screens should bring forward (iPhone: the tab to select). Cleared by the
    /// screen that handled it.
    var browseReveal: BrowseReveal?

    enum BrowseReveal: Equatable {
        case item(ItemRef)
        case search
    }

    /// "Verrouiller Cleon" Control: shared with the widget extension through the App Group.
    @ObservationIgnored private let lockSignal = LockSignal(
        defaults: UserDefaults(suiteName: AppGroup.identifier) ?? .standard)
    @ObservationIgnored private var lockObservation: LockSignalObservation?
    /// Requests older than this process are spent: an app that was not running held no key.
    @ObservationIgnored private let launchedAt = Date.now
    /// The newest request seen while not unlocked (spent: there was nothing to lock).
    @ObservationIgnored private var spentLockRequest: Date?

    /// The StoreKit client of Cléon Pro and Famille (started in `start()`).
    let store = CleonStore()
    /// Soma One bought in another Soma Labs app (inert until `SomaOne.serverLive`).
    let somaOneAccount = SomaOneAccount()
    /// The paywall sheet, attached once at the root (`ProGate.swift`). Nil while closed.
    var paywall: PaywallRequest?
    /// The temporary share links this device made (OP-40), made on first use (`linkShares()`).
    var linkShareCenter: LinkShareCenter?
    /// Views that can present the paywall, oldest first: only the last one does (`PaywallHost`).
    var paywallHosts: [UUID] = []
    /// Switches off what a dropped plan no longer includes (`DowngradeController`).
    @ObservationIgnored lazy var downgrade = DowngradeController(model: self)

    @ObservationIgnored private var tasks: [Task<Void, Never>] = []
    @ObservationIgnored private var started = false
    /// At most one automatic biometric attempt per lock presentation, whatever the number of
    /// windows, and the privacy shield kept down while that prompt is over the lock screen
    /// (`BiometricAutoPrompt`). iPhone, iPad, Vision Pro: scene phases never make a try due (the
    /// prompt itself makes the scene inactive); only a launch or a real lock does. Mac: Touch ID
    /// first, before the password column, and over the browser for a browser's request.
    private(set) var biometricAutoPrompt = BiometricAutoPrompt(
        activationBeginsPresentation: Platform.isMac, biometricsFirst: Platform.isMac)
    /// Mac: the screen is asleep, locked or with another user. No biometric prompt is raised then:
    /// one raised as the Mac went to sleep was never shown and never answered, and held the lock
    /// screen on its Touch ID state with no password field. Always false elsewhere.
    private(set) var screenAway = false
    /// Mac: the screen is locked. The vault may stay open behind it for a few minutes
    /// (`ScreenLockDelay`), and meanwhile the app is as good as locked for everyone: no window shows
    /// its content, no server answers, no route runs. Always false elsewhere.
    private(set) var screenLocked = false
    #if os(macOS)
    @ObservationIgnored let screenLockGrace = ScreenLockGrace()
    #endif
    /// "Utiliser Touch ID pour déverrouiller ?" after a password unlock (once per account and device).
    /// Replacing or dropping it wipes the password it holds.
    var biometricOffer: BiometricOffer? {
        didSet { if oldValue?.id != biometricOffer?.id { oldValue?.password.wipe() } }
    }

    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "app")

    init() {
        // Resolved once per launch (the probe touches the disk): the same value serves the reset,
        // the migration, the sync store and the session.
        let resolved = SharedContainer.resolve()
        #if DEBUG
        let wasReset = DebugReset.applyIfRequested()
        // The AutoFill extension opens the isolated store while the last launch was isolated.
        if TestIsolation.isActive {
            UITestIsolation.markActive(container: resolved)
        } else {
            UITestIsolation.clearMarker(container: resolved)
        }
        #endif
        Self.sweepEmergencyKits()
        #if DEBUG
        let demo = DemoData.requested ? DemoData.environment() : nil
        let isolated = TestIsolation.isActive
        #else
        let demo: VaultEnvironment? = nil
        let isolated = false
        #endif
        var coordinator: SyncCoordinator?
        var mailbox: MailboxSyncCoordinator?
        var router: SyncRouter?
        var syncBackendName = "iCloud"
        var syncStore: SyncStoreHandle?
        var syncDatabaseURL: URL?
        var pendingSetupChoice: SyncChoice?
        var zones: AccountZones?
        var storeSplit = false
        #if ONEPASS_CLOUDKIT
        let remote: (any RemoteRecordStore)? = demo == nil
            ? CloudKitRemote(containerIdentifier: Self.cloudKitContainer) : nil
        cloudKitEnabled = demo == nil
        #else
        let remote: (any RemoteRecordStore)? = nil
        cloudKitEnabled = false
        #endif
        var environment: VaultEnvironment
        if let demo {
            // Demonstration store (Debug): temporary database, no sync.
            environment = demo
        } else {
            // Before anything opens the store: the extension and the app share the moved database.
            // UI tests (Debug, `TestIsolation`) never move nor open the user's store.
            #if DEBUG
            let migrated = isolated ? resolved : Self.migrateToSharedContainer(resolved)
            #else
            let migrated = Self.migrateToSharedContainer(resolved)
            #endif
            if let container = migrated {
                #if DEBUG
                let databaseURL = isolated ? TestIsolation.databaseURL : container.databaseURL
                #else
                let databaseURL = container.databaseURL
                #endif
                var store: SyncStoreHandle?
                do {
                    store = try openSyncStore(dbPath: databaseURL.path)
                } catch {
                    Self.log.error("sync store not opened, sync disabled")
                }
                #if DEBUG
                if isolated {
                    // UI tests: their own store, settings and keychain service (never the user's), and
                    // nothing published to the system identity store.
                    var isolatedEnvironment = VaultEnvironment.live(
                        sync: coordinator ?? NoSync(), container: container, databaseURL: databaseURL,
                        settings: VaultSettings(defaults: TestIsolation.defaults),
                        keychainService: TestIsolation.keychainService)
                    isolatedEnvironment.identityStore = NoIdentityStore()
                    environment = isolatedEnvironment
                } else {
                    environment = VaultEnvironment.live(sync: coordinator ?? NoSync(), container: container)
                }
                #else
                // `live` uses the same container as the sync store.
                environment = VaultEnvironment.live(sync: coordinator ?? NoSync(), container: container)
                #endif
                if let store {
                    // UI tests never reach the hosted server.
                    zones = isolated ? nil : AccountZones.make(store: store, keychain: environment.keychain)
                    let backend: SyncBackendState
                    do {
                        backend = try SyncBackendState.readNow(store: store)
                    } catch {
                        Self.log.error("sync backend unreadable, sync disabled")
                        backend = .pendingSetup(.default)
                    }
                    syncBackendName = backend.displayName(hosted: MailboxEndpoints.hosted())
                    switch backend {
                    case .iCloud:
                        let iCloud = SyncCoordinator(store: store, remote: isolated ? nil : remote, zones: zones?.sync)
                        coordinator = iCloud
                        router = SyncRouter(current: iCloud)
                    case .mailbox(let home):
                        mailbox = Self.openMailbox(
                            home: home, databaseURL: databaseURL, keychain: environment.keychain,
                            serverName: syncBackendName, zones: zones)
                        router = mailbox.map { SyncRouter(current: $0) }
                    case .pendingSetup(let choice):
                        // Nothing leaves the device until the setup, resumed by `start`, is done.
                        pendingSetupChoice = choice
                        router = SyncRouter(current: PendingSync())
                    }
                    syncStore = store
                    syncDatabaseURL = databaseURL
                    environment.sync = router ?? NoSync()
                }
            } else {
                // Split store: nothing is opened (no sync store), the session is refused below.
                storeSplit = true
                environment = VaultEnvironment.live(sync: NoSync(), container: resolved)
            }
        }
        self.coordinator = coordinator
        self.mailbox = mailbox
        self.router = router
        self.syncBackendName = syncBackendName
        self.syncStore = syncStore
        self.syncDatabaseURL = syncDatabaseURL
        self.pendingSetupChoice = pendingSetupChoice
        self.zones = zones
        self.remote = remote
        let session = VaultSession(environment: environment)
        if storeSplit { session.refuseStore(.other(Self.storeSplitMessage)) }
        let accountLink = AccountModelLink()
        self.accountLink = accountLink
        let directory = AccountDirectoryStore(folder: environment.databaseURL.deletingLastPathComponent())
        accounts = AccountSessions(
            store: directory,
            primary: session, defaults: environment.settings.baseDefaults,
            makeEnvironment: Self.accountEnvironment(
                primary: environment, remote: storeSplit ? nil : remote,
                containerIdentifier: Self.cloudKitContainer, link: accountLink, store: directory))
        #if os(iOS)
        #if ONEPASS_CLOUDKIT
        let remoteChannel: (any RemoteChannel)? = demo == nil && !isolated ? CloudKitRemoteChannel(containerIdentifier: Self.cloudKitContainer) : nil
        #else
        let remoteChannel: (any RemoteChannel)? = nil
        #endif
        phoneAgents = storeSplit ? nil : PhoneAgents(
            vault: session, channel: remoteChannel, sharedDefaults: UserDefaults(suiteName: AppGroup.identifier))
        #endif
        #if os(macOS)
        browserBridge =
            demo == nil && !isolated && !storeSplit && resolved.isShared
            ? BrowserBridge(session: session, accounts: accounts, container: resolved) : nil
        #if ONEPASS_CLOUDKIT
        let macChannel: (any RemoteChannel)? = demo == nil && !isolated && !storeSplit ? CloudKitRemoteChannel(containerIdentifier: Self.cloudKitContainer) : nil
        #else
        let macChannel: (any RemoteChannel)? = nil
        #endif
        let hosts = developer
        let vault = session
        let unlockCoordinator = macChannel.map { RemoteUnlockCoordinator(vault: vault, hosts: hosts, channel: $0) }
        phoneApprovals = PhoneApprovals(vault: vault, hosts: hosts, coordinator: unlockCoordinator)
        developerAgents = DeveloperAgents(vault: vault, hosts: hosts, coordinator: unlockCoordinator)
        #if DEBUG
        // Demo data and UI tests never run the real relay against the real home.
        agentInstaller = demo != nil || isolated
            ? AgentInstaller(paths: developer.paths, home: URL(fileURLWithPath: "/Users/camille"), runner: DemoHelperRunner())
            : AgentInstaller(paths: developer.paths)
        #else
        agentInstaller = AgentInstaller(paths: developer.paths)
        #endif
        #endif
        // Demo data never reaches the widgets.
        companion = CompanionCoordinator(
            session: session, glanceStore: demo == nil && !isolated ? GlanceStore.shared() : nil,
            phone: demo == nil && !isolated ? CompanionCoordinator.makePhone(session: session) : nil)
        #if DEBUG
        // A wiped account must not leave its identities in the system store.
        if wasReset { session.clearAutofillIdentities() }
        #endif

        let settings = environment.settings
        // Item icons: the chosen icon read from the account shown, the icon pack shipped in the
        // app, else the site's own icon (ItemIconResolver).
        let accounts = self.accounts
        let icons = ItemIconResolver.live(settings: settings, custom: .vault { accounts.active })
        iconLoader = icons
        Task(priority: .utility) { await icons.maintainPack() }
        // The site pack: a newer signed one at most once a week (never while its key is empty).
        let sitePack = watchtower.sitePack
        Task(priority: .utility) { await sitePack.refreshIfDue() }
        onboardingInProgress = session.state == .noAccount
        #if DEBUG
        demoPreparing = demo != nil && session.state == .noAccount
        #endif
        accounts.serverAvailable = { OrgServers.isUsable($0) }
        accountLink.model = self
    }

    /// Read through the session's `profileRevision`: a view showing the name or photo redraws when
    /// the synced profile changes.
    var settings: VaultSettings {
        _ = session.profileRevision
        return session.environment.settings
    }

    /// The CloudKit container of this build: the `OnePassCloudKitContainer` Info.plist key
    /// (`ONEPASS_CLOUDKIT_CONTAINER`, `iCloud.me.somalabs.onepass` by default; a fork or a personal
    /// team signs with its own).
    nonisolated static var cloudKitContainer: String {
        let value = (Bundle.main.object(forInfoDictionaryKey: "OnePassCloudKitContainer") as? String)?
            .trimmingCharacters(in: .whitespaces) ?? ""
        return value.isEmpty || value.contains("$(") ? "iCloud.me.somalabs.onepass" : value
    }

    /// The milestone 2 store location (`Application Support/OnePass/vault.sqlite` of the app's own
    /// container) and settings (`UserDefaults.standard`).
    nonisolated static var legacyContainer: SharedContainer {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return SharedContainer(root: support, isShared: false, defaultsSuite: nil)
    }

    /// Moves the milestone 2 store and settings into the shared container (ruling A3). If the move
    /// fails, the migration has put back every file it moved (database, `-wal` and `-shm` together),
    /// and this launch keeps the legacy store and settings: the vault stays usable in the app. The
    /// AutoFill extension finds no shared store and never creates one (it shows "open Cleon"), so a
    /// later launch completes the move; an empty shared store left by an older extension is set aside.
    /// Nil when the files could not be put back either (store split between the two folders): no store
    /// is opened this launch, the session shows "Données refusées".
    private static func migrateToSharedContainer(_ container: SharedContainer) -> SharedContainer? {
        guard container.isShared else { return container }
        let legacy = legacyContainer
        do {
            try SharedContainerMigration.run(
                from: legacy.databaseURL, legacyDefaults: .standard, to: container)
            return container
        } catch SharedContainerMigrationError.rollbackFailed {
            // The legacy database lost its sidecars and the shared folder has no database: opening
            // either one would lose writes or invite a new account. Nothing is opened this launch.
            log.fault("shared container migration failed and could not be undone, no store opened")
            return nil
        } catch {
            log.error("shared container migration failed, legacy store kept for this launch")
            return legacy
        }
    }

    /// Shown on "Données refusées" when the store is split between the two folders.
    static var storeSplitMessage: String { String(localized:
        "Le déplacement du stockage vers le dossier partagé avec l'extension AutoFill a échoué et n'a pas pu être annulé. Aucune donnée n'est ouverte pour éviter toute perte. Quitte puis relance Cleon : le déplacement reprend au lancement suivant.") }

    /// Starts listening to the sync layer and runs a first round. Called once by the root view.
    func start() {
        guard !started else { return }
        started = true
        IntentBridge.model = self
        #if DEBUG
        if DemoData.requested {
            seedDemoData()
        } else {
            seedAccountIfRequested()
            openDebugItemIfRequested()
        }
        // Captures (`-OnePassDemoPage watchtower|developer|crypto|duplicates|profile`): opens that page at launch.
        switch UserDefaults.standard.string(forKey: "OnePassDemoPage") {
        case "watchtower": page = .watchtower
        case "developer": page = .developer
        case "crypto": page = .crypto
        case "duplicates": page = .duplicates
        case "profile": page = .profile
        // Travel screenshots: Réglages > Travel Mode in its sheet.
        case "travel": travelSheet = .exit
        case "travelEnter": travelSheet = .enter
        default: break
        }
        #endif
        #if os(iOS)
        // A "Verrouiller Cleon" Control while the app runs: the Darwin notification locks now.
        lockObservation = LockSignal.observe { [weak self] in
            Task { @MainActor in self?.lockIfRequested() }
        }
        trackUnlocks()
        lockIfRequested()
        #endif
        companion.start()
        startGlanceExtras()
        #if os(iOS)
        // Nothing stays after a quit: the records that expired meanwhile are erased (spec 5.2).
        if let phoneAgents { tasks.append(Task { await phoneAgents.purgeExpired() }) }
        #endif
        #if os(macOS)
        // Before any device refresh, forget or gate use: reads the enrollment, erases the expired
        // records of a quit or a sleep, and holds the MCP socket of a locked, enrolled Mac.
        let phoneApprovals = self.phoneApprovals
        tasks.append(Task { await phoneApprovals.start() })
        if let browserBridge {
            // "Déverrouiller dans Cleon" from an extension: the app comes forward on its lock screen.
            // Set before the socket listens, so what a waiting browser asks at launch is not lost.
            browserBridge.attentionRequested = { [weak self] attention in
                guard let self else { return }
                switch attention {
                case .unlock: self.showForUnlock(fromBrowser: true)
                // A pairing request shows its sheet and stays; only an unlock goes back to the browser.
                case .pairing: self.showForPairing()
                }
            }
            // The browsers reach every unlocked account (ruling C): a session made later (an account
            // switched to or added) reports its unlocks and locks to the bridge from the start.
            let created = accounts.sessionCreated
            accounts.sessionCreated = { [weak browserBridge] slot, session in
                created?(slot, session)
                browserBridge?.accountsChanged()
            }
            browserBridge.start()
        }
        #endif
        tasks.append(Task { [weak self] in await self?.refreshAutoFillStatus() })
        if somaOneAccount.available {
            store.appAccountToken = { [weak self] in self?.somaOneAccount.appAccountToken }
            store.onVerifiedTransaction = { [weak self] jws in await self?.somaOneAccount.forward(jws: jws) }
            tasks.append(Task { [weak self] in await self?.somaOneAccount.refresh() })
        }
        tasks.append(Task { [weak self] in await self?.store.start() })
        trackEntitlement()
        // A recovery asked by an organizer shows at launch, locked or not (sharing spec 11.5).
        tasks.append(Task { [weak self] in await self?.primarySession.refreshRecoveryAlerts() })
        guard let router else { return }
        let coordinator = coordinator
        tasks.append(Task { [weak self] in
            for await _ in await router.remoteChanges() {
                await self?.primarySession.reload()
                self?.remoteRevision &+= 1
                // Sharing plan 4: rekeys owed, then the sharing state and the recovery alerts.
                _ = try? await self?.primarySession.afterSyncRound()
                await self?.primarySession.refreshRecoveryAlerts()
            }
        })
        tasks.append(Task { [weak self] in
            for await status in await router.statusUpdates() {
                self?.syncStatus = status
                if let coordinator { self?.ignoredDeletionCount = await coordinator.ignoredDeletionCount }
            }
        })
        tasks.append(Task { await router.syncNow() })
        if let mailbox { tasks.append(Task { await mailbox.enterForeground() }) }
    }

    /// New accounts may go to a mailbox (X1b Task 6). Off until the founder opens the hosted
    /// server: the build setting ONEPASS_MAILBOX_SIGNUP (Info.plist `OnePassMailboxSignup`).
    var mailboxSignupEnabled: Bool {
        (Bundle.main.object(forInfoDictionaryKey: "OnePassMailboxSignup") as? String) == "YES"
            && syncStore != nil
    }

    /// Before a new account is created with `choice`: a mailbox choice stops the iCloud sync at
    /// once, so the new vault never reaches iCloud.
    func prepareSync(for choice: SyncChoice) async {
        guard choice != .iCloud, let syncStore, let router else { return }
        try? await SyncBackendState.write(.pendingSetup(choice), store: syncStore)
        pendingSetupChoice = choice
        await router.switchTo(PendingSync())
        syncBackendName = SyncBackendState.pendingSetup(choice).displayName(hosted: MailboxEndpoints.hosted())
    }

    /// Where the account of `secretKey` lives (spec D.4): the kit's server, the Cleon server,
    /// then iCloud.
    func locateAccount(secretKey: SecretBytes, kitServer: URL?) async -> RestoreSource {
        let restore = MailboxRestore(
            provisioning: FfiMailboxProvisioning(databasePath: syncDatabaseURL?.path ?? ""),
            credentials: MailboxCredentialStore(keychain: session.environment.keychain))
        let cloudKit = cloudKitEnabled
        return await restore.locate(secretKey: secretKey, kitServer: kitServer) { @MainActor [weak self] in
            guard cloudKit, let self else { return false }
            return (try? await self.remoteHasAccount()) ?? false
        }
    }

    /// Restore an account kept on `home`: the iCloud sync stops first (the vault must not reach
    /// it), the mailbox is fetched, `unlock` runs, then the router switches to this device's client.
    func restoreFromMailbox(
        home: MailboxHome, secretKey: SecretBytes, unlock: @escaping @MainActor () async throws -> Void
    ) async throws {
        guard let syncStore, let syncDatabaseURL, let router else { throw OnePassError.Store }
        await router.switchTo(PendingSync())
        let restore = MailboxRestore(
            provisioning: FfiMailboxProvisioning(databasePath: syncDatabaseURL.path),
            credentials: MailboxCredentialStore(keychain: session.environment.keychain))
        let client = try await session.restoreMailbox(
            restore, home: home, secretKey: secretKey, store: syncStore, unlock: unlock)
        syncBackendName = SyncBackendState.mailbox(home).displayName(hosted: MailboxEndpoints.hosted())
        zones?.useAccountMailbox(home, keychain: session.environment.keychain)
        let coordinator = MailboxSyncCoordinator(sync: client, serverName: syncBackendName, zones: zones?.sync)
        mailbox = coordinator
        await router.switchTo(coordinator)
        await coordinator.enterForeground()
    }

    /// The migration of this iCloud account to a mailbox (spec D.5); nil for an account that is
    /// not on iCloud with a remote.
    func mailboxMigration() -> MailboxMigration? {
        guard let coordinator, let remote, let syncStore, let syncDatabaseURL, let router else { return nil }
        let keychain = session.environment.keychain
        let credentials = MailboxCredentialStore(keychain: keychain)
        let provisioning = FfiMailboxProvisioning(databasePath: syncDatabaseURL.path)
        let parts = MailboxMigration.Parts(
            setup: MailboxSetup(provisioning: provisioning, credentials: credentials, store: syncStore),
            provisioning: provisioning, credentials: credentials, remote: remote, cloudKit: coordinator,
            router: router,
            makeCoordinator: { [zones] sync, home in
                let name = SyncBackendState.mailbox(home).displayName(hosted: MailboxEndpoints.hosted())
                zones?.useAccountMailbox(home, keychain: keychain)
                return MailboxSyncCoordinator(sync: sync, serverName: name, zones: zones?.sync)
            })
        return MailboxMigration(store: syncStore, parts: parts)
    }

    /// "Passer au serveur Cleon": the migration of this account, on its gesture.
    func migrateToMailbox(choice: SyncChoice) async -> MailboxMigration.Outcome {
        guard let migration = mailboxMigration() else { return .failed(String(localized: "settings.sync.migrate.unavailable")) }
        if let blocker = await session.migrationBlocker(migration, status: syncStatus) { return .blocked(blocker) }
        guard let accountID = settings.accountID,
              let key = try? SecretKeyVault(keychain: session.environment.keychain).loadBytes(accountID: accountID)
        else { return .blocked(.locked) }
        let outcome = await session.migrate(migration, choice: choice, secretKey: key)
        if case .done(let home) = outcome {
            syncBackendName = SyncBackendState.mailbox(home).displayName(hosted: MailboxEndpoints.hosted())
            await adoptRouterMailbox()
        }
        return outcome
    }

    /// The mailbox coordinator the router switched to, for the scene phases and the wake.
    /// The system gave an APNs token: an account on a mailbox registers it (once per token,
    /// X1b Task 10), and every account registers it on its zone mailboxes (sharing spec 13.7). An
    /// iCloud account needs nothing more (CloudKit pushes on its own).
    func didRegisterPush(token: Data) {
        guard let syncStore, mailbox != nil || zones != nil else { return }
        let push = PushRegistration(sync: mailbox?.client, store: syncStore, zones: zones?.sync)
        Task { await push.didRegister(token: token) }
    }

    /// A background push (CloudKit or the mailbox's silent wake): one round through the router,
    /// cut at the push budget.
    func silentPush() async -> Bool {
        // Any push of the private database may be another device's wallpaper (OP-33).
        HomeWallpaperSync.shared.sync()
        #if os(macOS)
        // A phone's agent order (revoke, suspend, stop) wakes the Mac too: read it now.
        if let coordinator = phoneApprovals.coordinator {
            Task { await coordinator.checkAgentOrders() }
        }
        #endif
        guard let router, let syncStore, let mailbox else {
            if let coordinator { await coordinator.syncNow() }
            return coordinator != nil
        }
        let push = PushRegistration(sync: mailbox.client, store: syncStore, zones: zones?.sync)
        return await push.didReceiveSilent { await router.syncNow() }
    }

    private func adoptRouterMailbox() async {
        guard let router, let next = await router.coordinator as? MailboxSyncCoordinator else { return }
        mailbox = next
        await next.enterForeground()
    }

    /// At unlock: a migration cut after its claim finishes its upload.
    private func resumeMigration() {
        // A managed account's sync is its own (`resumeManagedAccount`), never the primary state.
        guard activeProfile?.isManaged != true, let migration = mailboxMigration() else { return }
        Task {
            if case .done(let home) = await session.resumeMigration(migration) {
                syncBackendName = SyncBackendState.mailbox(home).displayName(hosted: MailboxEndpoints.hosted())
                await adoptRouterMailbox()
            }
        }
    }

    /// A setup cut off (offline, app quit) resumes at the next unlock, with the Secret Key from
    /// this device's keychain.
    private func resumeMailboxSetup() {
        guard activeProfile?.isManaged != true, pendingSetupChoice != nil, let accountID = settings.accountID
        else { return }
        let vault = SecretKeyVault(keychain: session.environment.keychain)
        guard let key = try? vault.loadBytes(accountID: accountID) else { return }
        Task { await runMailboxSetup(secretKey: key) }
    }

    /// Run (or resume) the mailbox setup of the unlocked account. On success the router switches
    /// to the mailbox coordinator; offline, the account stays on this device and the next launch
    /// or unlock tries again.
    @discardableResult
    func runMailboxSetup(secretKey: SecretBytes) async -> MailboxSetupOutcome? {
        guard let choice = pendingSetupChoice, let syncStore, let syncDatabaseURL, let router else { return nil }
        let setup = MailboxSetup(
            provisioning: FfiMailboxProvisioning(databasePath: syncDatabaseURL.path),
            credentials: MailboxCredentialStore(keychain: session.environment.keychain), store: syncStore)
        guard let outcome = await session.runMailboxSetup(setup, choice: choice, secretKey: secretKey) else {
            return nil
        }
        if case .ready(let home) = outcome {
            pendingSetupChoice = nil
            syncBackendName = SyncBackendState.mailbox(home).displayName(hosted: MailboxEndpoints.hosted())
            if let opened = Self.openMailbox(
                home: home, databaseURL: syncDatabaseURL, keychain: session.environment.keychain,
                serverName: syncBackendName, zones: zones) {
                mailbox = opened
                await router.switchTo(opened)
                await opened.enterForeground()
            }
        }
        return outcome
    }

    /// The mailbox client of an account on a Cleon server, signed by this device's credential.
    /// Without its seed (Keychain restored elsewhere, item deleted) nothing syncs and the log says so.
    /// `zones`: the account's zone transport, set to make its zones under this mailbox and run after
    /// each private round.
    static func openMailbox(
        home: MailboxHome, databaseURL: URL, keychain: any KeychainStore, serverName: String,
        zones: AccountZones? = nil
    ) -> MailboxSyncCoordinator? {
        do {
            guard let seed = try MailboxCredentialStore(keychain: keychain).seed(mailboxID: home.mailboxID) else {
                log.error("mailbox credential missing, sync disabled")
                return nil
            }
            let sync = try seed.withData {
                try MailboxSync.open(
                    dbPath: databaseURL.path, endpoint: home.endpoint, mailboxId: home.mailboxID, credentialSeed: $0)
            }
            zones?.useAccountMailbox(home, keychain: keychain)
            return MailboxSyncCoordinator(
                sync: FfiMailboxSyncAdapter(sync: sync), serverName: serverName, zones: zones?.sync)
        } catch {
            log.error("mailbox client not opened, sync disabled")
            return nil
        }
    }

    /// The app's aggregate scene phase (forwarded from `OnePassApp`), not a single window's.
    func scenePhaseChanged(_ phase: ScenePhase) {
        #if os(macOS)
        // The user comes to the app, or leaves it: from here the fills served to the browsers keep
        // the account on screen open for `BrowserBridge.fillWindow` at most.
        if phase == .active || appWasActive { browserBridge?.userPresent(slot: accounts.activeSlot) }
        appWasActive = phase == .active
        #endif
        switch phase {
        case .active:
            #if os(macOS)
            // The app in front: the screen is there, whatever notification was missed.
            screenCameBack()
            #endif
            iconEpoch &+= 1
            // A subscription that ran out while the app was away.
            Task { await store.refresh() }
            // An organisation that paid or lapsed while the app was away (at most once an hour).
            Task { await refreshOrgBilling() }
            Task { await somaOneAccount.refresh() }
            // The offer switched on or off on the server while the app was away (OP-44).
            CleonOffer.refresh()
            biometricAutoPrompt.scenePhaseChanged(.active)
            accounts.scenePhaseChanged(.active)
            // A lock asked by a Control while the app was in the background or not notified.
            lockIfRequested()
            companion.sessionChanged()
            // An item saved by the AutoFill extension appears even if its store-changed notification
            // was lost (sent while the app was suspended).
            if session.state == .unlocked { Task { await session.reloadAfterExternalChange() } }
            flushKeyUses()
            if let mailbox {
                Task { await mailbox.enterForeground() }
            } else if let router {
                Task { await router.syncNow() }
            }
            // The provider may have been turned on or off in the system settings meanwhile.
            Task { await refreshAutoFillStatus() }
            // At launch and on each return: the newer Accueil wallpaper of the user's devices (OP-33).
            HomeWallpaperSync.shared.sync()
            #if os(macOS)
            // A browser installed or launched for the first time meanwhile gets its manifest.
            if let browserBridge, browserBridge.isRunning { browserBridge.refreshManifests() }
            #endif
            travel.appMovedToBackground(false)
            travel.check(travelling: session.state == .unlocked ? session.isTravelling : nil)
            wifi.appActive(true, model: self)
        case .inactive:
            biometricAutoPrompt.scenePhaseChanged(.inactive)
            accounts.scenePhaseChanged(.inactive)
        case .background:
            biometricAutoPrompt.scenePhaseChanged(.background)
            travel.appMovedToBackground(true)
            wifi.appActive(false, model: self)
            // A guest session never survives the app leaving the screen (ruling A7).
            publicSession?.end()
            dropPendingOtpLink()
            accounts.scenePhaseChanged(.background)
            if let mailbox { Task { await mailbox.enterBackground() } }
            #if os(iOS) || os(visionOS)
            lockWhileBackgroundTimeLasts()
            #endif
        @unknown default:
            break
        }
    }

    #if os(macOS)
    /// The app was in front at the last scene phase.
    @ObservationIgnored private var appWasActive = false
    #endif

    #if os(iOS) || os(visionOS)
    @ObservationIgnored private var backgroundLock: Task<Void, Never>?
    @ObservationIgnored private var backgroundTaskID: UIBackgroundTaskIdentifier = .invalid

    /// iOS suspends the app soon after it leaves the screen, and the in-process auto-lock timer with
    /// it. While the system grants background time, the delay is checked every second, so a short
    /// delay (shared mode, 1 minute) locks without waiting for the return to the foreground. Past
    /// that, a background wake (remote notification) or the return locks first.
    private func lockWhileBackgroundTimeLasts() {
        guard accounts.anyUnlocked, backgroundLock == nil else { return }
        backgroundTaskID = UIApplication.shared.beginBackgroundTask(withName: "Cleon auto-lock") { [weak self] in
            MainActor.assumeIsolated { self?.endBackgroundLock() }
        }
        backgroundLock = Task { [weak self] in
            while let self, !Task.isCancelled, self.accounts.anyUnlocked,
                UIApplication.shared.applicationState == .background
            {
                self.accounts.checkAutoLock()
                try? await Task.sleep(for: .seconds(1))
            }
            self?.endBackgroundLock()
        }
    }

    private func endBackgroundLock() {
        backgroundLock?.cancel()
        backgroundLock = nil
        if backgroundTaskID != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTaskID)
            backgroundTaskID = .invalid
        }
    }
    #endif

    #if DEBUG
    /// Screenshots: `-OnePassDebugSeedAccount YES` (with `-OnePassTestIsolation YES`) creates a fictional account (Camille Durand) when
    /// none exists, then locks, so the lock screen can be captured. Debug builds only.
    private func seedAccountIfRequested() {
        // `TestIsolation` is forced by this flag: never creates an account in the user's store.
        guard UserDefaults.standard.bool(forKey: "OnePassDebugSeedAccount"), TestIsolation.isActive,
            session.state == .noAccount
        else { return }
        Task {
            _ = try? await session.createAccount(
                password: "ruisseau-tapis-orage-comete", displayName: "Camille Durand", mode: .personal)
            onboardingInProgress = false
            // Travel screenshots (`-OnePassDebugTravelItems YES`): one login hidden in Travel Mode,
            // one behind extra protection, and the vault stays open.
            if UserDefaults.standard.bool(forKey: "OnePassDebugTravelItems") {
                await seedTravelItems()
                return
            }
            session.lock()
        }
    }

    private func seedTravelItems() async {
        guard let vault = session.allVaults.first else { return }
        for (title, user, hidden) in [("Banque", "camille@banque.example", true), ("Mail", "camille@mail.example", false)] {
            guard var item = try? session.newItem(type: .login, vaultID: vault.id) else { continue }
            item.title = title
            for s in item.sections.indices {
                for f in item.sections[s].fields.indices where item.sections[s].fields[f].id == "username" {
                    item.sections[s].fields[f].value = .text(value: user)
                }
            }
            item.travelHidden = hidden
            item.travelGuard = !hidden
            _ = try? await session.save(item)
        }
    }
    #endif

    /// The lock screen may try biometric unlock on its own now (nothing is taken).
    var automaticBiometricAttemptDue: Bool {
        #if DEBUG
        // Captures of the demo lock screen: no system biometric sheet over it.
        if UserDefaults.standard.bool(forKey: "OnePassDemoNoAutoBiometrics") { return false }
        #endif
        return biometricAutoPrompt.automaticAttemptDue
    }

    /// True at most once per lock presentation: the lock screen of the first window that asks may
    /// try biometric unlock automatically. Called once the lock screen has been on screen, active,
    /// for `BiometricAutoPrompt.settle`.
    func takeAutomaticBiometricAttempt() -> Bool {
        let due = biometricAutoPrompt.takeAutomaticAttempt()
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "OnePassDemoNoAutoBiometrics") { return false }
        #endif
        return due
    }

    /// Whether the lock screen shows its password column (`BiometricAutoPrompt`): on the Mac, not
    /// while Touch ID is due or up. `checking`: the lock screen's own check runs. `ready`: that
    /// lock screen can take the automatic try now.
    func lockShowsPasswordColumn(canUseBiometrics: Bool, checking: Bool, ready: Bool) -> Bool {
        BiometricAutoPrompt.showsPasswordColumn(
            biometricsFirst: biometricAutoPrompt.biometricsFirst, canUseBiometrics: canUseBiometrics,
            attemptDue: automaticBiometricAttemptDue, promptRunning: biometricAutoPrompt.automaticPromptRunning,
            checking: checking, ready: ready)
    }

    #if os(macOS)
    /// The Mac goes to sleep, its screen locks or sleeps, or another user takes it. Called before
    /// the lock those events cause, so the lock screen that appears does not ask Touch ID.
    func screenWentAway() {
        screenAway = true
    }

    /// The screen locked. Every server stops answering and every window hides its content now; the
    /// vault closes now or in a few minutes, as each account chose (`ScreenLockDelay`).
    func screenDidLock() {
        screenWentAway()
        guard !screenLocked else { return }
        screenLocked = true
        // First: from here the core answers every client (browsers, fill helper, MCP, SSH) as on a
        // locked vault, whatever the servers below still have in flight.
        setScreenLocked(locked: true)
        ScreenLockCover.shared.show()
        browserBridge?.screenLocked = true
        dropPendingOtpLink()
        let served = primarySession.state == .unlocked
        if served { developer.suspend() }
        if session.state == .unlocked, settings.screenLockGrace == nil { settlePlace(.system) }
        let grace = accounts.screenLocked()
        if served, primarySession.state != .unlocked { developer.sessionLocked() }
        guard let grace else { return }
        screenLockGrace.begin(grace) { [weak self] in self?.lockAll(.system) }
    }

    /// The Mac goes to sleep, or another user takes the screen: no wait.
    func screenTaken() {
        screenWentAway()
        lockAll(.system)
    }

    /// Wake, screen unlock, or the user's session back in front: the automatic try may run again,
    /// unless the screen is still locked (a wake that asks for the Mac's password first). The system
    /// says so itself: a notification alone, which any process can post, opens nothing, and no answer
    /// from the system counts as locked.
    func screenCameBack() {
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        guard let session, session["CGSSessionScreenIsLocked"] as? Bool != true else {
            // The lock itself was missed, or the wait ended while its timer slept.
            screenDidLock()
            screenLockGrace.check()
            return
        }
        screenAway = false
        guard screenLocked else { return }
        // Before anything is served or shown: the wait may have ended while its timer slept.
        screenLockGrace.check()
        screenLockGrace.cancel()
        screenLocked = false
        ScreenLockCover.shared.hide()
        browserBridge?.screenLocked = false
        setScreenLocked(locked: false)
        let primary = primarySession
        Task {
            // Locked again before this ran: the next return does it.
            guard !screenLocked else { return }
            await developer.resume(primary)
            if primary.state == .unlocked { await phoneApprovals.sessionUnlocked() }
        }
        consumePendingRoute()
    }
    #endif

    /// The lock screen raised the system biometric prompt (automatic or tapped): it spends this
    /// presentation's automatic try, and the privacy shield stays down for it.
    func biometricPromptStarted(automatic: Bool) {
        biometricAutoPrompt.promptStarted(automatic: automatic)
        #if os(macOS)
        // The bridge serves the primary account: only its biometric unlock answers a browser's request.
        browserBridge?.biometricUnlockRunning = session === primarySession
        #endif
    }

    /// The prompt answered. Its sheet may still be leaving (scene inactive): the shield stays down
    /// until the scene is active again. Nothing is armed here: after a prompt only the button asks.
    func biometricPromptEnded() {
        #if os(macOS)
        browserBridge?.biometricUnlockRunning = false
        #endif
        #if os(iOS) || os(visionOS)
        let active = UIApplication.shared.applicationState == .active
        #else
        let active = NSApplication.shared.isActive
        #endif
        biometricAutoPrompt.promptEnded(sceneActive: active)
    }

    // MARK: - Biometric unlock

    /// Turns biometric unlock on: checks the master password and wraps the key with the Secure
    /// Enclave (`enrollBiometrics`), then asks for Touch ID, Face ID or the Watch once, so the
    /// user knows it works. A refused or cancelled check turns it back off. Already enrolled (the
    /// session enrolled again after the password unlock): nothing more is asked.
    func enableBiometrics(password: SecretBytes) async throws {
        if session.canUseBiometrics {
            settings.biometricsWanted = true
            settingsChanged()
            return
        }
        try await session.enrollBiometrics(password: password)
        guard await confirmBiometry() else {
            session.disableBiometrics()
            settingsChanged()
            throw VaultError.other(String(localized: "root.wasntConfirmedSoNothing \(OnboardingModel.biometryName)"))
        }
        settingsChanged()
    }

    /// One biometric check (no key involved). The demo answers like its simulated Secure Enclave.
    private func confirmBiometry() async -> Bool {
        let reason = String(localized: "root.turnOnUnlockingWith \(OnboardingModel.biometryName)")
        #if DEBUG
        if DemoData.requested { return await DemoPresenceChecker().confirm(prompt: reason) }
        #endif
        let context = LAContext()
        var policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
        #if os(macOS)
        if settings.allowWatchUnlock { policy = .deviceOwnerAuthenticationWithBiometricsOrCompanion }
        #endif
        guard context.canEvaluatePolicy(policy, error: nil) else { return false }
        return (try? await context.evaluatePolicy(policy, localizedReason: reason)) ?? false
    }

    /// The first-unlock offer applies: personal device, biometrics possible here but not enrolled, and
    /// either the offer never answered for this account on this device, or biometric unlock was on
    /// and its enrollment is gone (keychain group change, new Face ID set): it is offered again.
    var biometricOfferDue: Bool {
        guard let accountID = settings.accountID, settings.deviceMode.biometricsAllowed,
            session.environment.biometrics.isAvailable, !session.canUseBiometrics
        else { return false }
        if settings.biometricsWanted { return true }
        return !Self.browseDefaults.bool(forKey: Self.biometricOfferKey(accountID))
    }

    /// Right after a password unlock: keeps the typed password, in a wipeable buffer the offer owns,
    /// until the offer is answered or the app locks (the onboarding keeps it the same way until its
    /// biometric step).
    func offerBiometrics(password: SecretBytes) {
        biometricOffer = BiometricOffer(password: password)
    }

    /// "Activer" or "Plus tard": either way the offer is not made again on this device.
    func answerBiometricOffer(accept: Bool) {
        guard let offer = biometricOffer else { return }
        guard accept else {
            biometricOffer = nil
            markBiometricOfferAnswered()
            return
        }
        // Enrolled meanwhile (the session's own enrollment after the unlock): nothing to ask.
        if session.canUseBiometrics {
            biometricOffer = nil
            markBiometricOfferAnswered()
            return
        }
        // Taken out of the offer first (dropping the offer wipes its buffer): wiped once enrolled.
        let password = offer.password.withUnsafeBytes { SecretBytes(copying: $0) }
        biometricOffer = nil
        markBiometricOfferAnswered()
        Task {
            defer { password.wipe() }
            do {
                try await enableBiometrics(password: password)
                showToast(String(localized: "root.turnedOn \(OnboardingModel.biometryName)"))
            } catch {
                showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// The onboarding's biometric step counts as the offer.
    func markBiometricOfferAnswered() {
        guard let accountID = settings.accountID else { return }
        Self.browseDefaults.set(true, forKey: Self.biometricOfferKey(accountID))
    }

    private static func biometricOfferKey(_ accountID: String) -> String {
        "onepass.biometricOfferAnswered.\(accountID)"
    }

    /// CloudKit build: whether an iCloud account is signed in. Unsigned build: true (local only).
    func iCloudAccountAvailable() async -> Bool {
        guard cloudKitEnabled, let remote else { return true }
        return await remote.accountAvailable()
    }

    /// Emergency Kit PDFs and encrypted backups left in the temporary folder by a previous run
    /// (killed while the share sheet was open).
    private static func sweepEmergencyKits() {
        EmergencyKitFile.sweep(in: FileManager.default.temporaryDirectory)
        EncryptedBackupFile.sweep(in: FileManager.default.temporaryDirectory)
        PlaintextExportFile.sweep(in: FileManager.default.temporaryDirectory)
    }

    /// Spec 7: the creation is refused when this iCloud already holds an account (ruling R13).
    /// No CloudKit: always false.
    func remoteHasAccount() async throws -> Bool {
        guard cloudKitEnabled, let coordinator = try await activeCoordinator(forSignIn: true) else { return false }
        let found = try await coordinator.remoteHasAccount()
        await session.reload()
        return found
    }

    /// "Créer un nouveau coffre" on the Emergency Kit screen of a device without its Secret Key:
    /// offered only when iCloud holds no account (always without sync).
    func newVaultOffer() async -> NewVaultOffer {
        guard cloudKitEnabled, let coordinator = try? await activeCoordinator() else { return .offered }
        let offer = await coordinator.newVaultOffer()
        await session.reload()
        return offer
    }

    /// "Réessayer" on "Données refusées": a complete fetch from scratch, then the store is read again.
    func retryAfterFailure() async {
        await (try? activeCoordinator())?.refetchFromScratch()
        await session.reload()
        if case .failed = session.state { await session.refresh() }
    }

    // MARK: - Safe exits (spec 3.3)

    /// "Exporter une sauvegarde chiffrée": the archive bytes (the caller saves them through the
    /// warning-first save flow). Both buffers are wiped here.
    func exportEncryptedBackup(password: SecretBytes, passphrase: SecretBytes) async throws -> Data {
        defer {
            password.wipe()
            passphrase.wipe()
        }
        return try await session.exportEncryptedBackup(password: password, passphrase: passphrase)
    }

    /// "Garder la version de cet appareil" or "Prendre la version d'iCloud", master password checked.
    /// The coordinator follows the epoch: `syncStatus` stays `.waitingForServer` until every vault is
    /// `Ok` (`safeExitSettled`). The buffer is wiped here.
    func runSafeExit(_ exit: SafeExit, password: SecretBytes) async throws {
        defer { password.wipe() }
        try await session.runSafeExit(exit, password: password)
    }

    /// The safe exit converged: the coordinator reports idle (every vault `Ok`), never before.
    var safeExitSettled: Bool {
        if case .idle = syncStatus { return true }
        return !cloudKitEnabled && session.state == .unlocked
    }

    /// The sync server a new Emergency Kit names: a self-hosted mailbox, as the onboarding kit does.
    /// Nil for iCloud and the OnePass server.
    func emergencyKitServer() -> URL? {
        guard let syncStore, case .mailbox(let home) = try? SyncBackendState.readNow(store: syncStore) else {
            return nil
        }
        return home.baseURL == MailboxEndpoints.hosted() ? nil : home.baseURL
    }

    // MARK: - Account missing

    /// "Restaurer avec mon Emergency Kit" on "Le compte a disparu du stockage", confirmed: the
    /// unreadable local copy is cleared, then the Emergency Kit restore opens (CloudKit: the data comes
    /// back from iCloud).
    func recoverWithEmergencyKit() async throws {
        try await session.resetForRecovery()
        onboardingStart = .restore
        onboardingInProgress = true
    }

    /// "Repartir de zéro", confirmed by typing EFFACER: the local copy is cleared and the onboarding
    /// starts over. Nothing in iCloud is deleted.
    func startOver() async throws {
        try await session.resetForRecovery()
        settlePlace(.user)
        onboardingStart = nil
        onboardingInProgress = true
    }

    /// "Supprimer mon compte" (Réglages > Sécurité, App Review 5.1.1(v)): the account's iCloud zone,
    /// then this device (`VaultSession.deleteAccount`). Done, the settings close and the onboarding
    /// starts. Nothing is erased when it throws.
    func deleteAccount(password: SecretBytes) async throws {
        try await session.deleteAccount(password: password)
        settlePlace(.user)
        documents.clear()
        TransportHistoryFile.standard.erase()
        showSettings = false
        onboardingStart = nil
        onboardingInProgress = true
    }

    // MARK: - iCloud account change

    /// What the zone of the signed-in iCloud account holds (thrown errors: network, no account).
    func checkAccountChange() async throws -> AccountChangeCheck {
        guard let coordinator else { throw RemoteStoreError.accountUnavailable }
        return try await coordinator.checkAccountChange()
    }

    /// "Utiliser ce compte iCloud", after the zone check (and the confirmation for an empty zone).
    func acceptAccountChange(expected: AccountChangeCheck) async -> AccountChangeOutcome {
        guard let coordinator else {
            return .failed(String(localized: "root.icloudSyncIsntActive"))
        }
        return await coordinator.acceptAccountChange(expected: expected)
    }

    // MARK: - Refused remote deletions

    func ignoredDeletions() async -> [FfiIgnoredDeletion] {
        guard let coordinator else { return [] }
        return (try? await coordinator.ignoredDeletions()) ?? []
    }

    func clearIgnoredDeletions() async {
        guard let coordinator else { return }
        try? await coordinator.clearIgnoredDeletions()
        ignoredDeletionCount = await coordinator.ignoredDeletionCount
    }

    #if DEBUG
    /// Screenshots of the sync banners in demo mode (no coordinator there).
    func debugSetSyncStatus(_ status: SyncStatus) {
        syncStatus = status
    }
    #endif

    /// Lock now, without asking. Explicit locks go through `perform(.lock)`. A lock asked for starts
    /// again from the first page: only a lock of the system brings the place back.
    func lock(_ reason: LockReason = .user) {
        settlePlace(reason)
        dropPendingOtpLink()
        // A join not started yet (its pasted link, or a creation's server code) never outlives a lock.
        if managedOnboarding == nil { orgSheet = nil }
        session.lock()
    }

    /// Locks when a "Verrouiller Cleon" request is newer than the last unlock, this launch and
    /// any request already seen while locked. iOS only (the Controls exist only there).
    func lockIfRequested() {
        #if os(iOS)
        let request = lockSignal.lastRequest
        guard accounts.anyUnlocked else {
            // Nothing to lock: this request is spent, the next unlock must not undo itself.
            if let request { spentLockRequest = max(spentLockRequest ?? request, request) }
            return
        }
        let baseline = [lastUnlockAt, spentLockRequest].compactMap { $0 }.max()
        guard LockSignal.shouldLock(request: request, unlockedAt: baseline, launchedAt: launchedAt) else { return }
        Self.log.info("lock requested from a Control")
        lockAll(.user)
        #endif
    }

    #if os(iOS)
    /// Stamps `lastUnlockAt` from the model itself, whatever view is on screen.
    private func trackUnlocks() {
        withObservationTracking {
            _ = session.state
        } onChange: { [weak self] in
            // Called before the change: the new state is read on the next main actor turn.
            Task { @MainActor in
                guard let self else { return }
                let unlocked = self.session.state == .unlocked
                if unlocked, self.wasLocked { self.lastUnlockAt = .now }
                self.wasLocked = !unlocked
                self.trackUnlocks()
            }
        }
    }
    /// The session was not unlocked at the last observed change.
    @ObservationIgnored private var wasLocked = true
    #endif

    /// The session state changed (root view): records the unlock time, runs a waiting route,
    /// refreshes the widgets.
    func sessionStateChanged(_ state: VaultSession.State, from old: VaultSession.State? = nil) {
        let slot = accounts.activeSlot
        defer { travelUnlockSeen = (slot, state) }
        // A real lock (never a refused unlock: that one comes from `.unlocking`) begins a new lock
        // presentation, with its one automatic biometric try (`BiometricAutoPrompt`).
        if old == .unlocked, state != .unlocked, state != .unlocking { biometricAutoPrompt.vaultLocked() }
        if state == .unlocked {
            // The account of a store is bound to its slot once known (M4, M5).
            accounts.bindIfNeeded(accounts.activeSlot)
            // The Pro card counts its two weeks from the first unlock (written once).
            ProOfferStore.recordFirstUse()
            consumePendingRoute()
            restorePlace()
            // "Me prévenir": a report after each unlock, so new findings are notified even when the
            // Watchtower page stays closed. Off: Watchtower runs only when its page is shown.
            if watchtower.notify { watchtower.refreshIfNeeded(session) }
            // The papers' reminders follow the primary account's items.
            documents.refresh(primarySession)
            // Every item's site icon the pack lacks, in the background: lists never show a
            // placeholder first.
            let urls = session.summaries.compactMap(\.primaryUrl)
            Task(priority: .utility) { [iconLoader] in await iconLoader.prefetch(urls) }
            // Chosen icons purged at the lock load again in the views still on screen.
            iconEpoch &+= 1
            resumeMailboxSetup()
            resumeMigration()
            // Key rotation v2 (spec 15): an account from before it gets this device's keys, after
            // the unlock and never in its way (logged, tried again at the next unlock).
            let unlocked = session
            Task { await unlocked.migrateToV2AfterUnlock() }
            if activeProfile?.isManaged == true {
                let slot = accounts.activeSlot
                Task { await resumeManagedAccount(slot) }
            }
            flushKeyUses()
            #if os(macOS)
            returnToBrowserIfAsked()
            #endif
            // Only a real unlock of the account shown: never an account switch to one already
            // unlocked, nor the second report of the same unlock.
            let previous: VaultSession.State? =
                if let seen = travelUnlockSeen { seen.slot == slot ? seen.state : nil } else { old }
            if let previous, previous != .unlocked { enterTravelForTripIfDue() }
        } else {
            // A lock of the account shown (never an account switch): its place comes back at the
            // next unlock.
            if old == .unlocked, state == .locked, !placeSettled,
                travelUnlockSeen.map({ $0.slot == slot && $0.state == .unlocked }) ?? true
            {
                rememberPlace(slot: slot)
            }
            resetNavigation()
            // Decrypted chosen icons never outlive the unlock; failures marked while locked go too.
            purgeChosenIcons()
        }
        companion.sessionChanged()
    }

    /// Forgets every decrypted chosen icon (`CustomIconStore`) and every decoded icon
    /// (`ItemIcon.purgeCache`): on a lock, an account switch and in the background. Views keep only
    /// automatic icons in their state, so nothing else holds a chosen icon's bytes.
    func purgeChosenIcons() {
        iconLoader.custom?.removeAll()
        ItemIcon.purgeCache()
    }

    /// The last session state seen by `sessionStateChanged`, with its account: an unlock is a change
    /// of the same account to `.unlocked`.
    @ObservationIgnored private var travelUnlockSeen: (slot: String, state: VaultSession.State)?

    /// A trip marked automatic starts (spec 2026-11-14): its one attempt runs at this unlock. A
    /// failure shows the trip's card with the reason instead.
    private func enterTravelForTripIfDue() {
        // A lapsed plan skips the automatic entry without a word: no paywall at an unlock.
        guard entitlement.allows(.travelMode) else { return }
        // Claimed before the Task starts: the card's Oui cannot slip in a second entry meanwhile.
        guard let id = travel.unlocked(travelling: session.isTravelling), travel.beginEntry() else { return }
        Task {
            defer { travel.endEntry() }
            do {
                try await performEnterTravel(reason: String(localized: "settings.turnOnTravelMode"))
            } catch is CancellationError {
                travel.autoEnterFailed(id: id, message: nil)
            } catch {
                travel.autoEnterFailed(id: id, message: VaultError(error).localizedMessage)
            }
        }
    }

    /// Travel Mode on, from Réglages, the card or a trip: the device owner confirms (Touch ID, Face ID
    /// or the passcode; a device without any owner authentication has nothing to check, hiding vaults
    /// is never a risk in itself), then every write of the leaving vaults goes to iCloud first (the
    /// core refuses otherwise). A refused confirmation throws `CancellationError`.
    /// A second call while an entry runs (the card under the automatic entry's Face ID prompt, a
    /// double unlock report) throws `CancellationError` at once: the first one carries on.
    @discardableResult
    func enterTravel(reason: String) async throws -> FfiTravelStatus {
        guard travel.beginEntry() else { throw CancellationError() }
        defer { travel.endEntry() }
        return try await performEnterTravel(reason: reason)
    }

    @discardableResult
    private func performEnterTravel(reason: String) async throws -> FfiTravelStatus {
        if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
            guard await SystemPresenceChecker().confirm(prompt: reason) else { throw CancellationError() }
        }
        await coordinator?.syncNow()
        let status = try await session.enterTravel()
        #if os(iOS)
        // Before the change below: the Live Activity counts the vaults leaving first.
        TravelActivityController.shared.travelEntered(hidden: Int(status.hiddenCount))
        #endif
        // The transport history names sites of the vaults now hidden (Watchtower check 18).
        TransportHistoryFile.standard.erase()
        travel.travelChanged(active: true)
        // The last place may name what just left.
        navigationMemory = nil
        showToast(String(localized: "Travel Mode activé"))
        return status
    }

    /// The primary account's state changed (root view): the services bound to it (ruling P7) follow,
    /// whichever account is shown.
    func primaryStateChanged(_ state: VaultSession.State) {
        companion.sessionChanged()
        if state == .unlocked { Task { await refreshSharing() } }
        #if os(iOS)
        // The phone reads its agent requests only while the vault is open.
        if let phoneAgents { Task { await phoneAgents.sessionChanged() } }
        #endif
        #if os(macOS)
        if approvalPanel == nil { approvalPanel = ApprovalPanelController(hosts: developer) }
        if state == .unlocked, screenLocked {
            // Opened as the screen locked: served once the screen is back.
            developer.suspend()
        } else if state == .unlocked {
            let primary = primarySession
            Task {
                await developer.sessionUnlocked(primary)
                // The panel races the iPhone again (the approver goes on every lock).
                await phoneApprovals.sessionUnlocked()
            }
        } else {
            developer.sessionLocked()
        }
        #endif
    }

    // MARK: - Routes from outside the app

    #if os(macOS)
    /// Bumped to show the main window (reopened if it was closed): the menu bar label observes it,
    /// being the one view that lives while no window is open.
    var mainWindowRequest = 0
    /// Bumped to open the classic `Settings` window on `settingsPageRequest` (a route from outside
    /// while the RX look is off): the menu bar label observes it, as `mainWindowRequest`.
    var settingsWindowRequest = 0

    /// "Déverrouiller dans Cleon" (`onepass://unlock` or the bridge's request): the main window
    /// comes forward on the lock screen, which then asks for biometrics once. The activation alone
    /// is not enough since macOS 14 while the browser is in front; the link, opened through
    /// LaunchServices by the extension's process, is what brings the app forward.
    /// `fromBrowser`: a paired extension asked the bridge to unlock (MS-03), not the `onepass://unlock`
    /// link any page or app can open: only then does the app give the front back once unlocked.
    /// Cold launch: the link starts the app and may unlock it before the extension's bridge session
    /// is up; the request that follows that unlock still sends the app back (`BrowserReturn`).
    func showForUnlock(fromBrowser: Bool = false) {
        // Open behind a locked screen: nobody is there to answer, and there is nothing to open.
        if screenLocked, primarySession.state == .unlocked { return }
        if fromBrowser, primarySession.state == .unlocked {
            // The vault the bridge serves is open already: nothing to show, and the app does not
            // jump over the browser. After a cold launch this request is the one the link's unlock
            // was for: back to the browser, as that unlock would have gone.
            if browserReturn.confirmLate() { NSApplication.shared.hide(nil) }
            return
        }
        // The bridge serves the primary account: its lock screen answers a browser, not another
        // account left on screen (an edit in progress there is never thrown away for it).
        if fromBrowser, accounts.activeSlot != AccountDirectoryStore.primarySlot, !editorDirty {
            switchAccount(to: AccountDirectoryStore.primarySlot)
        }
        if fromBrowser, session === primarySession, session.state == .locked {
            switch biometricAutoPrompt.browserUnlockRoute(
                appActive: NSApplication.shared.isActive, canUseBiometrics: session.canUseBiometrics && !screenAway)
            {
            case .asking:
                // The prompt on screen answers this request too; the browser keeps the front.
                return
            case .direct:
                Task { await unlockOverBrowser() }
                return
            case .window:
                break
            }
        }
        if session.state != .unlocked {
            biometricAutoPrompt.unlockRequested()
            if fromBrowser { browserReturn.arm() } else { browserReturn.linkOpened() }
        }
        mainWindowRequest &+= 1
        NSApplication.shared.activate()
    }

    /// Touch ID for a browser's request while the app is not in front (`BrowserUnlockRoute.direct`):
    /// the system prompt runs over the browser and the window stays where it is. Unlocked, the
    /// extension resumes and the browser keeps the front. Refused (cancel, failure, the password
    /// due after a reboot, 14 days or an enrolment change): the window comes forward on the
    /// password column, with no second automatic try, and gives the front back once unlocked.
    private func unlockOverBrowser() async {
        let target = session
        // Nothing to give back: the app never came forward.
        browserReturn.cancel()
        biometricPromptStarted(automatic: true)
        do {
            try await target.unlockWithBiometrics()
            biometricPromptEnded()
        } catch {
            biometricPromptEnded()
            guard target.state != .unlocked else { return }
            biometricAutoPrompt.directPromptRefused()
            browserReturn.arm()
            mainWindowRequest &+= 1
            bringAppForward()
        }
    }

    /// Since macOS 14 the app's own activation is ignored while the browser is in front: the
    /// LaunchServices open of this running app is what brings it forward (as the extension's
    /// `onepass://unlock` does). `activate()` stays for when the app may take the front itself.
    private func bringAppForward() {
        NSApplication.shared.activate()
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = true
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration)
    }

    /// The main window closed; the app stays in the menu bar. The vault stays open for the browsers
    /// (owner ruling 2026-11-10): the idle delay, sleep, the screen lock and quitting lock it.
    /// "Immédiatement" still locks here, as whenever the app leaves the screen: each account obeys
    /// its own setting, shown or not. A guest session ends (ruling A7), and a code link left waiting
    /// is dropped with its secret.
    func mainWindowClosed() {
        publicSession?.end()
        dropPendingOtpLink()
        // The editor's draft lived in the window's views: it is gone with them. A lock or a quit
        // must not wait on a confirmation that no window shows.
        editing = false
        newItemDraft = nil
        editorDirty = false
        pendingDiscard = nil
        dropAfterSave()
        answerQuit(false)
        if settings.autoLockDelay.locksInBackground { lock(.system) }
        for entry in accounts.openSessions
        where entry.session !== session && entry.session.state == .unlocked
            && entry.session.environment.settings.autoLockDelay.locksInBackground
        {
            entry.session.lock()
        }
    }

    /// "Verrouiller" of the menu bar icon. Never silent: with unsaved changes the window comes
    /// forward on "Abandonner les modifications ?" (it says why the vault is still open); if the
    /// vault is still open for any other reason, the window says so in a notification.
    func lockFromMenuBar() {
        perform(.lock)
        if pendingDiscard == .lock {
            mainWindowRequest &+= 1
            NSApplication.shared.activate()
        } else if session.state == .unlocked {
            showToast(String(localized: "lock.notLocked"), kind: .error)
            mainWindowRequest &+= 1
            NSApplication.shared.activate()
        }
    }

    /// ⌘Q (`applicationShouldTerminate`): false keeps the app open while an edited item waits for
    /// "Enregistrer", "Abandonner" or "Continuer l'édition" in the main window.
    func shouldQuitNow() -> Bool {
        if quitConfirmed || !(isEditing && editorDirty) { return true }
        perform(.quit)
        quitReplyPending = true
        mainWindowRequest &+= 1
        NSApplication.shared.activate()
        return false
    }

    /// An extension asks to pair: the window comes forward for the sheet with its code, and stays.
    func showForPairing() {
        if session.state != .unlocked { biometricAutoPrompt.unlockRequested() }
        mainWindowRequest &+= 1
        NSApplication.shared.activate()
    }

    /// The browser asked for this unlock (MS-03): once unlocked, the app hides itself so Safari (or
    /// Chrome) comes back to the front and the extension resumes the fill (`BrowserReturn`).
    @ObservationIgnored private var browserReturn = BrowserReturn()

    /// Unlocked: back to the browser when it asked for the unlock lately. True when it hid.
    @discardableResult
    func returnToBrowserIfAsked(now: Date = .now, hide: () -> Void = { NSApplication.shared.hide(nil) }) -> Bool {
        guard browserReturn.consume(now: now) else { return false }
        hide()
        return true
    }

    /// The user opened the window by hand, or a route of its own came: no hiding after the unlock.
    func cancelReturnToBrowser() {
        browserReturn.cancel()
    }
    #endif

    /// A deep link (`onepass://`), from a widget, a Control or the system.
    func open(_ link: OnePassLink) {
        // Widgets and Controls show the primary account's items (ruling P7).
        if case .item = link, accounts.activeSlot != AccountDirectoryStore.primarySlot {
            switchAccount(to: AccountDirectoryStore.primarySlot)
        }
        handle(.link(link))
    }

    /// Runs the route now when unlocked, else keeps it for after the unlock (the newest wins).
    func handle(_ route: AppRoute) {
        #if os(macOS)
        // A route of its own (widget, Control, item or code link): the user stays in the app.
        cancelReturnToBrowser()
        #endif
        guard session.state == .unlocked, !onboardingInProgress, !screenLocked else {
            pendingRoute = route
            pendingRouteFresh = IntentAuthentication.isFreshUnlockRequest(
                state: session.state, onboarding: onboardingInProgress)
            pendingRouteAt = .now
            pendingRouteExpiry?.cancel()
            pendingRouteExpiry = nil
            if route.holdsSecret {
                pendingRouteExpiry = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(PendingRequest.lifetime + 1))
                    guard !Task.isCancelled else { return }
                    self?.dropPendingOtpLink()
                }
            }
            return
        }
        run(route, freshUnlock: false)
    }

    /// A verification code link or an organisation invitation waiting for the unlock holds its
    /// secret: dropped when the app locks or leaves the screen, and once expired.
    func dropPendingOtpLink() {
        guard pendingRoute?.holdsSecret == true else { return }
        pendingRoute = nil
        pendingRouteExpiry?.cancel()
        pendingRouteExpiry = nil
    }

    /// After an unlock: the waiting route, if any.
    func consumePendingRoute() {
        guard session.state == .unlocked, !onboardingInProgress, !screenLocked, let route = pendingRoute
        else { return }
        #if DEBUG
        // The demo account unlocks before its items are seeded: the route waits for the browse
        // screens (`demoPreparing` off), or its toast would go before anything shows it.
        if demoPreparing { return }
        #endif
        pendingRoute = nil
        pendingRouteExpiry?.cancel()
        pendingRouteExpiry = nil
        // A copy request or code link left waiting more than 2 minutes was abandoned.
        if PendingRequest.isExpired(queuedAt: pendingRouteAt, now: .now) {
            switch route {
            case .copyTotp:
                showToast(String(localized: "root.copyRequestExpired"), kind: .error)
                return
            case .otpLink:
                showToast(String(localized: "root.verificationCodeLinkExpired"), kind: .error)
                return
            case .orgJoin, .orgCreate:
                showToast(String(localized: "org.join.linkExpired"), kind: .error)
                return
            case .link, .settings, .present:
                break
            }
        }
        run(route, freshUnlock: pendingRouteFresh)
    }

    private func run(_ route: AppRoute, freshUnlock: Bool) {
        switch route {
        case .link(.item(let vaultID, let itemID)):
            let ref = ItemRef(vaultID: vaultID, itemID: itemID)
            guard session.summaries.contains(where: { $0.id == itemID && $0.vaultId == vaultID }),
                !session.hiddenVaultIDs.contains(vaultID)
            else {
                showToast(String(localized: "Élément introuvable"), kind: .error)
                return
            }
            perform(.reveal(ref))
        case .present(let ref):
            guard session.summaries.contains(where: { $0.id == ref.itemID && $0.vaultId == ref.vaultID }),
                !session.hiddenVaultIDs.contains(ref.vaultID)
            else {
                showToast(String(localized: "Élément introuvable"), kind: .error)
                return
            }
            perform(.reveal(ref))
            presentDocument(ref)
        case .link(.generator):
            showSettings = false
            showGenerator = true
        case .link(.search):
            showSettings = false
            page = .items
            browseReveal = .search
            searchFocusRequest &+= 1
        case .copyTotp(let ref):
            Task { await copyTotp(ref, freshUnlock: freshUnlock) }
        case .otpLink(let link):
            Task { await presentOtpLink(link, source: .link) }
        case .orgJoin(let link):
            Task { await openOrgJoinLink(link) }
        case .orgCreate(let link):
            guard OrgConsole.isConsoleDevice else {
                showToast(String(localized: "org.console.elsewhere"), kind: .error)
                return
            }
            Task { await presentOrgSheet(.create(nil, prefill: link)) }
        case .settings(let page, let focus):
            openSettingsPage(page, focus: focus)
        }
    }

    /// Réglages on `page`, scrolled or pushed to `focus` by the page. Mac: the RX popup in the main
    /// window, else the `Settings` window (opened by the menu bar label, `settingsWindowRequest`).
    /// iPhone and iPad: the settings sheet.
    private func openSettingsPage(_ page: SettingsPage, focus: String?) {
        settingsFocusRequest = focus
        #if os(macOS)
        if !openSettingsInWindow(page, bringWindow: true) {
            settingsPageRequest = page
            settingsWindowRequest &+= 1
        }
        NSApplication.shared.activate()
        #else
        settingsPageRequest = page
        showSettings = true
        #endif
    }

    /// The "Ajouter un code" sheet for a verification code link, or a message when the link is not
    /// one the core reads (HOTP, malformed). The sheets the model owns close first, the master
    /// password prompt of a code copy included; a new item being written keeps the link out (a
    /// message says so).
    func presentOtpLink(_ link: String, source: OtpLinkRequest.Source) async {
        let accounts: [OtpLinkAccount]
        do {
            accounts = try OtpLink.accounts(in: link)
        } catch {
            showToast(String(localized: "root.verificationCodeLinkNot"), kind: .error)
            return
        }
        guard newItemDraft == nil, !editing else {
            showToast(String(localized: "root.finishItemEditingTo"), kind: .error)
            return
        }
        let covered = showSettings || showGenerator || showNewItemPicker || showImport || showOtpScanner
            || otpLinkRequest != nil || totpPasswordRequest != nil
        totpPasswordRequest = nil
        showOtpScanner = false
        showSettings = false
        showGenerator = false
        showNewItemPicker = false
        showImport = false
        otpLinkRequest = nil
        if covered {
            try? await Task.sleep(for: .milliseconds(700))
        } else {
            await Task.yield()
        }
        guard session.state == .unlocked else { return }
        otpLinkRequest = OtpLinkRequest(accounts: accounts, source: source)
    }

    /// "Copier le code à usage unique" (App Intent, ruling W13): an unlock made for this request
    /// is enough; otherwise Face ID, Touch ID or the device passcode, else the master password.
    func copyTotp(_ ref: ItemRef, freshUnlock: Bool) async {
        if !freshUnlock {
            guard await session.confirmUserPresence(prompt: String(localized: "Copier le code à usage unique"))
            else {
                await requestTotpPassword(ref)
                return
            }
        }
        await copyTotpCode(ref)
    }

    /// Shows the master password sheet: the sheets the model owns close first, and the prompt comes
    /// once their dismissal is over. A sheet it cannot close (an item being created, a vault
    /// editor) keeps it from appearing: a message says so instead.
    private func requestTotpPassword(_ ref: ItemRef) async {
        // The prompt for this item is already up: keep it, do not restart its 1 s check.
        if totpPasswordRequest == ref { return }
        let covered = showSettings || showGenerator || showNewItemPicker
        showSettings = false
        showGenerator = false
        showNewItemPicker = false
        if covered {
            try? await Task.sleep(for: .milliseconds(700))
        } else {
            await Task.yield()
        }
        guard session.state == .unlocked else { return }
        totpPromptShown = false
        totpPasswordRequest = ref
        try? await Task.sleep(for: .seconds(1))
        if totpPasswordRequest == ref, !totpPromptShown {
            totpPasswordRequest = nil
            showToast(String(localized: "root.openOnepassToCopy"), kind: .error)
        }
    }

    /// Copies the item's current one-time code with the Cleon clipboard (90 s, local only).
    func copyTotpCode(_ ref: ItemRef) async {
        guard session.state == .unlocked else { return }
        let noCode = String(localized: "root.itemHasNoOne")
        guard !session.hiddenVaultIDs.contains(ref.vaultID) else {
            showToast(noCode, kind: .error)
            return
        }
        let item: FfiItem
        do {
            item = try await session.loadItem(vaultID: ref.vaultID, itemID: ref.itemID)
        } catch {
            Self.log.error("one-time code: item not loaded")
            showToast(noCode, kind: .error)
            return
        }
        guard item.trashedAt == nil, let secret = firstOtpValue(of: item) else {
            showToast(noCode, kind: .error)
            return
        }
        // Travel Mode: an item behind extra protection is read in its detail only, after the
        // password and Face ID (spec 2026-11-02).
        guard !(item.travelGuard && session.isTravelling) else {
            showToast(String(localized: "copy.command.travelGuarded"), kind: .error)
            return
        }
        let totp: FfiTotpCode
        do {
            totp = try totpNow(secretOrUri: secret, unixSeconds: UInt64(Date.now.timeIntervalSince1970))
        } catch {
            Self.log.error("one-time code: secret refused by the core")
            showToast(noCode, kind: .error)
            return
        }
        session.copy(totp.code, concealed: true)
        let otpLabel = item.sections.flatMap(\.fields).first { field in
            if case .otp(let value) = field.value { value == secret } else { false }
        }?.label ?? ""
        noteItemUse(ref, action: .totp, field: otpLabel)
        showToast(String(localized: "root.codeCopied"))
    }

    /// What the "Copier le mot de passe" (⌘C) and "Copier le code de vérification" (⌘⇧C) commands
    /// copy from the selected item.
    enum SelectedSecret {
        case password, verificationCode
    }

    /// Reads which secrets the selected item holds, for the copy commands (`selectionSecrets`).
    func readSelectionSecrets() async {
        guard let ref = selectedItem,
            let item = try? await session.loadItem(vaultID: ref.vaultID, itemID: ref.itemID)
        else {
            selectionSecrets = []
            return
        }
        guard ref == selectedItem else { return }
        selectionSecrets = []
        if firstPasswordField(of: item) != nil { selectionSecrets.insert(.password) }
        if firstOtpValue(of: item) != nil { selectionSecrets.insert(.verificationCode) }
    }

    /// The copy commands of the Élément menu act on the selected item, outside its editor.
    var canCopyFromSelection: Bool {
        session.state == .unlocked && page == .items && selectedItem != nil && !isEditing
    }

    /// ⌘C / ⌘⇧C on the selected item: the same clipboard as the Copier buttons (local only,
    /// concealed, cleared after 90 s and on lock), the same toast and use counting. A `reprompt`
    /// item asks Face ID / Touch ID first, as its detail does; an item protected in Travel Mode is
    /// read in its detail only. Every refusal says why.
    func copyFromSelection(_ secret: SelectedSecret) async {
        guard canCopyFromSelection, let ref = selectedItem else { return }
        await copy(secret, of: ref)
    }

    /// Copies an item's password or verification code without opening it (⌘C on the selection, a
    /// list row's long press or swipe on iPhone), with the same checks, clipboard and toasts.
    func copy(_ secret: SelectedSecret, of ref: ItemRef) async {
        guard session.state == .unlocked else { return }
        let item: FfiItem
        do {
            item = try await session.loadItem(vaultID: ref.vaultID, itemID: ref.itemID)
        } catch {
            Self.log.error("copy command: item not loaded")
            showToast(String(localized: "copy.command.nothing"), kind: .error)
            return
        }
        guard item.trashedAt == nil, !session.hiddenVaultIDs.contains(ref.vaultID) else {
            showToast(String(localized: "copy.command.nothing"), kind: .error)
            return
        }
        guard !(item.travelGuard && session.isTravelling) else {
            showToast(String(localized: "copy.command.travelGuarded"), kind: .error)
            return
        }
        switch secret {
        case .password:
            guard let field = firstPasswordField(of: item), case .password(let value) = field.value else {
                showToast(String(localized: "copy.command.noPassword"), kind: .error)
                return
            }
            if item.reprompt {
                guard await session.confirmUserPresence(prompt: String(localized: "copy.command.password"))
                else {
                    showToast(String(localized: "copy.command.openToCopy"), kind: .error)
                    return
                }
            }
            session.copy(value, concealed: true)
            noteItemUse(ref, action: .copied, field: field.label)
            showToast(String(localized: "app.copiedClearedIn90"))
        case .verificationCode:
            guard firstOtpValue(of: item) != nil else {
                showToast(String(localized: "root.itemHasNoOne"), kind: .error)
                return
            }
            if item.reprompt {
                guard await session.confirmUserPresence(prompt: String(localized: "copy.command.code"))
                else {
                    showToast(String(localized: "copy.command.openToCopy"), kind: .error)
                    return
                }
            }
            await copyTotpCode(ref)
        }
    }

    /// An in-app use of an item (password or one-time code copied, website opened): it feeds
    /// Fréquemment utilisés and Récemment utilisés. Viewing an item is not a use. A use that hands
    /// out a secret (copied, revealed, one-time code) passes its `action` and the stored label of
    /// the `field` touched, for the item's key-use log; nil when none is handed out (website).
    func noteItemUse(_ ref: ItemRef, action: FfiKeyUseAction?, field: String) {
        let session = session
        Task {
            try? await session.noteAppUse(vaultID: ref.vaultID, itemID: ref.itemID, action: action, field: field)
        }
    }

    /// A secret handed out that is no use of the item for its counter (a reveal, a copy of a secret
    /// other than the password): the item's key-use log only. `field`: the field's stored label.
    func noteItemKeyUse(_ ref: ItemRef, action: FfiKeyUseAction, field: String) {
        let session = session
        Task {
            try? await session.recordAppKeyUse(vaultID: ref.vaultID, itemID: ref.itemID, action: action, field: field)
        }
    }

    /// Folds this device's key uses queued an hour ago or more into their items (at unlock and each
    /// scene foreground). Best effort: an error leaves them queued for the next try. The secret
    /// rotation pass rides along (OP-26): due automatic rotations, revocations after the grace
    /// period, then this device's expiry and rotation reminders.
    private func flushKeyUses() {
        let session = session
        guard session.state == .unlocked else { return }
        Task { _ = try? await session.flushKeyUseQueue() }
        runSecretRotations()
    }

    /// Due rotations and revocations, best effort, then the reminders again. One pass at a time.
    private func runSecretRotations() {
        guard !secretRotationRunning else { return }
        secretRotationRunning = true
        let session = session
        Task {
            _ = try? await session.runDueSecretRotations()
            secretRotationRunning = false
            rescheduleSecretRotationReminders()
        }
    }

    /// Schedules this device's local notifications for API keys that expire or are due for
    /// rotation soon (spec 2026-11-29 section 5). With `askPermission`, asks for notifications once
    /// when the user has not answered yet (a first rotation rule was saved).
    func rescheduleSecretRotationReminders(askPermission: Bool = false) {
        let session = session
        let center = secretRotationReminders
        Task {
            if askPermission { await SystemSecretRotationReminderCenter.askOnce() }
            guard let reminders = try? await session.secretRotationReminders() else { return }
            let plan = SecretRotationReminders.plan(reminders, now: .now, calendar: .current)
            await SecretRotationReminders.apply(plan, to: center)
        }
    }

    /// The place the user left at the last lock: on iPhone they switch to Safari to paste a code,
    /// the vault locks, and the unlock must bring back the item they were on, not Accueil (owner
    /// request 2026-12-15). Only identifiers, in memory: no decrypted value is kept past the lock,
    /// and nothing shows before the next unlock.
    struct NavigationMemory {
        /// The account the place belongs to: another account never inherits it.
        var slot: String
        var selectedItem: ItemRef?
        /// Mac and iPad: the page, the filter, the searches and the item, as the last system lock
        /// found them (nil on the iPhone, whose tabs record their own place).
        var place: BrowsePlace<BrowsePage>?
        #if os(iOS)
        /// The iPhone tabs record their place themselves while the vault is unlocked
        /// (`PhoneTabsView`), and restore it, the selected item included.
        var phoneTab: PhoneTab?
        var phonePaths: [PhoneTab: [PhoneRoute]] = [:]
        #endif
    }

    /// The item can still be shown: in the session and not in a hidden vault.
    func canRestore(_ ref: ItemRef) -> Bool {
        session.stillShows(item: ref.itemID, vault: ref.vaultID)
    }

    /// Before a lock empties the navigation: a lock of the system keeps the place, a lock asked for
    /// drops it. Then no item stays on screen. Nothing is kept of an account that is locked already.
    func settlePlace(_ reason: LockReason) {
        switch reason {
        case .user:
            forgetPlace()
            selection = .all
            page = .items
        case .system where session.state == .unlocked:
            rememberPlace(slot: accounts.activeSlot)
        case .system:
            break
        }
        // Reset by the next unlock: a second lock (sleep after the screen lock) finds nothing to keep.
        placeSettled = true
        resetNavigation()
    }

    /// The next unlock starts from the first page: a lock asked for, another account, an account
    /// taken off the device.
    func forgetPlace() {
        navigationMemory = nil
        listSearch = ""
        homeSearch = ""
    }

    private func rememberPlace(slot: String) {
        if navigationMemory?.slot != slot { navigationMemory = NavigationMemory(slot: slot) }
        navigationMemory?.selectedItem = selectedItem
        navigationMemory?.place = BrowsePlace(
            page: page, filter: selection,
            item: selectedItem.map { .init(vaultID: $0.vaultID, itemID: $0.itemID) },
            listSearch: listSearch, homeSearch: homeSearch,
            flagged: watchtowerFilter.map { .init(title: $0.title, itemIDs: $0.itemIDs, check: $0.check) })
    }

    /// The place of the last system lock comes back, as far as the vault still holds it, unless a
    /// link or a route chose another one. The iPhone tabs restore their own stacks, the item with
    /// them (`PhoneTabsView`).
    func restorePlace() {
        placeSettled = false
        guard let memory = navigationMemory, memory.slot == accounts.activeSlot else {
            navigationMemory = nil
            return
        }
        #if os(iOS)
        if memory.phoneTab != nil { return }
        #endif
        // Used once: a later unlock must not bring back an older place.
        navigationMemory = nil
        guard selectedItem == nil, browseReveal == nil, newItemDraft == nil,
            let place = memory.place?.stillShown(in: session)
        else { return }
        // The filter first: it ends a Watchtower list, and the page empties the search it leaves.
        selection = place.filter
        page = place.page
        listSearch = place.listSearch
        homeSearch = place.homeSearch
        watchtowerFilter = place.flagged.map {
            WatchtowerListFilter(title: $0.title, itemIDs: $0.itemIDs, check: $0.check)
        }
        selectedItem = place.item.map { ItemRef(vaultID: $0.vaultID, itemID: $0.itemID) }
    }

    /// The main window's content is back on screen: it may have been closed at the last unlock.
    func rootAppeared() {
        if session.state == .unlocked { restorePlace() }
    }

    /// Drops every item-bearing navigation state (the new item's draft holds typed values).
    /// Also run when the session leaves `unlocked` on its own (auto-lock, background, failure).
    func resetNavigation() {
        dropToasts()
        selectedItem = nil
        presentedDocument = nil
        watchtowerFilter = nil
        watchtower.clear()
        cryptoWatch.clear()
        editing = false
        editOnOpen = nil
        newItemDraft = nil
        // The scan holds the MRZ and the read: never kept past a lock.
        scanRequest = nil
        scanAfterSheet = nil
        draftAfterScan = nil
        editorDirty = false
        pendingDiscard = nil
        dropAfterSave()
        answerQuit(false)
        showNewItemPicker = false
        showImport = false
        showDeviceSetup = false
        showRestore = false
        showHostDevice = false
        // The offer holds the typed password: never kept past a lock.
        biometricOffer = nil
        showSettings = false
        showGenerator = false
        browseReveal = nil
        totpPasswordRequest = nil
        // The accounts hold their secrets: never kept past a lock (a link still waiting for the
        // unlock is dropped by `dropPendingOtpLink`).
        otpLinkRequest = nil
        showOtpScanner = false
    }

    /// Changes a local setting and restarts the auto-lock clock (a new delay applies from now).
    func updateSettings(_ change: (VaultSettings) -> Void) {
        change(settings)
        settingsChanged()
    }

    /// Changes the account profile on every device (`VaultSession.setProfile`), shown here at once.
    func setProfile(name: String, photo: Data?) {
        session.setProfile(name: name, photo: photo)
        settingsChanged()
    }

    /// A setting changed through the session (biometrics, device mode): redraws the settings pages.
    func settingsChanged() {
        settingsRevision &+= 1
        session.noteActivity()
    }

    // MARK: - AutoFill

    /// Reads the provider state. When it turns on, the identities are published again: refreshes made
    /// while the provider was off were dropped by the system store.
    func refreshAutoFillStatus() async {
        let enabled = await providerEnabled()
        let turnedOn = enabled && autofillEnabled != true
        autofillEnabled = enabled
        if turnedOn { session.refreshAutofillIdentities() }
        await refreshSafariExtensionState()
    }

    // MARK: - Safari extension setup (MS-02, IOSSAF-13)

    /// The Safari extension: on or off on the Mac (Safari says), answered here once or not yet on
    /// iOS (a pairing it stored); nil while read or unknown. Read with the provider state.
    private(set) var safariExtensionOn: Bool?

    func refreshSafariExtensionState() async {
        #if DEBUG && os(macOS)
        // Offscreen snapshots use demo data, not the Mac's Safari extension state.
        if DemoData.snapshotFolder != nil { return }
        #endif
        safariExtensionOn = await SafariExtensionSetup.isEnabled()
    }

    /// This device's choice (the extension is per device): the setup card closed for good.
    static let safariSetupCardDismissedKey = "safariSetupCardDismissed"
    private(set) var safariSetupCardDismissed = UserDefaults.standard.bool(forKey: AppModel.safariSetupCardDismissedKey)

    /// The one-time Safari card: off or not seen yet, not closed, and never over the AutoFill one.
    var showsSafariSetupCard: Bool {
        !showsAutoFillTip && SafariSetup.showsCard(dismissed: safariSetupCardDismissed, extensionOn: safariExtensionOn)
    }

    func dismissSafariSetupCard() {
        safariSetupCardDismissed = true
        UserDefaults.standard.set(true, forKey: Self.safariSetupCardDismissedKey)
    }

    /// "Activer Cleon": the system prompt, then the state is read again.
    func requestAutoFillActivation() async {
        #if DEBUG
        // Demo data: the in-memory store stands for the system, nothing is asked.
        if let demo = session.environment.identityStore as? InMemoryIdentityStore {
            demo.enabled = true
            await refreshAutoFillStatus()
            return
        }
        #endif
        // The system prompt does not always show (already asked within 10 s, or macOS keeps the
        // choice in System Settings): when the provider is still off, open that page instead of
        // leaving the button without effect.
        let enabled = await AutoFillStatus.requestActivation()
        if !enabled, !(await AutoFillStatus.isEnabled()) {
            await AutoFillStatus.openProviderSettings()
        }
        await refreshAutoFillStatus()
    }

    /// The tip card of Accueil and of the sidebar: while the provider is off, until closed once.
    var showsAutoFillTip: Bool {
        _ = settingsRevision
        return autofillEnabled == false && !settings.autofillTipDismissed
    }

    func dismissAutoFillTip() {
        updateSettings { $0.autofillTipDismissed = true }
    }

    private func providerEnabled() async -> Bool {
        #if DEBUG
        if let demo = session.environment.identityStore as? InMemoryIdentityStore { return await demo.isEnabled() }
        #endif
        return await AutoFillStatus.isEnabled()
    }

    // MARK: - Navigation guarded by the editor

    /// What would replace an editor with unsaved changes.
    enum GuardedAction: Equatable {
        case lock
        /// Every account of the device (multi-account spec M3).
        case lockAll
        /// Shows another account of the device.
        case switchAccount(String)
        /// A result of the "All accounts" search: its account, then the item.
        case revealInAccount(String, ItemRef)
        case select(ItemRef?)
        case newItem(FfiItemType)
        /// "Scanner" in the new item sheet: the passport scan flow, for a new item.
        case scanDocument
        /// A deep link to an item: shown in the full list (iPhone: the Éléments tab).
        case reveal(ItemRef)
        /// A full page of the sidebar (Watchtower, Doublons, Profil...), in place of list and detail.
        case page(BrowsePage)
        /// An item filter of the sidebar: the list (and detail) of that filter.
        case showItems(ItemFilter)
        /// An item opened from a page (Mac Home's favorites): the full list, then the item.
        case open(ItemRef)
        /// Quit the app (Mac, ⌘Q).
        case quit
    }

    /// An item editor (existing or new item) is on screen.
    var isEditing: Bool { editing || newItemDraft != nil }

    /// Runs the action, or asks first when it would drop a dirty draft (rule of Task 13).
    func perform(_ action: GuardedAction) {
        // A save asked by an earlier confirmation no longer decides what happens next.
        dropAfterSave()
        if isEditing, editorDirty {
            if case .select(let ref) = action, ref == selectedItem, newItemDraft == nil { return }
            if case .page(let target) = action, target == page { return }
            if case .showItems(let filter) = action, page == .items, filter == selection, watchtowerFilter == nil {
                return
            }
            pendingDiscard = action
            return
        }
        apply(action)
    }

    /// "Continuer l'édition" in the confirmation (or the dialog dismissed): nothing happens, and a
    /// waiting ⌘Q is cancelled.
    func keepEditing() {
        guard let action = pendingDiscard else { return }
        pendingDiscard = nil
        if action == .quit { answerQuit(false) }
    }

    /// "Abandonner" in the confirmation.
    func confirmDiscard() {
        guard let action = pendingDiscard else { return }
        pendingDiscard = nil
        apply(action)
    }

    /// "Enregistrer" in the confirmation: asks the editor on screen to save; the action follows a
    /// successful save (`editorSaveFinished`).
    func saveThenContinue() {
        guard let action = pendingDiscard else { return }
        pendingDiscard = nil
        afterSave = action
        saveRequest &+= 1
    }

    /// The editor's save ended. Saved: the action waiting on it runs; failed: it is dropped and the
    /// user stays in the editor, which shows the error.
    func editorSaveFinished(saved: Bool) {
        guard let action = afterSave else { return }
        afterSave = nil
        if saved {
            editorDirty = false
            apply(action)
        } else if action == .quit {
            answerQuit(false)
        }
    }

    /// The editor left the screen: a save it was asked for no longer leads anywhere.
    func editorDisappeared() {
        dropAfterSave()
    }

    /// Forgets the action waiting on a save; a waiting ⌘Q is cancelled.
    private func dropAfterSave() {
        guard let action = afterSave else { return }
        afterSave = nil
        if action == .quit { answerQuit(false) }
    }

    /// Answers a ⌘Q left waiting (`.terminateLater`); does nothing when none waits.
    private func answerQuit(_ quit: Bool) {
        #if os(macOS)
        guard quitReplyPending else { return }
        quitReplyPending = false
        if quit { quitConfirmed = true }
        NSApplication.shared.reply(toApplicationShouldTerminate: quit)
        #endif
    }

    /// What a guarded action waits on, for the confirmation's destructive button.
    var discardButtonTitle: LocalizedStringKey {
        switch pendingDiscard {
        case .lock, .lockAll: "Abandonner et verrouiller"
        case .quit: "editor.unsaved.discardAndQuit"
        default: "editor.unsaved.discard"
        }
    }

    private func apply(_ action: GuardedAction) {
        switch action {
        case .lock:
            // The user's own lock: Face ID must not open the vault again by itself.
            if session.state == .unlocked { biometricAutoPrompt.userWillLock() }
            lock()
        case .lockAll:
            if session.state == .unlocked { biometricAutoPrompt.userWillLock() }
            lockAll(.user)
        case .switchAccount(let slot):
            switchAccount(to: slot)
        case .revealInAccount(let slot, let ref):
            switchAccount(to: slot)
            if session.state == .unlocked { apply(.reveal(ref)) } else { pendingRoute = .link(.item(vaultID: ref.vaultID, itemID: ref.itemID)) }
        case .select(let ref):
            newItemDraft = nil
            if ref != selectedItem { editing = false }
            editorDirty = false
            selectedItem = ref
        case .newItem(let type):
            startNewItem(type)
        case .scanDocument:
            startScan()
        case .reveal(let ref):
            newItemDraft = nil
            showNewItemPicker = false
            showSettings = false
            showGenerator = false
            editing = false
            editorDirty = false
            // The list that holds it (split view), so `keepSelection` does not drop it.
            let summary = session.summaries.first { $0.id == ref.itemID && $0.vaultId == ref.vaultID }
            if let summary, !selection.matches(summary) {
                selection = summary.trashedAt != nil ? .trash : summary.archived ? .archive : .all
            }
            page = .items
            watchtowerFilter = nil
            browseReveal = .item(ref)
            selectedItem = ref
        case .page(let target):
            newItemDraft = nil
            editing = false
            editorDirty = false
            page = target
        case .showItems(let filter):
            newItemDraft = nil
            editing = false
            editorDirty = false
            showItems(filter)
        case .open(let ref):
            newItemDraft = nil
            editing = false
            editorDirty = false
            showItems(.all)
            selectedItem = ref
        case .quit:
            #if os(macOS)
            if quitReplyPending {
                answerQuit(true)
            } else {
                quitConfirmed = true
                NSApplication.shared.terminate(nil)
            }
            #endif
        }
    }

    /// The items of a sidebar filter, list and detail on screen (sidebar rows, Développeur's
    /// "Voir mes clés SSH").
    func showItems(_ filter: ItemFilter) {
        selection = filter
        watchtowerFilter = nil
        page = .items
    }

    /// "Voir les éléments" of a Watchtower card: every item of the visible vaults that the check
    /// flagged, in the full list. `check` is the card's site check (`WatchtowerCard.siteCheck`):
    /// its rows then carry the setup button.
    func showWatchtowerItems(title: String, itemIDs: Set<String>, check: String? = nil) {
        selection = .all
        watchtowerFilter = WatchtowerListFilter(title: title, itemIDs: itemIDs, check: check)
        page = .items
        if let ref = selectedItem, !itemIDs.contains(ref.itemID) { perform(.select(nil)) }
    }

    /// The list's rows, narrowed to the Watchtower items when a card asked for them.
    func applyWatchtowerFilter(_ items: [FfiItemSummary]) -> [FfiItemSummary] {
        guard let filter = watchtowerFilter else { return items }
        return items.filter { filter.itemIDs.contains($0.id) }
    }

    /// iPhone (tabs): the vault whose list is open in the visible tab, set by `PhoneTabsView`.
    var phoneBrowsedVault: String?

    /// The vault of a new item: the vault shown in the list (iPhone: the vault list open in the
    /// visible tab), else the first visible one.
    var vaultForNewItem: String? {
        if let id = phoneBrowsedVault, session.vaults.contains(where: { $0.id == id }) { return id }
        if case .vault(let id) = selection, session.vaults.contains(where: { $0.id == id }) { return id }
        return session.vaults.first?.id
    }

    private func startNewItem(_ type: FfiItemType) {
        guard let vaultID = vaultForNewItem else { return }
        page = .items
        do {
            let item = try session.newItem(type: type, vaultID: vaultID)
            editing = false
            editorDirty = false
            newItemDraft = ItemDraft(item: item)
        } catch {
            Self.log.error("new item not created")
        }
    }

    /// "Scanner": the scan flow opens once the new item sheet it came from has gone.
    private func startScan() {
        guard let vaultID = vaultForNewItem else { return }
        let fromSheet = showNewItemPicker || newItemDraft != nil
        showNewItemPicker = false
        newItemDraft = nil
        editing = false
        editorDirty = false
        page = .items
        let request = ScanRequest(target: .new(vaultID: vaultID))
        if fromSheet {
            scanAfterSheet = request
        } else {
            scanRequest = request
        }
    }

    /// The iPhone's new item sheet has gone: the scan it asked for comes up now.
    func newItemSheetDismissed() {
        guard let request = scanAfterSheet else { return }
        scanAfterSheet = nil
        guard session.state == .unlocked else { return }
        scanRequest = request
    }

    /// "Scanner la puce" in a passport's detail: the scan flow merges the read into it.
    func scanChip(of item: FfiItem) {
        guard item.itemType == .passport, scanRequest == nil else { return }
        scanRequest = ScanRequest(target: .merge(item))
    }

    /// The scan flow closed: shows the saved item, if any.
    func finishScan(_ saved: FfiItem?) {
        scanRequest = nil
        guard let saved else { return }
        scanRevision &+= 1
        selectedItem = ItemRef(vaultID: saved.vaultId, itemID: saved.id)
        documents.paperSaved(saved, session: primarySession)
    }

    /// "Présenter": the paper full screen, over whatever shows.
    func presentDocument(_ ref: ItemRef) {
        guard session.state == .unlocked else { return }
        presentedDocument = ref
    }

    /// "Garder les données de la MRZ" (no chip, or no NFC): the passport made from the MRZ opens in
    /// the new item editor, once the scan has gone.
    func editScannedDraft(_ item: FfiItem) {
        draftAfterScan = item
        scanRequest = nil
    }

    /// The scan flow has gone: the MRZ-only passport it handed over opens in the editor now.
    func scanCoverDismissed() {
        guard let item = draftAfterScan else { return }
        draftAfterScan = nil
        guard session.state == .unlocked else { return }
        editing = false
        editorDirty = false
        newItemDraft = ItemDraft(item: item)
    }

    /// The new item's editor closed: shows the saved item, or what was shown before.
    func finishNewItem(_ saved: FfiItem?) {
        newItemDraft = nil
        editorDirty = false
        if let saved {
            selectedItem = ItemRef(vaultID: saved.vaultId, itemID: saved.id)
            documents.paperSaved(saved, session: primarySession)
        }
    }

    /// ⌘⌫: the selected item goes to Supprimés récemment (not while editing, not twice).
    var canTrashSelection: Bool {
        guard !isEditing, let ref = selectedItem else { return false }
        return session.summaries.contains { $0.id == ref.itemID && $0.trashedAt == nil }
    }

    func trashSelection() {
        guard canTrashSelection, let ref = selectedItem else { return }
        trash(ref)
    }

    /// No confirmation (the item stays 30 days in Supprimés récemment): a toast says it happened,
    /// with Undo.
    func trash(_ ref: ItemRef) {
        let title = session.summaries.first { $0.id == ref.itemID }?.title ?? ""
        Task {
            do {
                try await session.trash(itemID: ref.itemID, vaultID: ref.vaultID)
                if selectedItem == ref, !isEditing { selectedItem = nil }
                showToast(String(localized: "root.movedToTrash \(title)"), action: .undo {
                    self.restore(ref)
                })
            } catch {
                showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// Back from Supprimés récemment (the Undo of `trash`).
    func restore(_ ref: ItemRef) {
        Task {
            do {
                try await session.restoreItem(itemID: ref.itemID, vaultID: ref.vaultID)
                showToast(String(localized: "item.restored"))
            } catch {
                showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// Archive (swipe on an iPhone list): out of the lists and the suggestions, kept in Archive. A
    /// toast says it happened, with Undo; the Archive list brings it back too.
    func archive(_ ref: ItemRef) {
        setArchived(true, ref)
    }

    func unarchive(_ ref: ItemRef) {
        setArchived(false, ref)
    }

    /// `undoable` false for the Undo itself: no Undo of an Undo.
    private func setArchived(_ archived: Bool, _ ref: ItemRef, undoable: Bool = true) {
        let title = session.summaries.first { $0.id == ref.itemID }?.title ?? ""
        Task {
            do {
                let undo: ToastAction? = undoable
                    ? .undo { self.setArchived(!archived, ref, undoable: false) } : nil
                if archived {
                    try await session.archive(itemID: ref.itemID, vaultID: ref.vaultID)
                    showToast(String(localized: "root.archived \(title)"), action: undo)
                } else {
                    try await session.unarchive(itemID: ref.itemID, vaultID: ref.vaultID)
                    showToast(String(localized: "root.unarchived \(title)"), action: undo)
                }
            } catch {
                showToast(VaultError(error).localizedMessage, kind: .error)
            }
        }
    }

    /// Short notification at the bottom of the window: green check for a success, red for a
    /// failure (shown longer, it has to be read), neutral for information.
    /// `action` adds a button (Undo, Retry): the toast then stays long enough to reach it.
    func showToast(_ text: String, kind: ToastKind = .success, action: ToastAction? = nil) {
        let shown = Toast(text: text, kind: kind, action: action)
        toast = shown
        let seconds: Double = action != nil ? 6 : (kind == .error ? 4 : 2)
        Task {
            try? await Task.sleep(for: .seconds(seconds))
            if toast == shown { toast = nil }
        }
    }

    /// Closes the toast at once (its button was pressed).
    func dismissToast() {
        toast = nil
    }

    /// RX look: marks `shown` as handed to the DesignBridgeKit host and keeps its button here.
    /// False when it was already handed over (the bridge appeared again while it was current).
    func forwardToast(_ shown: Toast) -> Bool {
        guard forwardedToastID != shown.id else { return false }
        forwardedToastID = shown.id
        if let action = shown.action {
            toastActions[shown.id] = action
            toastActionOrder.append(shown.id)
            // The host shows one toast and queues three: older buttons can no longer be reached.
            while toastActionOrder.count > 4 {
                toastActions[toastActionOrder.removeFirst()] = nil
            }
        }
        return true
    }

    /// RX look: runs the button of a forwarded toast, once. Nothing after a lock.
    func runToastAction(_ id: UUID) {
        guard let action = toastActions.removeValue(forKey: id) else { return }
        toastActionOrder.removeAll { $0 == id }
        if toast?.id == id { toast = nil }
        action.handler()
    }

    /// The buttons that act on `owner` (an item editor that closed) go, with what they captured.
    /// A toast still on screen stays as text; its button does nothing.
    func dropToastActions(owner: AnyObject) {
        let id = ObjectIdentifier(owner)
        if toast?.action?.owner == id { toast = nil }
        let gone = toastActions.filter { $0.value.owner == id }.map(\.key)
        for key in gone { toastActions[key] = nil }
        toastActionOrder.removeAll { gone.contains($0) }
    }

    /// Toasts and their buttons never outlive a lock or an account switch.
    private func dropToasts() {
        toast = nil
        toastActions.removeAll()
        toastActionOrder.removeAll()
    }

    /// The list changed (filter, search, remote reload): a selected item that is no longer in it
    /// is dropped, unless its editor is open.
    func keepSelection(in visibleItemIDs: Set<String>) {
        guard !isEditing, let ref = selectedItem, !visibleItemIDs.contains(ref.itemID) else { return }
        perform(.select(nil))
    }

    /// Defaults of the browse screens (list order): the demo's own suite in demo mode.
    static var browseDefaults: UserDefaults {
        #if DEBUG
        if DemoData.requested { return DemoData.defaults }
        #endif
        return .standard
    }

    @ObservationIgnored private var photoCache: (data: Data, image: Image)?

    /// The account photo, decoded once per change of the stored JPEG.
    var profileImage: Image? {
        _ = settingsRevision
        guard let data = settings.profilePhoto else { return nil }
        if let photoCache, photoCache.data == data { return photoCache.image }
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
            let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil)
        else { return nil }
        let image = Image(decorative: cgImage, scale: 1)
        photoCache = (data, image)
        return image
    }

    /// Initials for the account badge ("Camille Durand" gives "CD"), empty without a name.
    var initials: String {
        let words = settings.displayName.split(whereSeparator: { $0.isWhitespace || $0 == "-" })
        return words.prefix(2).compactMap { $0.first.map { String($0).uppercased() } }.joined()
    }
}

#if DEBUG
/// `-OnePassTestIsolation YES` (UI tests, screenshot runs and the Debug item helpers, Debug builds only): the app uses a store
/// in `OnePassUITest` (in the App Group container when there is one, so the AutoFill extension can
/// follow, else in `<tmp>`), the `me.somalabs.onepass.uitest` defaults suite and the
/// `me.somalabs.onepass.uitest` keychain service, never the user's store, settings or Secret Keys.
/// No sync, no widget or watch data, nothing in the system identity store (`UITestIsolation`).
enum TestIsolation {
    static let keychainService = UITestIsolation.keychainService
    static let suiteName = UITestIsolation.suiteName

    /// Also forced by the Debug helpers that create or unlock a fictional account
    /// (`-OnePassDebugItem`, `-OnePassDebugNewItem`, `-OnePassDebugImport`, `-OnePassDebugSeedAccount`): they never touch
    /// the user's store.
    static var isActive: Bool {
        let defaults = UserDefaults.standard
        return defaults.bool(forKey: "OnePassTestIsolation") || defaults.bool(forKey: "OnePassDebugSeedAccount")
            || defaults.string(forKey: "OnePassDebugItem") != nil
            || defaults.string(forKey: "OnePassDebugNewItem") != nil
            || defaults.string(forKey: "OnePassDebugImport") != nil
    }

    static var folder: URL { UITestIsolation.folder(container: .resolve()) }

    static var databaseURL: URL { UITestIsolation.databaseURL(container: .resolve()) }

    /// `UserDefaults` is thread safe; the type is just not marked `Sendable` in this SDK.
    nonisolated(unsafe) static let defaults: UserDefaults = UserDefaults(suiteName: suiteName) ?? .standard

    /// Empties the isolated store, settings and keychain service (both keychains: the file one is
    /// the Debug fallback of an ad hoc signed build).
    static func wipe() {
        // The Secure Enclave key of the test account (biometric unlock), named after its id.
        if let accountID = UserDefaults(suiteName: suiteName)?.string(forKey: "onepass.accountID") {
            let tag = "me.somalabs.onepass.auk.\(accountID)"
            try? SecureEnclaveKeyring(accessGroup: VaultEnvironment.sharedAccessGroup()).deleteKey(tag: tag)
            try? SecureEnclaveKeyring(accessGroup: nil).deleteKey(tag: tag)
        }
        try? FileManager.default.removeItem(at: folder)
        UserDefaults(suiteName: suiteName)?.removePersistentDomain(forName: suiteName)
        for legacy in [false, true] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: keychainService,
            ]
            if !legacy { query[kSecUseDataProtectionKeychain as String] = true }
            SecItemDelete(query as CFDictionary)
        }
    }
}

/// UI tests, with `-OnePassTestIsolation YES` only: `-OnePassUITestReset YES` starts from an empty
/// isolated store (also how a test cleans up after itself: a last launch with it, then terminate).
/// Without isolation it is ignored: the user's store, settings and keychain are never wiped.
/// Returns whether it ran (the caller then empties the identity store of the session).
enum DebugReset {
    @discardableResult
    static func applyIfRequested() -> Bool {
        guard UserDefaults.standard.bool(forKey: "OnePassUITestReset") else { return false }
        guard TestIsolation.isActive else {
            Logger(subsystem: "me.somalabs.onepass", category: "app")
                .error("UI test reset ignored without -OnePassTestIsolation")
            return false
        }
        TestIsolation.wipe()
        return true
    }
}
#endif

/// The first-unlock biometric offer, with the password just typed (needed to wrap the key), in a
/// wipeable buffer (`AppModel.biometricOffer` wipes it when the offer goes away).
struct BiometricOffer: Identifiable {
    let id = UUID()
    let password: SecretBytes
}

/// The full pages of the main window besides the items (sidebar rows above the vaults).
enum BrowsePage: Hashable {
    case items, watchtower, crypto, developer
    /// Doublons possibles (spec 2026-11-03-duplicates): the review page of the sidebar row.
    case duplicates
    /// Profil (spec 2026-11-14-profile-account-security): opened from the account panel.
    case profile
    /// Accueil of the RX look on the Mac (`RXMacHome`), a sidebar row only while the switch is on.
    case home
}

#if os(macOS)
extension AppModel {
    /// True while the RX look is on (read now, not observed).
    static var rxDesignIsOn: Bool {
        browseDefaults.object(forKey: RXDesign.storageKey) as? Bool ?? RXDesign.launchDefault
    }

    /// Réglages in the RX look: the popup inside the main window (`RXMacSettingsPopup`), on
    /// `page` when given (the window is brought forward when `bringWindow`). Returns false while
    /// the look is off: the caller then opens the classic `Settings` window.
    @discardableResult
    func openSettingsInWindow(_ page: SettingsPage? = nil, bringWindow: Bool = false) -> Bool {
        guard Self.rxDesignIsOn else { return false }
        if let page { settingsPageRequest = page }
        showSettings = true
        if bringWindow { mainWindowRequest &+= 1 }
        return true
    }
}
#endif

/// The text of a search field, held by the model in place of the view's own state: the view goes with
/// a lock, and the unlock after a system lock brings the search back (`AppModel.restorePlace`).
@propertyWrapper
struct PlaceSearch: DynamicProperty {
    @Environment(AppModel.self) private var model
    private let search: ReferenceWritableKeyPath<AppModel, String>

    init(_ search: ReferenceWritableKeyPath<AppModel, String>) {
        self.search = search
    }

    var wrappedValue: String {
        get { model[keyPath: search] }
        nonmutating set { model[keyPath: search] = newValue }
    }

    var projectedValue: Binding<String> { Bindable(model)[dynamicMember: search] }
}

/// The items a Watchtower card shows in the list, under the card's title.
struct WatchtowerListFilter: Equatable {
    var title: String
    var itemIDs: Set<String>
    /// `missing_2fa` or `passkey_available` for the site cards (rows show `SiteSetupButton`), else nil.
    var check: String?
}

extension AppModel {
    /// Opens the account's encrypted watch file and reads the wallets' public data from the core.
    /// No network: a refresh is the Crypto screen's to ask for.
    func prepareCryptoWatch() async {
        guard session.state == .unlocked, let store = session.cryptoWatchStore else { return }
        cryptoWatch.open(store: store)
        #if DEBUG
        DemoCrypto.installIfRequested(cryptoWatch)
        #endif
        await cryptoWatch.loadTargets(from: session)
    }
}

/// Why the Travel Mode sheet opens from the suggestion card.
enum TravelSheetRequest: String, Identifiable {
    /// "Oui": straight to the confirmation.
    case enter
    /// "De retour ?": the page, with "Désactiver".
    case exit
    /// "Oui" on a flight found in the calendar: the trip editor, prefilled.
    case tripFromCalendar
    var id: String { rawValue }
}
