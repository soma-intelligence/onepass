#if DEBUG
import CryptoKit
import Foundation
import LocalAuthentication
import VaultKit
import os
#if os(iOS)
import UIKit
#endif

/// `-OnePassDemoData YES` (Debug builds only): a demonstration account in a temporary database,
/// with fictional items of the 26 types in three vaults (Personnel, Projet Atlas, Famille), a few
/// tags and favorites, one archived item and one trashed item. Master password `demo-onepass-2026`.
/// Nothing touches the real store, settings or keychain: the database lives in a fresh temporary
/// folder, the settings in their own defaults suite, the Secret Key in an in-memory keychain.
///
/// - `-OnePassDemoOnboarding YES`: no account is made; the onboarding v2 runs on the empty demo
///   store, with a fictional export on its import step.
/// - `-OnePassDemoICloudKey YES`: the Secret Key has a copy in an in-memory iCloud Keychain, as on a
///   personal device (the Emergency Kit step then offers "Plus tard").
/// - `-OnePassDemoItem <title>`: selects that item once the data is there.
/// - `-OnePassDebugEdit YES`: also opens its editor.
/// - `-OnePassDemoLocked YES`: locks once the data is there (lock screen captures).
/// - `-OnePassDemoAccountMissing YES`: "Le compte a disparu du stockage" and its recovery actions.
/// - `-OnePassDemoAccountChanged YES`: the "Le compte iCloud a changé" banner.
/// - `-OnePassDemoLandscape YES` (iPad): asks the window scene for landscape (refused by the
///   system in the iPadOS 26 windowing modes; kept for full-screen setups).
/// - `-OnePassDemoSidebar YES` (iPad): shows the sidebar once the split view is on screen.
/// - Biometric unlock is enrolled with a simulated Secure Enclave (`DemoEnclaveKeyring`, memory only):
///   the lock screen shows its button even in an unsigned build. `-OnePassDemoBiometrics NO` leaves
///   it off; `-OnePassDemoNoAutoBiometrics YES` skips the automatic attempt of the lock screen
///   (captures); `-OnePassDemoBiometricOffer YES` stays unlocked and shows the first-unlock offer.
/// - `-OnePassDemoHostDevice YES` (Mac): opens "Configurer un appareil…" once the data is there.
/// - Crypto wallets with watch data and recorded balances (DemoCrypto); `-OnePassDemoCrypto NO`
///   leaves them unwatched.
/// - `-OnePassSnapshot <folder>` (Mac): implies the demo data, renders the window into PNGs, quits.
/// - `-OnePassDemoSecondAccount YES`: also a business account "Atelier Atlas" (orange, work domain
///   `atlas.exemple.fr`, same demo password) next to the personal one, locked;
///   `-OnePassDemoUnifiedSearch YES` turns the search over all accounts on;
///   `-OnePassDemoShowWork YES` shows the business account (locked); `-OnePassDemoAddAccount YES`
///   opens "Ajouter un compte".
/// - `-OnePassDemoBulkItems <n>`: n more fictional logins (a large vault for measurements).
/// - `-OnePassDemoOrg YES`: Réglages > Organisation shows a made-up organisation in memory
///   (`DemoOrgBackend`, no server): the demo account is its owner, with members and a join request.
///   `-OnePassDemoOrg join`: the demo account is a member waiting for its administrator (join code).
///   On the Mac, `-OnePassSnapshotOnly organisation` renders that page, light then dark.
enum DemoData {
    static let password = "demo-onepass-2026"
    static let displayName = "Camille Durand"
    static let log = Logger(subsystem: "me.somalabs.onepass", category: "demo")
    private static let suiteName = "me.somalabs.onepass.demo"
    private static let folderPrefix = "OnePassDemo-"

    /// Settings and list order of the demo, never the real ones. Reset once per launch.
    /// `UserDefaults` is thread safe; the type is just not marked `Sendable` in this SDK.
    nonisolated(unsafe) static let defaults: UserDefaults = {
        guard let suite = UserDefaults(suiteName: suiteName) else { return .standard }
        suite.removePersistentDomain(forName: suiteName)
        return suite
    }()

    static var requested: Bool {
        UserDefaults.standard.bool(forKey: "OnePassDemoData") || snapshotFolder != nil
    }

    static var snapshotFolder: String? {
        #if os(macOS)
        UserDefaults.standard.string(forKey: "OnePassSnapshot")
        #else
        nil
        #endif
    }

    /// Where the PNGs go: the folder asked for when the sandbox lets the app write there, else
    /// `<container>/tmp/OnePassSnapshot` (`~/Library/Containers/me.somalabs.onepass/Data/tmp/...`).
    static var snapshotOutput: URL? {
        guard let folder = snapshotFolder else { return nil }
        let manager = FileManager.default
        let asked = URL(fileURLWithPath: folder, isDirectory: true)
        try? manager.createDirectory(at: asked, withIntermediateDirectories: true)
        if manager.isWritableFile(atPath: asked.path) { return asked }
        let fallback = manager.temporaryDirectory.appendingPathComponent("OnePassSnapshot", isDirectory: true)
        try? manager.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    /// A fresh temporary store each launch; folders of previous runs are removed first.
    static func environment() -> VaultEnvironment {
        let manager = FileManager.default
        let tmp = manager.temporaryDirectory
        // Only demo stores older than a day: another demo run may still be using a recent one.
        let dayAgo = Date().addingTimeInterval(-86_400)
        for name in (try? manager.contentsOfDirectory(atPath: tmp.path)) ?? [] where name.hasPrefix(folderPrefix) {
            let url = tmp.appendingPathComponent(name, isDirectory: true)
            let created = (try? manager.attributesOfItem(atPath: url.path)[.creationDate]) as? Date
            if let created, created < dayAgo { try? manager.removeItem(at: url) }
        }
        let folder = tmp.appendingPathComponent(folderPrefix + UUID().uuidString, isDirectory: true)
        try? manager.createDirectory(at: folder, withIntermediateDirectories: true)

        let defaults = Self.defaults
        // Site icons on, as in a fresh install: the items with a real public site (Forge Atlas on
        // github.com) show its icon, the fictional `exemple.fr` ones keep their letter tile.
        defaults.set(true, forKey: "onepass.siteIconsEnabled")
        // `-OnePassDemoAccountMissing YES`: the settings name an account the empty store lacks, which
        // is how "Le compte a disparu du stockage" shows (no seeding then).
        if UserDefaults.standard.bool(forKey: "OnePassDemoAccountMissing") {
            defaults.set("0192f3a4b5c6d7e8f9a0b1c2d3e4f5a6", forKey: "onepass.accountID")
            defaults.set(displayName, forKey: "onepass.displayName")
        }
        let keychain = InMemoryKeychain()
        let clock = SystemClock()
        var environment = VaultEnvironment(
            databaseURL: folder.appendingPathComponent("vault.sqlite"),
            keychain: keychain,
            biometrics: BiometricUnlock(keyring: DemoEnclaveKeyring(), keychain: keychain, clock: clock),
            settings: VaultSettings(defaults: defaults),
            sync: NoSync(),
            clock: clock,
            pasteboard: SystemPasteboard(),
            presence: DemoPresenceChecker(),
            // Never the system identity store: the demo's fictional Logins stay out of QuickType.
            // Off at launch, so the AutoFill tip card shows; "Activer" turns it on in memory.
            identityStore: InMemoryIdentityStore(enabled: false))
        if UserDefaults.standard.bool(forKey: "OnePassDemoICloudKey") {
            environment.syncedSecretKeys = InMemorySyncedSecretKeys()
        }
        return environment
    }
}

/// Demo stand-in for the Secure Enclave: an AES key per tag, in memory only, gone at quit. Opening
/// asks the real Touch ID or Face ID when the device has one (the system sheet shows), otherwise
/// it succeeds after a short pause (Simulator, Mac without Touch ID). Never used outside the demo.
final class DemoEnclaveKeyring: EnclaveKeyring {
    private let keys = OSAllocatedUnfairLock<[String: SymmetricKey]>(initialState: [:])

    var isAvailable: Bool { true }

    func createKey(tag: String, allowWatch: Bool) throws {
        keys.withLock { $0[tag] = SymmetricKey(size: .bits256) }
    }

    func encrypt(_ data: Data, tag: String) throws -> Data {
        guard let key = keys.withLock({ $0[tag] }) else { throw EnclaveError.keyInvalidated }
        guard let sealed = try AES.GCM.seal(data, using: key).combined else { throw EnclaveError.failed(code: -1) }
        return sealed
    }

    func decrypt(_ data: Data, tag: String, prompt: String) async throws -> Data {
        guard let key = keys.withLock({ $0[tag] }) else { throw EnclaveError.keyInvalidated }
        try await DemoBiometry.confirm(prompt: prompt)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key)
    }

    func deleteKey(tag: String) throws {
        _ = keys.withLock { $0.removeValue(forKey: tag) }
    }
}

/// Reprompt of the demo items: the same real-or-simulated biometric check.
struct DemoPresenceChecker: PresenceChecker {
    func confirm(prompt: String) async -> Bool {
        (try? await DemoBiometry.confirm(prompt: prompt)) != nil
    }
}

enum DemoBiometry {
    /// The real biometric sheet when there is one; a short pause standing for it otherwise.
    static func confirm(prompt: String) async throws {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            try await Task.sleep(for: .milliseconds(600))
            return
        }
        do {
            _ = try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: prompt)
        } catch let error as LAError {
            switch error.code {
            case .userCancel, .appCancel, .systemCancel: throw EnclaveError.cancelled
            case .userFallback: throw EnclaveError.userFallback
            case .biometryLockout: throw EnclaveError.biometryLockout
            default: throw EnclaveError.failed(code: Int32(error.errorCode))
            }
        }
    }
}

/// Progress lines for the snapshot run (no value of any field), in `<folder>/trace.txt`.
enum DemoTrace {
    static func log(_ format: String, _ args: any CVarArg...) {
        guard let folder = DemoData.snapshotOutput else { return }
        let line = String(format: format, arguments: args) + "\n"
        let url = folder.appendingPathComponent("trace.txt")
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile()
            handle.write(Data(line.utf8))
            try? handle.close()
        } else {
            try? Data(line.utf8).write(to: url)
        }
    }
}

extension AppModel {
    func seedDemoData() {
        DemoTrace.log("demo: state %@", String(describing: session.state))
        guard session.state == .noAccount else {
            demoPreparing = false
            return
        }
        let defaults = UserDefaults.standard
        // `-OnePassDemoOnboarding YES`: the demo store stays empty and the onboarding runs on it,
        // its import step offering a fictional export (`OnboardingDemoExport`).
        if defaults.bool(forKey: "OnePassDemoOnboarding") {
            demoPreparing = false
            return
        }
        Task {
            do {
                _ = try await session.createAccount(
                    password: DemoData.password, displayName: DemoData.displayName, mode: .personal)
                onboardingInProgress = false
                DemoTrace.log("demo: account created")
                try await DemoSeeder(session: session).run()
                DemoTrace.log("demo: %d items", session.summaries.count)
                if let title = defaults.string(forKey: "OnePassDemoItem"),
                    let summary = session.summaries.first(where: { $0.title == title })
                {
                    selectedItem = ItemRef(vaultID: summary.vaultId, itemID: summary.id)
                    editing = defaults.bool(forKey: "OnePassDebugEdit")
                }
                // Simulated Secure Enclave (memory only): the lock screen offers biometric unlock.
                if defaults.bool(forKey: "OnePassDemoBiometricOffer") {
                    offerBiometrics(password: SecretBytes(utf8: DemoData.password))
                } else if defaults.object(forKey: "OnePassDemoBiometrics") == nil
                    || defaults.bool(forKey: "OnePassDemoBiometrics")
                {
                    try? await session.enrollBiometrics(password: DemoData.password)
                    DemoTrace.log("demo: biometrics %@", session.canUseBiometrics ? "on" : "off")
                }
                if defaults.bool(forKey: "OnePassDemoSecondAccount") { try await seedSecondDemoAccount() }
                // `-OnePassDemoSharing YES [-OnePassDemoRecoveryAlert YES]`: the sharing screens.
                if defaults.bool(forKey: "OnePassDemoSharing") { showDemoSharing() }
                if let org = defaults.string(forKey: "OnePassDemoOrg"), org != "NO" { showDemoOrg(org) }
                demoPreparing = false
                if defaults.bool(forKey: "OnePassDemoLocked") { lock() }
                // `-OnePassDemoAccountChanged YES`: the "Le compte iCloud a changé" banner.
                if defaults.bool(forKey: "OnePassDemoAccountChanged") { debugSetSyncStatus(.accountChanged) }
                #if os(iOS) || os(visionOS)
                // Screenshots: `-OnePassDemoSettings YES [-OnePassDemoSettingsPage security]`.
                showSettings = defaults.bool(forKey: "OnePassDemoSettings")
                #endif
                #if os(iOS)
                if defaults.bool(forKey: "OnePassDemoLandscape") {
                    for case let scene as UIWindowScene in UIApplication.shared.connectedScenes {
                        scene.requestGeometryUpdate(.iOS(interfaceOrientations: .landscapeLeft)) { error in
                            NSLog("OnePassDemo rotation refused: %@", error.localizedDescription)
                        }
                    }
                }
                #endif
                #if os(macOS)
                if defaults.bool(forKey: "OnePassDemoHostDevice") { showHostDevice = true }
                if let folder = DemoData.snapshotOutput { await Snapshot.run(model: self, directory: folder) }
                #endif
            } catch {
                DemoTrace.log("demo: seeding failed: %@", String(describing: VaultError(error)))
                // In the system log too: a half-seeded demo is otherwise silent on iOS.
                DemoData.log.error("demo seeding failed: \(String(describing: VaultError(error)), privacy: .public)")
                onboardingInProgress = false
                demoPreparing = false
                #if os(iOS) || os(visionOS)
                // The settings captures need no items.
                showSettings = defaults.bool(forKey: "OnePassDemoSettings")
                #endif
            }
        }
    }
}

extension AppModel {
    /// Sharing screens without a mailbox (sharing plan 4): a fixed snapshot, never refreshed.
    /// "Projet Atlas" is shared by this account (Camille in Write, Léo by link in Read), "Famille"
    /// is shared with it in Read, one invitation waits, and the family has one organizer.
    fileprivate func showDemoSharing() {
        let atlas = session.vaults.first { $0.meta.name == "Projet Atlas" }?.id ?? ""
        let family = session.vaults.first { $0.meta.name == "Famille" }?.id ?? ""
        let me = "demo-me", camille = "demo-camille", leo = "demo-leo"
        let now = Int64(Date().timeIntervalSince1970)
        var snapshot = SharingSnapshot()
        snapshot.contacts = [
            FfiContact(
                accountId: camille, nameLocal: "Camille Durand", level: .verified, state: .active,
                verifiedAt: now - 86_400, safetyNumber: "48213 90577 11640 32098 75521 60034"),
            FfiContact(
                accountId: leo, nameLocal: "Léo Martin", level: .link, state: .active,
                verifiedAt: 0, safetyNumber: "17702 64390 22815 90476 31158 84203"),
        ]
        snapshot.sharedVaults = [
            FfiSharedVault(
                vaultId: atlas, name: "Projet Atlas", role: .manage, owner: true, generation: 1,
                members: [
                    FfiMember(accountId: me, nameLocal: "", role: .manage, owner: true, level: .verified, keysChanged: false, keyPending: false),
                    FfiMember(accountId: camille, nameLocal: "Camille Durand", role: .write, owner: false, level: .verified, keysChanged: false, keyPending: false),
                    FfiMember(accountId: leo, nameLocal: "Léo Martin", role: .read, owner: false, level: .link, keysChanged: false, keyPending: false),
                ],
                identityPending: false, mcpHidden: false),
            FfiSharedVault(
                vaultId: family, name: "Famille", role: .read, owner: false, generation: 1,
                members: [
                    FfiMember(accountId: camille, nameLocal: "Camille Durand", role: .manage, owner: true, level: .verified, keysChanged: false, keyPending: false),
                    FfiMember(accountId: me, nameLocal: "", role: .read, owner: false, level: .verified, keysChanged: false, keyPending: false),
                ],
                identityPending: false, mcpHidden: false),
        ]
        snapshot.shareInvites = [
            FfiShareInvite(id: "demo-invite", vaultNameHint: "Vacances", fromNameLocal: "Camille Durand", role: .write, serverHost: "somalabs.me")
        ]
        snapshot.family = FfiFamily(
            familyId: "demo-family",
            members: [
                FfiFamilyMember(accountId: me, nameLocal: "", role: .organizer, level: .verified, keysChanged: false),
                FfiFamilyMember(accountId: camille, nameLocal: "Camille Durand", role: .member, level: .verified, keysChanged: false),
            ],
            vaults: [family], iAmOrganizer: true, needsSecondOrganizer: true)
        snapshot.seenByFormerMembers = Set(session.summaries.filter { $0.vaultId == atlas }.prefix(2).map(\.id))
        let alerts = UserDefaults.standard.bool(forKey: "OnePassDemoRecoveryAlert")
            ? [FfiRecoveryAlert(enrollmentId: "demo-enrollment", organizerNameLocal: "Camille Durand", releaseAfter: now + 3 * 86_400)]
            : []
        session.showDemoSharing(snapshot, alerts: alerts)
    }

    /// A second, business account on the same device: its own store, keyset and Secret Key.
    fileprivate func seedSecondDemoAccount() async throws {
        let slot = try accounts.beginAdding(kind: .business, label: "Atelier Atlas", color: .orange)
        guard let work = accounts.session(for: slot) else { return }
        _ = try await work.createAccount(
            password: DemoData.password, displayName: DemoData.displayName, mode: .personal)
        try accounts.finishAdding(slot)
        try accounts.update(slot, label: "Atelier Atlas", color: .orange, workDomains: ["atlas.exemple.fr"])
        try await DemoSeeder(session: work).runWork()
        if UserDefaults.standard.bool(forKey: "OnePassDemoUnifiedSearch") { try accounts.setUnifiedSearch(true) }
        accounts.lock(slot)
        if UserDefaults.standard.bool(forKey: "OnePassDemoShowWork") { switchAccount(to: slot) }
        showAddAccount = UserDefaults.standard.bool(forKey: "OnePassDemoAddAccount")
        DemoTrace.log("demo: second account %@", slot)
    }
}

/// Writes the fictional items. Every value is made up (`exemple.fr`, Camille Durand, Projet Atlas);
/// only a site URL points at a real public site where one is natural (the code forge on GitHub).
@MainActor
private struct DemoSeeder {
    let session: VaultSession

    func run() async throws {
        guard let personal = session.vaults.first?.id else { return }
        try await session.createVault(
            FfiVaultMeta(name: "Projet Atlas", icon: "briefcase", color: "teal", travelSafe: false, mcpAccess: false))
        try await session.createVault(
            FfiVaultMeta(name: "Famille", icon: "house", color: "orange", travelSafe: false, mcpAccess: false))
        let atlas = vaultID("Projet Atlas") ?? personal
        let family = vaultID("Famille") ?? personal

        // Access.
        let forge = try await add(.login, "Forge Atlas", atlas, [
            "username": .text(value: "camille.durand@exemple.fr"),
            "password": .password(value: "tj7N-qe4L-wPz9-Kc2m"),
            "totp": .otp(value: "JBSWY3DPEHPK3PXP"),
        ], urls: ["https://github.com"], tags: ["Travail"], favorite: true,
            notes: "Compte **principal** du projet.")
        // A fictional Google account, and a site that signs in with it ("Se connecte avec Google").
        let google = try await add(.login, "Compte Google", personal, [
            "username": .text(value: "camille.durand.exemple@gmail.com"),
            "password": .password(value: "Colline-Ardoise-Pluie-73"),
        ], urls: ["https://accounts.google.com"])
        try await add(.login, "Agenda Exemple", personal, [
            "username": .text(value: "camille.durand.exemple@gmail.com"),
        ], urls: ["https://agenda.exemple.fr"],
            loginMethods: [.provider(provider: "google", accountItemId: google.id, relayEmail: nil)])
        try await add(.password, "Coffre du bureau Atlas", atlas, [
            "password": .password(value: "Orage-Comete-Tapis-58"),
            "context": .text(value: "Armoire forte, 2e étage"),
        ], tags: ["Travail"])
        try await add(.email, "Messagerie Exemple", personal, [
            "address": .email(value: "camille.durand@exemple.fr"),
            "password": .password(value: "Ruisseau-Lampe-Vent-17"),
            "provider": .text(value: "Messagerie Exemple"),
            "incoming_server": .text(value: "imap.exemple.fr"),
        ], urls: ["https://mail.exemple.fr"], favorite: true)
        try await add(.server, "Serveur de build Atlas", atlas, [
            "host": .text(value: "build.atlas.exemple.fr"),
            "port": .number(value: 22),
            "username": .text(value: "deploy"),
            "password": .password(value: "Granit-Neige-Fleuve-31"),
        ], tags: ["Travail"])
        try await add(.database, "Base clients Atlas", atlas, [
            "engine": .menu(value: "PostgreSQL"),
            "host": .text(value: "db.atlas.exemple.fr"),
            "port": .number(value: 5432),
            "database": .text(value: "clients"),
            "username": .text(value: "atlas_app"),
            "password": .password(value: "Sable-Orme-Brume-64"),
        ])
        try await add(.router, "Wi-Fi Maison", family, [
            "ssid": .text(value: "Maison-Durand"),
            "wifi_password": .password(value: "Prairie-Soleil-Nuage-90"),
            "security": .menu(value: "WPA3"),
        ], tags: ["Famille"], favorite: true)
        try await add(.apiCredential, "API Cartes Atlas", atlas, [
            "service": .text(value: "Cartes Exemple"),
            "key": .concealed(value: "ex_test_4f9c2b7a1d8e6f3a"),
            "base_url": .url(value: "https://api.cartes.exemple.fr"),
        ], tags: ["Travail"])
        try await add(.sshKey, "Clé de déploiement Atlas", atlas, [
            "private_key": .sshKey(value: FfiSshKey(
                privatePem: "-----BEGIN OPENSSH PRIVATE KEY-----\nexemple-fictif-non-utilisable\n-----END OPENSSH PRIVATE KEY-----",
                publicOpenssh: "", fingerprintSha256: "")),
            "comment": .text(value: "deploy@atlas.exemple.fr"),
        ])

        // Finance.
        let card = try await add(.creditCard, "Carte Visa Exemple", personal, [
            "cardholder": .text(value: "CAMILLE DURAND"),
            "number": .concealed(value: "4111 1111 1111 1111"),
            "expiry": .monthYear(year: 2030, month: 3),
            "cvv": .concealed(value: "123"),
            "issuer": .text(value: "Banque Exemple"),
        ], tags: ["Finance"], favorite: true)
        // Two more networks, so the list tells cards apart by their last four (public test numbers).
        try await add(.creditCard, "Mastercard Pro", personal, [
            "cardholder": .text(value: "CAMILLE DURAND"),
            "number": .concealed(value: "5555 5555 5555 4444"),
            "expiry": .monthYear(year: 2029, month: 11),
            "issuer": .text(value: "Banque Exemple"),
        ], tags: ["Finance"])
        try await add(.creditCard, "Amex Platinum", personal, [
            "cardholder": .text(value: "CAMILLE DURAND"),
            "number": .concealed(value: "3782 822463 10005"),
            "expiry": .monthYear(year: 2031, month: 6),
        ], tags: ["Finance"])
        try await add(.bankAccount, "Compte courant", personal, [
            "bank": .text(value: "Banque Exemple"),
            "holder": .text(value: "Camille Durand"),
            "iban": .text(value: "FR76 3000 6000 0112 3456 7890 189"),
        ], tags: ["Finance"])
        let wallet = try await add(.cryptoWallet, "Portefeuille de test", personal, [
            "name": .text(value: "Portefeuille de test"),
            "recovery_phrase": .mnemonic(value: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
        ], tags: ["Finance"])
        // The wallets' public addresses and a watch-only one (off with `-OnePassDemoCrypto NO`).
        try await DemoCrypto.seed(session, vaultID: personal, phraseWallet: wallet)
        try await add(.subscription, "Musique Exemple", family, [
            "service": .text(value: "Musique Exemple"),
            "price": .money(minorUnits: 1099, currency: "EUR"),
            "frequency": .menu(value: "Mensuel"),
            "payment_method": .itemLink(itemId: card.id),
        ], tags: ["Famille"])

        // Identity.
        try await add(.identity, "Camille Durand", personal, [
            "first_name": .text(value: "Camille"),
            "last_name": .text(value: "Durand"),
            "email": .email(value: "camille.durand@exemple.fr"),
            "mobile_phone": .phone(value: "+33 6 00 00 00 00"),
            "address": .address(value: FfiAddress(
                line1: "12 rue de l'Exemple", line2: "", city: "Paris", postalCode: "75011", region: "",
                country: "France")),
        ], favorite: true)
        try await add(.idCard, "Carte d'identité", personal, [
            "country": .text(value: "France"),
            "number": .concealed(value: "X4RTBPFW4"),
            "expiry": .date(value: FfiDate(year: 2031, month: 5, day: 12)),
            "last_name": .text(value: "Durand"),
            "first_names": .text(value: "Camille"),
        ])
        try await add(.passport, "Passeport", personal, [
            "issuing_country": .text(value: "France"),
            "number": .concealed(value: "22AB12345"),
            "expiry": .date(value: FfiDate(year: 2032, month: 9, day: 1)),
        ], tags: ["Voyage"])
        try await add(.driverLicense, "Permis de conduire", personal, [
            "full_name": .text(value: "Camille Durand"),
            "number": .concealed(value: "120675400123"),
            "categories": .text(value: "B"),
        ])
        try await add(.socialSecurityNumber, "Sécurité sociale", personal, [
            "name": .text(value: "Camille Durand"),
            "number": .concealed(value: "2 55 08 14 168 025 38"),
            "country": .text(value: "FR"),
        ])
        try await add(.medicalRecord, "Dossier médical", family, [
            "patient": .text(value: "Camille Durand"),
            "blood_type": .menu(value: "O+"),
            "doctor_name": .text(value: "Dr Exemple"),
        ], tags: ["Famille"])
        try await add(.membership, "Club de randonnée Exemple", family, [
            "organization": .text(value: "Club de randonnée Exemple"),
            "member_number": .concealed(value: "RANDO-0042"),
            "member_name": .text(value: "Camille Durand"),
        ])
        try await add(.rewardProgram, "Carte Fidélité Exemple", personal, [
            "company": .text(value: "Exemple Market"),
            "member_number": .concealed(value: "EX-2026-0042"),
            "points_balance": .number(value: 1250),
            "barcode": .barcode(value: "EX20260042", format: .code128),
        ], tags: ["Voyage"])

        // Property and contracts.
        try await add(.insurance, "Assurance habitation", family, [
            "insurer": .text(value: "Assurances Exemple"),
            "policy_number": .concealed(value: "HAB-2026-1187"),
            "insurance_type": .menu(value: "Habitation"),
        ], tags: ["Famille"])
        try await add(.vehicle, "Voiture familiale", family, [
            "registration": .text(value: "AB-123-CD"),
            "make": .text(value: "Marque Exemple"),
            "model": .text(value: "Citadine"),
            "year": .number(value: 2022),
        ], tags: ["Famille"])
        // Its place is also the item's own (`locations`): it shows in "À proximité" near the building.
        let building = FfiLocation(
            label: "Immeuble", address: "12 rue de l'Exemple, 75004 Paris", lat: 48.85661, lon: 2.35222,
            radiusM: 100, suggestNearby: true)
        try await add(.accessCode, "Digicode immeuble", family, [
            "code": .concealed(value: "4821B"),
            // Required by the core's Access Code template: without it the whole seeding fails.
            "place": .location(value: building),
        ], locations: [building])

        // Others.
        try await add(.secureNote, "Codes du portail", family, [
            "content": .text(value: "Portail : 4821\nGarage : 1937"),
        ])
        try await add(.document, "Notice de la chaudière", family, [
            "issuer": .text(value: "Chauffage Exemple"),
            "document_date": .date(value: FfiDate(year: 2025, month: 11, day: 4)),
        ])
        try await add(.softwareLicense, "Éditeur Exemple Pro", atlas, [
            "software": .text(value: "Éditeur Exemple Pro"),
            "license_key": .concealed(value: "EXPL-4F2K-9QZ7-ATLS"),
            "seats": .number(value: 5),
        ], tags: ["Travail"])

        // Possible duplicates (spec 2026-11-03-duplicates): the same GitHub account saved again in
        // Personnel, the Google account saved from Gmail, the Visa card entered again in Famille.
        try await add(.login, "GitHub", personal, [
            "username": .text(value: "Camille.Durand@exemple.fr"),
            "password": .password(value: "Ancien-Forge-2024"),
        ], urls: ["https://github.com/login"], notes: "Enregistré depuis Safari.")
        try await add(.login, "Gmail", personal, [
            "username": .text(value: "camille.durand.exemple@gmail.com"),
            "password": .password(value: "Colline-Ardoise-Pluie-73"),
        ], urls: ["https://mail.google.com"])
        try await add(.creditCard, "Visa Banque Exemple", family, [
            "cardholder": .text(value: "CAMILLE DURAND"),
            "number": .concealed(value: "4111111111111111"),
            "expiry": .monthYear(year: 2030, month: 3),
        ], tags: ["Famille"])

        // One archived item, one in Supprimés récemment.
        let old = try await add(.login, "Ancien forum Exemple", personal, [
            "username": .text(value: "camille.d"),
            "password": .password(value: "Vieux-Mot-De-Passe-12"),
        ], urls: ["https://forum.exemple.fr"])
        try await session.archive(itemID: old.id, vaultID: old.vaultId)
        let draft = try await add(.secureNote, "Brouillon à jeter", personal, [
            "content": .text(value: "Liste de courses fictive."),
        ])
        try await session.trash(itemID: draft.id, vaultID: draft.vaultId)
        _ = forge
        try await addBulk(personal: personal, atlas: atlas, family: family)
        try await noteDemoUses()
    }

    /// A few in-app uses, so "Utilisés fréquemment" and "Utilisés récemment" are not empty. The last
    /// title in the list is the most recent use.
    private func noteDemoUses() async throws {
        let uses: [(String, Int)] = [
            ("Gmail", 9), ("Compte Google", 4), ("Visa Banque Exemple", 2), ("Forge Atlas", 6),
        ]
        for (title, count) in uses {
            guard let summary = session.summaries.first(where: { $0.title == title }) else { continue }
            for _ in 0..<count {
                try await session.noteAppUse(vaultID: summary.vaultId, itemID: summary.id)
            }
        }
        // Gmail's "Utilisation" section: a few in-app key uses (App channel, this device).
        if let gmail = session.summaries.first(where: { $0.title == "Gmail" }) {
            for action in [FfiKeyUseAction.revealed, .copied] {
                try await session.recordAppKeyUse(
                    vaultID: gmail.vaultId, itemID: gmail.id, action: action, field: "Mot de passe")
            }
        }
    }

    /// `-OnePassDemoBulkItems <n>`: n more fictional logins over the three vaults, so a large vault
    /// can be measured (Réglages opening, lists). Every value is made up (`site-N.exemple.fr`).
    private func addBulk(personal: String, atlas: String, family: String) async throws {
        let count = UserDefaults.standard.integer(forKey: "OnePassDemoBulkItems")
        guard count > 0 else { return }
        let vaults = [personal, atlas, family]
        for index in 1...count {
            try await add(.login, "Site exemple \(index)", vaults[index % vaults.count], [
                "username": .text(value: "camille.\(index)@exemple.fr"),
                "password": .password(value: "Exemple-\(index)-Mot-\(index * 7919 % 10000)"),
            ], urls: ["https://site-\(index).exemple.fr"], tags: index % 5 == 0 ? ["Travail"] : [])
        }
        DemoTrace.log("demo: %d bulk items", count)
    }

    private func vaultID(_ name: String) -> String? {
        session.vaults.first { $0.meta.name == name }?.id
    }

    /// The business account's few items.
    func runWork() async throws {
        guard let vault = session.vaults.first?.id else { return }
        try await add(.login, "Intranet Atlas", vault, [
            "username": .text(value: "c.durand"),
            "password": .password(value: "Brume-Falaise-Corde-42"),
        ], urls: ["https://intranet.atlas.exemple.fr"], favorite: true)
        try await add(.login, "Suivi des tickets", vault, [
            "username": .text(value: "c.durand@atlas.exemple.fr"),
            "password": .password(value: "Sable-Orme-Piste-09"),
        ], urls: ["https://tickets.atlas.exemple.fr"])
        try await add(.server, "Base de recette", vault, [
            "host": .text(value: "recette.atlas.exemple.fr"),
            "username": .text(value: "qa"),
            "password": .password(value: "Lierre-Canal-Bise-64"),
        ])
    }

    @discardableResult
    private func add(
        _ type: FfiItemType, _ title: String, _ vaultID: String, _ values: [String: FfiFieldValue],
        urls: [String] = [], tags: [String] = [], favorite: Bool = false, notes: String = "",
        locations: [FfiLocation] = [], loginMethods: [FfiLoginMethod] = []
    ) async throws -> FfiItem {
        var item = try session.newItem(type: type, vaultID: vaultID)
        item.title = title
        for (id, value) in values { item.set(id, value) }
        item.urls = urls.enumerated().map { FfiUrl(label: "", url: $1, rule: .domain, primary: $0 == 0) }
        item.tags = tags
        item.favorite = favorite
        item.notes = notes
        item.locations = locations
        item.loginMethods = loginMethods
        return try await session.save(ItemDraft(item: item).preparedForSave())
    }
}
#endif
