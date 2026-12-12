import Foundation
import Observation
import UserNotifications
import VaultKit
import os

/// Runs Watchtower off the main actor and keeps the last report until the data it was made from
/// changes (summaries, hidden vaults, the breach setting). Emptied on lock.
///
/// The 2FA and passkey checks read the site pack (`SitePackStore`) in both passes, whatever the
/// breach setting: it is on the device already. With "Vérifier les fuites" on: an offline pass
/// first (shown at once), then the HIBP ranges of the prefixes that pass asked for and the HIBP
/// breach catalog, then the final pass. Off: nothing leaves the device, and the breach catalog is
/// used only if a copy is already on disk.
///
/// With "Me prévenir" on, each finished report goes through `WatchtowerAlerts`: new compromised
/// passwords, breached sites, exposed sign-in accounts and expirations become one local notification
/// that names no item.
@MainActor
@Observable
final class WatchtowerModel {
    enum Phase: Equatable {
        case idle
        case analyzing
        /// Ranges downloaded so far over the prefixes to look up.
        case checkingBreaches(done: Int, total: Int)
        case ready
        case failed(String)
    }

    private(set) var report: FfiWatchtowerReport? {
        didSet { if let report { onReport?(Int(report.score)) } }
    }
    /// Each new report's score (the square Score widget). Set by `AppModel`, never in the demo.
    @ObservationIgnored var onReport: (@MainActor (Int) -> Void)?
    private(set) var phase: Phase = .idle
    /// The shown report had the HIBP breach catalog (`breached_site` ran).
    private(set) var breachCatalogUsed = false
    /// Bumped each time the system refuses notifications after "Me prévenir" was turned on: the
    /// setting card watches it to say why the switch went back off.
    private(set) var notifyDenials = 0

    /// What the shown report was computed from.
    private struct Key: Equatable {
        var revision: Int
        var hidden: Set<String>
        var breaches: Bool
        var transport: Bool
    }

    @ObservationIgnored private var computedFor: Key?
    @ObservationIgnored private var running: Task<Void, Never>?
    @ObservationIgnored private let fetcher = WatchtowerFetcher()
    /// Check 18: probes the vault's sites from this device when "Vérifier le chiffrement des sites"
    /// is on. Its sealed history stays in Application Support.
    @ObservationIgnored private let probe = TransportProbe()
    /// The site pack in use, built once by `AppModel`, which also refreshes it.
    @ObservationIgnored let sitePack: SitePackStore
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "watchtower")

    private static let breachKey = "onepass.watchtower.checkBreaches"
    private static let transportKey = "onepass.watchtower.checkTransport"
    private static let notifyKey = "onepass.watchtower.notify"
    private static let memoryKey = "onepass.watchtower.alertMemory"

    /// "Me prévenir", off by default. Turning it on asks the system once; the next report only fills
    /// the memory, so nothing already on the page is notified. Off: the memory is dropped.
    var notify: Bool {
        get {
            access(keyPath: \.notify)
            return AppModel.browseDefaults.bool(forKey: Self.notifyKey)
        }
        set {
            withMutation(keyPath: \.notify) {
                AppModel.browseDefaults.set(newValue, forKey: Self.notifyKey)
                AppModel.browseDefaults.removeObject(forKey: Self.memoryKey)
            }
            if newValue {
                Task {
                    let granted = (try? await UNUserNotificationCenter.current()
                        .requestAuthorization(options: [.alert, .sound])) ?? false
                    if !granted {
                        self.notify = false
                        self.notifyDenials += 1
                    }
                }
            }
        }
    }

    /// "Vérifier les fuites", on by default. Stored with the browse defaults (the demo has its own).
    var checkBreaches: Bool {
        get {
            access(keyPath: \.checkBreaches)
            return AppModel.browseDefaults.object(forKey: Self.breachKey) as? Bool ?? true
        }
        set {
            withMutation(keyPath: \.checkBreaches) {
                AppModel.browseDefaults.set(newValue, forKey: Self.breachKey)
            }
        }
    }

    /// "Vérifier le chiffrement des sites", off by default (spec 2026-12-04, 3.5): each site of the
    /// vault is contacted from this device, which the network can see.
    var checkTransport: Bool {
        get {
            access(keyPath: \.checkTransport)
            return AppModel.browseDefaults.object(forKey: Self.transportKey) as? Bool ?? false
        }
        set {
            withMutation(keyPath: \.checkTransport) {
                AppModel.browseDefaults.set(newValue, forKey: Self.transportKey)
            }
        }
    }

    /// The switch as stored, for views that only get the report (the cards' notes).
    static var checkTransportStored: Bool {
        AppModel.browseDefaults.object(forKey: transportKey) as? Bool ?? false
    }

    /// The fixed words of a failed run (the raw error goes to the log only).
    static var failureMessage: String { String(localized: "rx.watchtower.failed.message") }

    /// "12 items analysed · breaches checked": the count, then how far the breach check went.
    static func summary(_ report: FfiWatchtowerReport) -> String {
        let items = report.itemsAnalyzed == 1
            ? String(localized: "browse.n1ItemAnalyzed") : String(localized: "browse.itemsAnalyzed \(report.itemsAnalyzed)")
        switch report.pwned {
        case .checked:
            return items + String(localized: "browse.breachesChecked")
        case .partial(let failed):
            return items + String(localized: "browse.breachesPartlyCheckedRequests \(failed)")
        case .unavailable:
            return items + String(localized: "browse.breachesNotCheckedNo")
        case .disabled:
            return items + String(localized: "browse.breachCheckTurnedOff")
        }
    }

    init(sitePack: SitePackStore) {
        self.sitePack = sitePack
    }

    var isRunning: Bool {
        switch phase {
        case .analyzing, .checkingBreaches: true
        default: false
        }
    }

    /// Starts an analysis unless the report on screen already matches the data.
    func refreshIfNeeded(_ session: VaultSession) {
        guard session.state == .unlocked else { return }
        let key = Key(
            revision: session.summariesRevision, hidden: session.hiddenVaultIDs, breaches: checkBreaches,
            transport: checkTransport)
        if key == computedFor, report != nil || isRunning { return }
        run(session, key: key)
    }

    /// "Analyser à nouveau": the breach catalog on disk stays, the ranges in memory too (an hour at
    /// most).
    func refresh(_ session: VaultSession) {
        guard session.state == .unlocked else { return }
        let key = Key(
            revision: session.summariesRevision, hidden: session.hiddenVaultIDs, breaches: checkBreaches,
            transport: checkTransport)
        run(session, key: key)
    }

    /// `refresh`, then waits for the analysis to end: pull to refresh keeps its dial turning until then.
    func refreshAndWait(_ session: VaultSession) async {
        refresh(session)
        await running?.value
    }

    /// Posts the new alertable findings of a finished report (one notification, counts only).
    private func alert(_ report: FfiWatchtowerReport) {
        guard notify else { return }
        let remembered = (AppModel.browseDefaults.array(forKey: Self.memoryKey) as? [String]).map(Set.init)
        let (alerts, memory) = WatchtowerAlerts.diff(report, remembered: remembered)
        AppModel.browseDefaults.set(memory.sorted(), forKey: Self.memoryKey)
        guard !alerts.isEmpty else { return }
        let content = UNMutableNotificationContent()
        content.title = String(localized: "Watchtower")
        content.body = WatchtowerAlerts.body(for: alerts)
        content.sound = .default
        content.threadIdentifier = "watchtower"
        let request = UNNotificationRequest(identifier: "watchtower.\(UUID().uuidString)", content: content, trigger: nil)
        let log = Self.log
        UNUserNotificationCenter.current().add(request) { error in
            if error != nil { log.error("watchtower notification not posted") }
        }
    }

    func clear() {
        running?.cancel()
        running = nil
        report = nil
        breachCatalogUsed = false
        computedFor = nil
        phase = .idle
        let fetcher = fetcher
        Task { await fetcher.clear() }
    }

    private func run(_ session: VaultSession, key: Key) {
        running?.cancel()
        computedFor = key
        phase = .analyzing
        let fetcher = fetcher
        let sitePack = sitePack
        let probe = probe
        running = Task { [weak self] in
            do {
                // Offline pass: local checks, the site pack, the breach catalog already on disk, the
                // transport history already on disk, the prefixes to fetch.
                let sites = await sitePack.pack()
                let cachedBreaches = await fetcher.breachCatalog(allowNetwork: false)
                // Before the first probe there is no history: the card says the test is running.
                let storedHistory = key.transport ? await probe.history() : nil
                let first = try await session.watchtowerReport(
                    ranges: key.breaches ? [] : nil, sitePack: sites, breachCatalog: cachedBreaches,
                    transportHistory: storedHistory)
                guard let self, !Task.isCancelled else { return }
                self.report = first
                self.breachCatalogUsed = cachedBreaches != nil
                // The probe runs next to the breach downloads; a failed probe keeps the stored history.
                // After it, an empty history still means "checked" (no site to probe).
                async let probed: Data? = key.transport
                    ? ((try? await probe.run(session: session)) ?? storedHistory ?? Data()) : nil
                guard key.breaches else {
                    let history = await probed
                    guard key.transport, !Task.isCancelled else {
                        self.phase = .ready
                        self.alert(first)
                        return
                    }
                    let second = try await session.watchtowerReport(
                        ranges: nil, sitePack: sites, breachCatalog: cachedBreaches, transportHistory: history)
                    guard !Task.isCancelled else { return }
                    self.report = second
                    self.phase = .ready
                    self.alert(second)
                    return
                }
                self.phase = .checkingBreaches(done: 0, total: first.missingPrefixes.count)
                async let breaches = fetcher.breachCatalog(allowNetwork: true)
                let ranges = await fetcher.ranges(for: first.missingPrefixes) { done, total in
                    Task { @MainActor [weak self] in
                        guard let self, case .checkingBreaches = self.phase, !Task.isCancelled else { return }
                        self.phase = .checkingBreaches(done: done, total: total)
                    }
                }
                let catalog = await breaches
                let history = await probed
                guard !Task.isCancelled else { return }
                let second = try await session.watchtowerReport(
                    ranges: ranges, sitePack: sites, breachCatalog: catalog, transportHistory: history)
                guard !Task.isCancelled else { return }
                self.report = second
                self.breachCatalogUsed = catalog != nil
                self.phase = .ready
                self.alert(second)
            } catch {
                guard let self, !Task.isCancelled else { return }
                let message = VaultError(error).localizedMessage
                Self.log.error(
                    "watchtower report failed: \(String(reflecting: type(of: error)), privacy: .public) \(message, privacy: .private)")
                self.computedFor = nil
                self.phase = .failed(message)
            }
        }
    }
}
