import Foundation
import Observation
import VaultKit
import os

/// The state of the onboarding v2 steps (iPhone and iPad): the answers, the export chosen before
/// the vault exists, what Watchtower found once it is imported and the plan ("Étapes").
///
/// Account after value, as far as the core allows: the export is read and counted before any
/// account exists (`VaultSession.previewImport` needs no vault), its bytes wait in an
/// `ImportBuffer` that wipes itself, and the items are written right after the vault is created on
/// the master password step. Watchtower runs on a vault only, so its findings come right after.
/// Killing the app before the master password loses the export, which is fine: nothing was saved.
@MainActor
@Observable
final class PersonalizeState {
    var answers = OnboardingAnswers()

    // MARK: Import

    enum ImportPhase: Equatable {
        case idle
        case reading
        /// Read and counted, waiting for the vault.
        case counted(Int)
        case failed(String)
    }

    private(set) var importPhase: ImportPhase = .idle
    /// The source the next file is read as (`ImportSource.id`).
    var sourceID: String?
    /// The file picker is up.
    var picking = false
    /// Items written into the new vault.
    private(set) var importedCount = 0
    @ObservationIgnored private let buffer = ImportBuffer()
    @ObservationIgnored private var importFormat: String?

    /// Items read from the export, before or after they reach the vault.
    var itemCount: Int {
        if importedCount > 0 { return importedCount }
        if case .counted(let n) = importPhase { return n }
        return 0
    }

    var hasImport: Bool { itemCount > 0 }

    // MARK: Vault, plan

    /// The question left with "Passer les questions": the steps that need answers are left out.
    /// Back from the import returns there.
    var skippedFrom: OnboardingStep?
    /// The vault exists: the master password step shows what is set.
    var vaultCreated = false
    /// What the first Watchtower run found, frozen when the plan is built.
    var findings: OnboardingFindings?
    private(set) var plan: OnboardingPlan?

    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "onboarding")

    // MARK: - Sources

    /// The sources of the import step. Demo data adds a fictional export on top (Debug only).
    func sources() -> [ImportSource] {
        var list = ["apple", "1password", "bitwarden", "chrome"].compactMap { id in
            ImportSource.all.first { $0.id == id }
        }
        #if DEBUG
        if DemoData.requested { list.insert(OnboardingDemoExport.source, at: 0) }
        #endif
        return list
    }

    /// The passwords live in the head or on paper: nothing to import, the first step is a first login.
    var startsByHand: Bool { answers.startsByHand }

    /// The source picked, the first one by default. Nil when there is nothing to export.
    var selectedSource: ImportSource? {
        guard !startsByHand else { return nil }
        let all = sources()
        return all.first { $0.id == sourceID } ?? all.first
    }

    func choose(_ source: ImportSource) {
        if case .failed = importPhase { reset() }
        answers.sources = []
        sourceID = source.id
    }

    func chooseByHand() {
        reset()
        answers.sources = [.head]
    }

    // MARK: - Reading the export

    /// Reads the chosen file (security scoped, size capped), detects its format and counts its
    /// items. Writes nothing. Any failure wipes the bytes.
    func read(_ url: URL) async {
        reset()
        importPhase = .reading
        let max = VaultSession.importMaxBytes
        let data: Data? = await Task.detached {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            guard size <= max, var data = try? Data(contentsOf: url, options: [.uncached]) else { return nil }
            guard data.count <= max else {
                VaultSession.wipeImportBuffer(&data)
                return nil
            }
            return data
        }.value
        guard let data else {
            importPhase = .failed(String(localized: "app.cantReadFile"))
            return
        }
        await count(data, fileName: url.lastPathComponent)
    }

    #if DEBUG
    /// Demo data: the fictional export, read as an Apple Passwords file.
    func readDemoExport() async {
        reset()
        importPhase = .reading
        await count(OnboardingDemoExport.csv, fileName: "Passwords.csv")
    }
    #endif

    private func count(_ data: Data, fileName: String) async {
        buffer.replace(with: data)
        let detected = await VaultSession.detectImportFormat(fileName: fileName, data: buffer.data)
        let source = selectedSource
        let format: String?
        if detected == "onepass" || detected == "pdf-text" {
            // A Cleon backup is restored from Réglages, a PDF goes through the full import sheet.
            format = nil
        } else if let source, !source.formats.isEmpty {
            format = detected.flatMap { source.formats.contains($0) ? $0 : nil } ?? source.formats.first
        } else {
            format = detected
        }
        guard let format else {
            fail(String(localized: "settings.unrecognizedFormatChooseWhere"))
            return
        }
        do {
            let summary = try await VaultSession.previewImport(format: format, data: buffer.data)
            guard summary.items > 0 else {
                fail(String(localized: "onboarding.v2.import.empty"))
                return
            }
            importFormat = format
            importPhase = .counted(Int(summary.items))
        } catch {
            fail(VaultError(error).localizedMessage)
        }
    }

    private func fail(_ message: String) {
        buffer.wipe()
        importFormat = nil
        importPhase = .failed(message)
    }

    /// "Plus tard", another file, or the lock: the bytes go.
    func reset() {
        buffer.wipe()
        importFormat = nil
        importPhase = .idle
    }

    /// Right after the vault is created: the export goes into its first vault, then the bytes are
    /// wiped whatever the outcome.
    func importIntoNewVault(_ session: VaultSession) async throws {
        defer { reset() }
        guard case .counted = importPhase, let format, let vaultID = session.vaults.first?.id else { return }
        let written = try await session.importItems(format: format, data: buffer.data, vaultID: vaultID)
        importedCount = Int(written.items)
    }

    private var format: String? { importFormat }

    // MARK: - Plan

    /// The steps as they stand: the plan kept, else the one today's findings give. AutoFill already
    /// on is not a step.
    func planSoFar(autoFillOn: Bool) -> OnboardingPlan {
        if let plan { return plan }
        var built = OnboardingPlan.build(answers: answers, findings: hasImport ? findings : nil)
        // The analysis failed: the import is done all the same.
        if hasImport { built.steps.removeAll { $0.kind == .importItems } }
        if autoFillOn { built.steps.removeAll { $0.kind == .autofill } }
        return built
    }

    /// Built once, when "Étapes" is left, then kept on the device for Accueil.
    func buildPlan(autoFillOn: Bool) {
        guard plan == nil else { return }
        let built = planSoFar(autoFillOn: autoFillOn)
        plan = built
        OnboardingPlanStore.save(answers: answers, plan: built)
        #if os(iOS)
        PlanGlance.publish(built)
        #endif
    }

    /// The lock: nothing of the export stays in memory.
    func wipe() {
        reset()
    }
}

/// The answers and the plan, kept on the device (browse defaults: the demo has its own) for the
/// plan card of Accueil. Counts and choices only: no item, no site, no secret.
@MainActor
enum OnboardingPlanStore {
    private static let planKey = "onepass.onboarding.plan"
    private static let answersKey = "onepass.onboarding.answers"

    static func save(answers: OnboardingAnswers, plan: OnboardingPlan) {
        let defaults = AppModel.browseDefaults
        if let data = try? JSONEncoder().encode(plan) { defaults.set(data, forKey: planKey) }
        if let data = try? JSONEncoder().encode(answers) { defaults.set(data, forKey: answersKey) }
    }

    static func plan() -> OnboardingPlan? {
        guard let data = AppModel.browseDefaults.data(forKey: planKey) else { return nil }
        return try? JSONDecoder().decode(OnboardingPlan.self, from: data)
    }

    static func answers() -> OnboardingAnswers? {
        guard let data = AppModel.browseDefaults.data(forKey: answersKey) else { return nil }
        return try? JSONDecoder().decode(OnboardingAnswers.self, from: data)
    }

    static func update(_ plan: OnboardingPlan) {
        if let data = try? JSONEncoder().encode(plan) { AppModel.browseDefaults.set(data, forKey: planKey) }
    }

    static func remove() {
        AppModel.browseDefaults.removeObject(forKey: planKey)
        AppModel.browseDefaults.removeObject(forKey: answersKey)
    }
}

extension OnboardingAnswers {
    /// Nothing to import: the passwords live in the head or on paper only.
    var startsByHand: Bool { !sources.isEmpty && sources.allSatisfy { $0 == .head || $0 == .paper } }
}

#if DEBUG
/// Demo data (`-OnePassDemoData YES -OnePassDemoOnboarding YES`): a fictional Apple Passwords export
/// with weak and reused passwords on real public sites (so the two-step and breach checks have
/// something to say). Fictional accounts only (`exemple.fr`, Camille Durand).
enum OnboardingDemoExport {
    static let source = ImportSource(
        id: "demo", name: String(localized: "onboarding.v2.source.demo"), formats: ["safari-csv"], hint: "")

    static var csv: Data {
        let user = "camille.durand@exemple.fr"
        let reused = "Lune-Atlas-2019"
        let rows: [(String, String, String)] = [
            ("GitHub", "https://github.com", reused),
            ("Netflix", "https://www.netflix.com", "azerty123"),
            ("Amazon", "https://www.amazon.fr", reused),
            ("Spotify", "https://www.spotify.com", "soleil"),
            ("Discord", "https://discord.com", reused),
            ("Dropbox", "https://www.dropbox.com", "password1"),
            ("LinkedIn", "https://www.linkedin.com", reused),
            ("Facebook", "https://www.facebook.com", "camille1990"),
            ("Instagram", "https://www.instagram.com", reused),
            ("Twitch", "https://www.twitch.tv", "Tr7#kq2LmV9x!pZd"),
            ("Slack", "https://slack.com", "1234567890"),
            ("Reddit", "https://www.reddit.com", reused),
            ("Pinterest", "https://www.pinterest.fr", "Hv4@nP8sQ2wE6zR1"),
            ("Steam", "https://store.steampowered.com", "loulou"),
            ("PayPal", "https://www.paypal.com", "M9&rT3vK7yB1cX5j"),
            ("Airbnb", "https://www.airbnb.fr", reused),
            ("Uber", "https://www.uber.com", "Wq2!eR8tY4uI6oP0"),
            ("Figma", "https://www.figma.com", "bonjour2024"),
            ("Notion", "https://www.notion.so", "Zx5$cV9bN3mA7sD1"),
            ("Le Monde", "https://www.lemonde.fr", "marseille13"),
            ("SNCF Connect", "https://www.sncf-connect.com", "Kp8#jH2gF6dS4aL0"),
            ("Doctolib", "https://www.doctolib.fr", reused),
            ("Leboncoin", "https://www.leboncoin.fr", "qwerty"),
            ("Projet Atlas", "https://atlas.exemple.fr", "Gb7!nM3qW9eR5tY2"),
        ]
        var lines = ["Title,URL,Username,Password,Notes,OTPAuth"]
        for (title, url, password) in rows {
            lines.append("\(title),\(url),\(user),\(password),,")
        }
        return Data(lines.joined(separator: "\n").utf8)
    }
}
#endif
