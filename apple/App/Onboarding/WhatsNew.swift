import DesignKit
import SwiftUI
import VaultKit

// MARK: - Nouveautés

/// "Nouveautés" after an update: one list in a sheet, once per app version
/// (`CFBundleShortVersionString`), only once the vault is unlocked and no onboarding is running.
/// The auto-lock notice has its own mark: it comes up even when the version number did not move.
enum WhatsNew {
    private static let lastSeenKey = "OnePassWhatsNewLastSeenVersion"
    /// The default delay became "Jamais" (owner decision 2026-12-15): said once per device.
    private static let autoLockNoticeKey = "OnePassAutoLockNoticeSeen"

    /// What the sheet has to say. Fixed when it opens: picking a delay there keeps its row.
    struct Contents: Identifiable {
        let features: Bool
        let autoLock: Bool
        var id: String { "\(features)-\(autoLock)" }
    }

    static var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }

    /// Nil: nothing new to say, or not the moment.
    @MainActor static func contents(for app: AppModel) -> Contents? {
        let defaults = UserDefaults.standard
        guard app.session.state == .unlocked, !app.onboardingInProgress else { return nil }
        // UI tests and the capture runs drive their own screens: a sheet would cover them.
        if defaults.bool(forKey: "OnePassTestIsolation") || defaults.bool(forKey: "OnePassSkipWhatsNew") {
            return nil
        }
        var features = defaults.string(forKey: lastSeenKey) != currentVersion
        #if DEBUG
        if defaults.bool(forKey: "OnePassShowWhatsNew") { features = true }
        #endif
        let autoLock = autoLockChanged(for: app.settings)
        return features || autoLock ? Contents(features: features, autoLock: autoLock) : nil
    }

    /// Only for someone the new default reaches: no delay picked, and not a shared device, which
    /// locks after 5 minutes whatever the default.
    private static func autoLockChanged(for settings: VaultSettings) -> Bool {
        let defaults = UserDefaults.standard
        #if DEBUG
        // The demo has a new account at each launch: only a run that asks (`-OnePassAutoLockNoticeSeen NO`).
        if DemoData.requested, defaults.object(forKey: autoLockNoticeKey) == nil { return false }
        #endif
        return !defaults.bool(forKey: autoLockNoticeKey) && !settings.autoLockDelayChosen
            && settings.effectiveAutoLockSeconds == nil
    }

    static func markSeen(_ contents: Contents = Contents(features: true, autoLock: true)) {
        let defaults = UserDefaults.standard
        if contents.features { defaults.set(currentVersion, forKey: lastSeenKey) }
        if contents.autoLock { defaults.set(true, forKey: autoLockNoticeKey) }
    }
}

/// Only what ships: Nearby (`Browse/Nearby.swift`), Travel Mode (`TravelSettings`), Family
/// (`FamilyView`, recovery included), Wi-Fi automatique (`WifiAutoController`), the Watch app
/// (codes) and the developer pages (SSH agent and MCP approvals).
struct WhatsNewSheet: View {
    let contents: WhatsNew.Contents
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss

    /// The name to look for in the app, and what it does.
    private struct Feature: Identifiable {
        let id: String
        let name: LocalizedStringResource
        let gloss: LocalizedStringResource
    }

    private static let features: [Feature] = [
        Feature(id: "nearby", name: "onboarding.intro.tile.nearby.title", gloss: "onboarding.intro.tile.nearby.detail"),
        Feature(id: "travel", name: "onboarding.intro.tile.travel.title", gloss: "onboarding.intro.tile.travel.detail"),
        Feature(id: "family", name: "onboarding.intro.tile.family.title", gloss: "onboarding.intro.tile.family.detail"),
        Feature(id: "wifi", name: "onboarding.intro.tile.wifi.title", gloss: "onboarding.intro.tile.wifi.detail"),
        Feature(id: "watch", name: "onboarding.intro.tile.watch.title", gloss: "onboarding.intro.tile.watch.detail"),
        Feature(
            id: "developer", name: "onboarding.intro.tile.developer.title",
            gloss: "onboarding.intro.tile.developer.detail"),
    ]

    var body: some View {
        NavigationStack {
            List {
                // First: it changes who can read the vault.
                if contents.autoLock { autoLockSection }
                if contents.features {
                    ForEach(Self.features) { feature in
                        VStack(alignment: .leading, spacing: Theme.Space.xs) {
                            Text(feature.name)
                            Text(feature.gloss).font(.stepNote).foregroundStyle(.secondaryInk)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            .navigationTitle(Text("whatsNew.title"))
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("common.done") { dismiss() }
                        .accessibilityIdentifier("whatsNew.done")
                }
            }
        }
        #if os(macOS)
        .frame(width: 440, height: contents.features ? 440 : 220)
        #endif
        .presentationDetents(contents.features ? [.large] : [.medium, .large])
        // Opaque at half height too: on the glass of a short sheet the notice was hard to read.
        .presentationBackground(Theme.page)
    }

    /// The setting itself, as in Réglages > Général: nothing to look for afterwards.
    private var autoLockSection: some View {
        // Read so the menu redraws when the delay changes.
        let _ = app.settingsRevision
        return Section {
            LabeledContent("settings.general.autoLock") {
                Picker("settings.general.autoLock", selection: Binding(
                    get: { app.settings.autoLockDelay },
                    set: { delay in app.updateSettings { $0.autoLockDelay = delay } }
                )) {
                    ForEach(AutoLockDelay.allCases, id: \.self) { delay in
                        Text(delay.label).tag(delay)
                    }
                }
                .settingsMenu()
                .accessibilityIdentifier("whatsNew.autoLock")
            }
        } footer: {
            #if os(macOS)
            SettingsFootnote("whatsNew.autoLock.mac.safety")
            #else
            SettingsFootnote("whatsNew.autoLock.phone.safety")
            #endif
        }
    }
}

/// Attach once at the root (inside the `AppModel` environment): presents "Nouveautés" after the
/// first unlock of a new version. Marked seen when it opens, so a crash or a swipe down never
/// brings it back for the same version.
private struct WhatsNewPresenter: ViewModifier {
    @Environment(AppModel.self) private var app
    @State private var presented: WhatsNew.Contents?

    func body(content: Content) -> some View {
        content
            .task(id: trigger) {
                guard trigger else { return }
                // Let the vault door open and the first screen settle before a sheet slides up.
                try? await Task.sleep(for: .milliseconds(900))
                guard !Task.isCancelled, let contents = WhatsNew.contents(for: app) else { return }
                WhatsNew.markSeen(contents)
                presented = contents
            }
            .sheet(item: $presented) { WhatsNewSheet(contents: $0) }
    }

    /// Unlocked with no onboarding on screen: the only moment the sheet may come up.
    private var trigger: Bool {
        app.session.state == .unlocked && !app.onboardingInProgress
    }
}

extension View {
    /// "Nouveautés" once per app version, after the unlock. See `WhatsNewPresenter`.
    func whatsNewAfterUpdate() -> some View {
        modifier(WhatsNewPresenter())
    }
}
