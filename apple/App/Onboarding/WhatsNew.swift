import DesignKit
import SwiftUI

// MARK: - Nouveautés

/// "Nouveautés" after an update: one list in a sheet, once per app version
/// (`CFBundleShortVersionString`), only once the vault is unlocked and no onboarding is running.
enum WhatsNew {
    private static let lastSeenKey = "OnePassWhatsNewLastSeenVersion"

    static var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }

    @MainActor static func shouldShow(for app: AppModel) -> Bool {
        let defaults = UserDefaults.standard
        guard app.session.state == .unlocked, !app.onboardingInProgress else { return false }
        // UI tests and the capture runs drive their own screens: a sheet would cover them.
        if defaults.bool(forKey: "OnePassTestIsolation") || defaults.bool(forKey: "OnePassSkipWhatsNew") {
            return false
        }
        #if DEBUG
        if defaults.bool(forKey: "OnePassShowWhatsNew") { return true }
        #endif
        return defaults.string(forKey: lastSeenKey) != currentVersion
    }

    static func markSeen() {
        UserDefaults.standard.set(currentVersion, forKey: lastSeenKey)
    }
}

/// Only what ships: Nearby (`Browse/Nearby.swift`), Travel Mode (`TravelSettings`), Family
/// (`FamilyView`, recovery included), Wi-Fi automatique (`WifiAutoController`), the Watch app
/// (codes) and the developer pages (SSH agent and MCP approvals).
struct WhatsNewSheet: View {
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
            List(Self.features) { feature in
                VStack(alignment: .leading, spacing: Theme.Space.xs) {
                    Text(feature.name)
                    Text(feature.gloss).font(.stepNote).foregroundStyle(.secondaryInk)
                }
                .accessibilityElement(children: .combine)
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
        .frame(width: 440, height: 440)
        #endif
        .presentationDetents([.large])
    }
}

/// Attach once at the root (inside the `AppModel` environment): presents "Nouveautés" after the
/// first unlock of a new version. Marked seen when it opens, so a crash or a swipe down never
/// brings it back for the same version.
private struct WhatsNewPresenter: ViewModifier {
    @Environment(AppModel.self) private var app
    @State private var presented = false

    func body(content: Content) -> some View {
        content
            .task(id: trigger) {
                guard trigger else { return }
                // Let the vault door open and the first screen settle before a sheet slides up.
                try? await Task.sleep(for: .milliseconds(900))
                guard !Task.isCancelled, WhatsNew.shouldShow(for: app) else { return }
                WhatsNew.markSeen()
                presented = true
            }
            .sheet(isPresented: $presented) {
                WhatsNewSheet()
            }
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
