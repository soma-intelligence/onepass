import DesignKit
import SwiftUI
#if os(macOS) && !ONEPASS_APP_STORE
import UpdateKit
#endif

/// À propos: license, version, source code, cryptography.
struct AboutSettings: View {
    /// Placeholder until the repository is public (architecture spec, section 11).
    static let sourceURL = URL(string: "https://github.com/soma-intelligence/onepass")!
    /// Third-party licences and the attribution of the site data (CC BY 4.0).
    static let noticeURL = URL(string: "https://github.com/soma-intelligence/onepass/blob/main/NOTICE")!

    #if os(macOS) && !ONEPASS_APP_STORE
    /// `nil` in builds without the update key: no updates section then.
    @Environment(AppUpdater.self) private var updater: AppUpdater?
    #endif

    private var version: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String ?? "?"
        let build = info?["CFBundleVersion"] as? String ?? "?"
        return "\(short) (\(build))"
    }

    var body: some View {
        Form {
            Group {
            Section {
                Text("settings.onepassOpenSourceAgpl")
                    .accessibilityIdentifier("settings.about.license")
                LabeledContent("settings.version") {
                    Text(verbatim: version)
                        .textSelection(.enabled)
                }
                .accessibilityIdentifier("settings.about.version")
                Link(destination: Self.sourceURL) {
                    Label("settings.sourceCode", systemImage: "chevron.left.forwardslash.chevron.right")
                        .rxSettingsActionLabel()
                }
                .accessibilityIdentifier("settings.about.source")
            }
            #if os(macOS) && !ONEPASS_APP_STORE
            if let updater {
                UpdatesSection(updater: updater)
            }
            #endif
            Section {
                LabeledContent("settings.about.postQuantum") {
                    Text(verbatim: "ML-KEM-1024, ML-DSA-87, SLH-DSA")
                }
                .accessibilityIdentifier("settings.about.crypto")
                // Site pack licences (2FA Directory MIT, 2factorauth/passkeys CC BY 4.0), as in NOTICE.
                Text("settings.about.dataSources")
                    .accessibilityIdentifier("settings.about.dataSources")
                // CC BY 4.0, section 3(a)(2): the full attribution (creator, licence link, changes)
                // is in NOTICE, one tap away (OP-9 ruling, docs/site-pack.md).
                Link(destination: Self.noticeURL) {
                    Label("settings.about.licenseNotices", systemImage: "doc.text").rxSettingsActionLabel()
                }
                .accessibilityIdentifier("settings.about.licenseNotices")
            }
            }
            .rxSettingsRows()
        }
        .rxSettingsSkin()
        .settingsPage("À propos")
    }
}

#if os(macOS) && !ONEPASS_APP_STORE
/// Réglages > À propos on the Mac (Developer ID build): automatic checks at launch and every 24 hours,
/// a check now, and what the check sends (spec 2026-11-02-mac-updater-design.md, section 7).
private struct UpdatesSection: View {
    @Bindable var updater: AppUpdater

    var body: some View {
        Section {
            NamedToggle("settings.about.updates.automatic", isOn: $updater.automaticallyChecksForUpdates)
                .accessibilityIdentifier("settings.about.updates.automatic")
            LabeledContent {
                Button("settings.about.updates.checkNow") { updater.checkForUpdates() }
                    .disabled(!updater.canCheckForUpdates)
                    .accessibilityIdentifier("settings.about.updates.checkNow")
            } label: {
                if let date = updater.lastUpdateCheckDate {
                    Text("settings.about.updates.lastCheck \(date.formatted(.dateTime.day().month(.abbreviated).year().hour().minute()))")
                }
            }
        } header: {
            SettingsHeader("settings.about.updates.section")
        } footer: {
            SettingsFootnote("settings.about.updates.footer")
        }
    }
}
#endif
