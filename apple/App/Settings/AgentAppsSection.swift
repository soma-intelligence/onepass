#if os(macOS) && !ONEPASS_APP_STORE
import AppKit
import Security
import SwiftUI
import VaultKit

/// What the user reads when an app cannot join the list.
struct AgentAppError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

/// The bundle id and signing team of an app on disk, read the way the helper later reads the
/// running process: from its code signature, never from a name or a path.
enum AppSignature {
    struct Info: Equatable {
        var bundleID: String?
        /// Nil for an unsigned or ad hoc app, and for a signature that does not verify.
        var teamID: String?
    }

    static func read(at url: URL) -> Info {
        let bundleID = Bundle(url: url)?.bundleIdentifier
        var code: SecStaticCode?
        var requirement: SecRequirement?
        // The team only counts when it comes from an Apple-issued chain (not a self-made one).
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
            let requirement,
            SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
            SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), requirement)
                == errSecSuccess
        else { return Info(bundleID: bundleID, teamID: nil) }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let dictionary = info as? [String: Any],
            let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty
        else { return Info(bundleID: bundleID, teamID: nil) }
        return Info(bundleID: bundleID, teamID: team)
    }
}

enum FillAnywhereAppNames {
    /// The app's name as Finder shows it, without ".app".
    static func displayName(at url: URL) -> String {
        let name = FileManager.default.displayName(atPath: url.path(percentEncoded: false))
        return name.hasSuffix(".app") ? String(name.dropLast(4)) : name
    }
}

/// Remplir partout > "Apps où les agents peuvent faire remplir": Claude first and fixed, the apps
/// the user added after it. Adding reads the app's signing team, then asks for Touch ID.
struct AgentAppsSection: View {
    let state: FillAnywhereSettingsModel
    @State private var message: String?
    @State private var messageIsError = false

    var body: some View {
        Section {
            ForEach(state.agentApps.all, id: \.bundleID) { app in
                LabeledContent {
                    if state.agentApps.isBuiltIn(app.bundleID) {
                        Text("fillAnywhere.agentApps.builtIn").foregroundStyle(.secondary)
                    } else {
                        Button("fillAnywhere.agentApps.remove", role: .destructive) {
                            message = nil
                            state.removeAgentApp(app.bundleID)
                        }
                        .accessibilityLabel(Text("fillAnywhere.agentApps.remove.label \(Self.name(app))"))
                        .accessibilityIdentifier("fillAnywhere.agentApps.remove")
                    }
                } label: {
                    Text(verbatim: Self.name(app)).lineLimit(1)
                }
            }
            Button("fillAnywhere.agentApps.add", systemImage: "plus") { chooseApp() }
                .accessibilityIdentifier("fillAnywhere.agentApps.add")
            if let message {
                Label(message, systemImage: messageIsError ? "exclamationmark.triangle.fill" : "info.circle")
                    .foregroundStyle(messageIsError ? Color.red : Color.secondary)
                    .accessibilityIdentifier("fillAnywhere.agentApps.message")
            }
        } header: {
            Text("fillAnywhere.agentApps.header")
        } footer: {
            SettingsFootnote("fillAnywhere.agentApps.footer")
        }
    }

    /// The installed app's name, else its bundle id.
    private static func name(_ app: AllowedApp) -> String {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: app.bundleID) else {
            return app.bundleID
        }
        return FillAnywhereAppNames.displayName(at: url)
    }

    private func chooseApp() {
        message = nil
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(filePath: "/Applications", directoryHint: .isDirectory)
        panel.prompt = String(localized: "fillAnywhere.agentApps.panel.prompt")
        panel.message = String(localized: "fillAnywhere.agentApps.panel.message")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task {
            do {
                let note = try await state.addAgentApp(at: url) { reason in
                    await SystemPresenceChecker().confirm(prompt: reason)
                }
                message = note
                messageIsError = false
            } catch let error as AgentAppError {
                message = error.message
                messageIsError = true
            } catch {
                message = error.localizedDescription
                messageIsError = true
            }
        }
    }
}
#endif
