#if os(macOS)
import DesignKit
import SwiftUI
import VaultKit

/// A browser extension asks to pair (spec 6.4): the user compares the code with the one the
/// extension shows, then approves with Touch ID (the Mac password on a Mac without Touch ID). The
/// name and browser are what the extension says about itself.
struct BrowserPairingSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openSettings) private var openSettings
    let bridge: BrowserBridge
    let request: BrowserBridge.Request
    @State private var working = false

    var body: some View {
        VStack(spacing: Theme.Space.l) {
            Text("settings.pairBrowser")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            Text("settings.inAsksForAccess \(request.extensionName) \(request.browser)")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Text(request.code)
                .font(.largeTitle.monospaced().weight(.semibold))
                .accessibilityLabel(Text("settings.code \(request.code)"))
                .accessibilityIdentifier("bridge.pairing.code")
            Text("settings.approveOnlyIfExtension")
                .font(.callout)
                .multilineTextAlignment(.center)
            if bridge.approvesWithMacPassword {
                // No usable Touch ID: the same check, answered with the Mac password.
                Text("settings.macPasswordRequiredToApprove")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("bridge.pairing.macPassword")
            } else if bridge.canApprove {
                Text("settings.touchIdRequiredWithout")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else {
                // Said before the tap: approving without Touch ID can only be refused.
                VStack(spacing: Theme.Space.s) {
                    StateNote(Text("settings.touchIdOffIn"), tone: .warning)
                        .font(.callout.weight(.semibold))
                    Text("settings.toApproveBrowserOnepass")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    Button("settings.turnOnTouchId") {
                        if !model.openSettingsInWindow(.security, bringWindow: true) {
                            model.settingsPageRequest = .security
                            openSettings()
                        }
                    }
                    .accessibilityIdentifier("bridge.pairing.enableTouchID")
                }
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("bridge.pairing.touchIDOff")
            }
            HStack {
                Button("app.refuse", role: .cancel) { bridge.refuse(request.id) }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("bridge.pairing.refuse")
                Button("settings.approve") {
                    working = true
                    Task {
                        await bridge.approve(request.id)
                        working = false
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(working || !bridge.canApprove)
                .accessibilityIdentifier("bridge.pairing.approve")
            }
        }
        .padding(Theme.Space.xl)
        .frame(width: 380)
        .interactiveDismissDisabled()
    }
}

/// Réglages > Remplissage automatique > Navigateurs: the browsers paired with this Mac, and
/// "Oublier" for each (its next connection must pair again).
struct BrowserBridgeSection: View {
    let bridge: BrowserBridge

    var body: some View {
        Section {
            if !bridge.isRunning {
                Text("settings.notAvailableInBuild")
                    .foregroundStyle(.secondary)
            } else if bridge.paired.isEmpty {
                Text("settings.noPairedBrowser")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(bridge.paired) { p in
                    LabeledContent {
                        Button("settings.forget", role: .destructive) { bridge.forget(p.id) }
                            .accessibilityIdentifier("bridge.forget")
                    } label: {
                        Text(p.browser)
                        Text(p.automatic
                            ? "settings.browsers.autoPaired \(p.lastUsed.formatted(.relative(presentation: .named)))"
                            : "\(p.extensionName), utilisé \(p.lastUsed.formatted(.relative(presentation: .named)))")
                    }
                }
            }
        } header: {
            SettingsHeader("Navigateurs")
        } footer: {
            SettingsFootnote("settings.browsers.footer")
        }
    }
}
#endif
