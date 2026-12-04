import Foundation
import OSLog
import VaultKit
#if os(iOS)
import UIKit
#endif

/// Runs what a plan that dropped must switch off: the paid tools stop, the paid looks go back to
/// the default. It never locks the vault, never deletes data, and never ends Travel Mode in
/// progress (leaving it is never gated, so the hidden vaults come back when the person leaves).
/// The Cleon server stays in use until the person moves: only a banner in Réglages > Sync says so.
@MainActor
final class DowngradeController {
    private unowned let model: AppModel
    private let log = Logger(subsystem: "me.somalabs.onepass", category: "billing")

    init(model: AppModel) { self.model = model }

    /// Called by `AppModel` when the entitlement changed from `old` to `new`.
    func apply(from old: Entitlement, to new: Entitlement) async {
        let settings = model.developer.settings
        let actions = DowngradeAction.plan(
            old: old, new: new, sshOn: settings.sshEnabled, mcpOn: settings.mcpEnabled,
            agentsOn: agentsOn, customAppearance: customAppearance, onCleonServer: model.mailbox != nil)
        guard !actions.isEmpty else { return }
        log.info("downgrade actions=\(actions.map(String.init(describing:)).joined(separator: ","), privacy: .public)")
        for action in actions { await run(action) }
    }

    private func run(_ action: DowngradeAction) async {
        switch action {
        case .stopSSH:
            await model.developer.update({ $0.sshEnabled = false }, session: model.session)
        case .stopMCP:
            await model.developer.update({ $0.mcpEnabled = false }, session: model.session)
        case .disableAgents:
            #if os(iOS)
            if let agents = model.phoneAgents {
                for mac in agents.macs { try? await agents.stopAll(on: mac.id) }
            }
            #endif
        case .resetAppearance:
            #if os(iOS) || os(macOS)
            AppModel.browseDefaults.set(RXWallpaper.platformDefault, forKey: RXWallpaper.storageKey)
            #endif
            #if os(iOS)
            if UIApplication.shared.alternateIconName != nil {
                try? await UIApplication.shared.setAlternateIconName(nil)
            }
            #endif
        case .offerICloudMigration:
            // The banner in Réglages > Sync reads the plan itself; sync keeps running until then.
            break
        }
    }

    private var agentsOn: Bool {
        #if os(iOS)
        model.phoneAgents?.isEnabled == true
        #else
        false
        #endif
    }

    /// A wallpaper or an app icon other than the free default.
    private var customAppearance: Bool {
        #if os(iOS) || os(macOS)
        let stored = AppModel.browseDefaults.string(forKey: RXWallpaper.storageKey)
        let wallpaper = stored.map { !RXWallpaper.isDefault($0) } ?? false
        #else
        let wallpaper = false
        #endif
        #if os(iOS)
        return wallpaper || UIApplication.shared.alternateIconName != nil
        #else
        return wallpaper
        #endif
    }
}
