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
/// What stopped is kept for a notice on Home that never blocks (`DowngradeNoticeStore`).
/// The decisions live in `DowngradeAction` and `DowngradeRunner` (VaultKit); this is the app's
/// side of `DowngradeEffects`.
@MainActor
final class DowngradeController: DowngradeEffects {
    private unowned let model: AppModel
    private let log = Logger(subsystem: "me.somalabs.onepass", category: "billing")
    /// How long the plan must hold still before anything is switched off.
    static let settleDelay: Duration = .seconds(1)

    init(model: AppModel) { self.model = model }

    /// A plan change from `old` to `new`, once the plan is settled.
    func apply(from old: Entitlement, to new: Entitlement) async {
        let ran = await DowngradeRunner.apply(
            from: old, to: new, settled: { self.model.planSettled }, current: { self.model.entitlement },
            delay: Self.settleDelay, effects: self)
        if !ran.isEmpty { log.info("downgrade actions=\(ran.map(String.init(describing:)).joined(separator: ","), privacy: .public)") }
        noteStopped(ran)
    }

    /// The launch pass, and the pass after any settling event: state against the current plan.
    func enforce() async {
        let ran = await DowngradeRunner.enforce(
            settled: { self.model.planSettled }, current: { self.model.entitlement },
            delay: Self.settleDelay, effects: self)
        if !ran.isEmpty { log.info("downgrade_enforced actions=\(ran.map(String.init(describing:)).joined(separator: ","), privacy: .public)") }
        noteStopped(ran)
    }

    /// Keeps what stopped for the notice on Home (`ProOfferCard`), until the person dismisses it.
    private func noteStopped(_ ran: [DowngradeAction]) {
        DowngradeNoticeStore(defaults: ProOfferStore.defaults).record(ran)
    }

    // MARK: - State

    var sshOn: Bool { model.developer.settings.sshEnabled }
    var mcpOn: Bool { model.developer.settings.mcpEnabled }

    var agentsOn: Bool {
        #if os(iOS)
        model.phoneAgents?.isEnabled == true
        #else
        false
        #endif
    }

    /// A wallpaper or an app icon other than the free default.
    var customAppearance: Bool {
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

    var onCleonServer: Bool { model.onCleonServer }

    // MARK: - Effects

    func stopSSH() async {
        await model.developer.update({ $0.sshEnabled = false }, session: model.session)
    }

    func stopMCP() async {
        await model.developer.update({ $0.mcpEnabled = false }, session: model.session)
    }

    func disableAgents() async {
        #if os(iOS)
        guard let agents = model.phoneAgents else { return }
        for mac in agents.macs {
            do {
                try await agents.stopAll(on: mac.id)
            } catch {
                log.error("stop_agents_failed error=\(error.localizedDescription, privacy: .public)")
            }
        }
        agents.suspendForPlan()
        #endif
    }

    func resetAppearance() async {
        #if os(iOS) || os(macOS)
        AppModel.browseDefaults.set(RXWallpaper.platformDefault, forKey: RXWallpaper.storageKey)
        #endif
        #if os(iOS)
        if UIApplication.shared.alternateIconName != nil {
            do {
                try await UIApplication.shared.setAlternateIconName(nil)
            } catch {
                log.error("reset_icon_failed error=\(error.localizedDescription, privacy: .public)")
            }
        }
        #endif
    }

    func offerMigration() async {
        // The banner in Réglages > Sync reads the plan itself; sync keeps running until then.
    }
}
