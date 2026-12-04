import Foundation

/// What a downgrade can switch off, as the app implements it. The app's `DowngradeController`
/// conforms; tests use a fake. The state properties say what is on now, the methods switch it off.
@MainActor
public protocol DowngradeEffects: AnyObject {
    var sshOn: Bool { get }
    var mcpOn: Bool { get }
    var agentsOn: Bool { get }
    var customAppearance: Bool { get }
    var onCleonServer: Bool { get }

    func stopSSH() async
    func stopMCP() async
    func disableAgents() async
    func resetAppearance() async
    func offerMigration() async
}

/// Runs the downgrade plan, and only on a settled plan: the store has finished its first check this
/// launch and no account switch or org session load is under way. The entitlement is read again
/// after `delay`, so a transient free read (a refresh, an org session unloading) never stops
/// anything; the change that follows is handled by the next call.
@MainActor
public enum DowngradeRunner {
    /// What a full plan allows, the baseline of an enforcement pass at launch.
    public static func everything(storeBuild: Bool) -> Entitlement {
        Entitlement(tier: .business, storeBuild: storeBuild)
    }

    /// Switches off what `new` does not allow, among what `old` allowed. Returns the actions run,
    /// empty when the plan is not settled or moved during `delay`.
    @discardableResult
    public static func apply(
        from old: Entitlement, to new: Entitlement, settled: () -> Bool, current: () -> Entitlement,
        delay: Duration = .zero, effects: some DowngradeEffects
    ) async -> [DowngradeAction] {
        guard settled(), current() == new else { return [] }
        if delay > .zero { try? await Task.sleep(for: delay) }
        guard settled(), current() == new else { return [] }
        let actions = DowngradeAction.plan(
            old: old, new: new, sshOn: effects.sshOn, mcpOn: effects.mcpOn, agentsOn: effects.agentsOn,
            customAppearance: effects.customAppearance, onCleonServer: effects.onCleonServer)
        for action in actions {
            switch action {
            case .stopSSH: await effects.stopSSH()
            case .stopMCP: await effects.stopMCP()
            case .disableAgents: await effects.disableAgents()
            case .resetAppearance: await effects.resetAppearance()
            case .offerICloudMigration: await effects.offerMigration()
            }
        }
        return actions
    }

    /// The launch pass: state against the current plan, with no observed change needed.
    @discardableResult
    public static func enforce(
        settled: () -> Bool, current: () -> Entitlement, delay: Duration = .zero, effects: some DowngradeEffects
    ) async -> [DowngradeAction] {
        let now = current()
        return await apply(
            from: everything(storeBuild: now.storeBuild), to: now, settled: settled, current: current,
            delay: delay, effects: effects)
    }
}
