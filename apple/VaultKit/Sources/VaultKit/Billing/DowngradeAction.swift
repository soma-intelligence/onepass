import Foundation

/// What a plan that just dropped must switch off. Pure: the app runs the actions, this decides.
/// Nothing here locks the vault or deletes data; every action only stops a paid tool or puts a
/// paid look back to the default.
public enum DowngradeAction: Equatable, Sendable {
    case stopSSH, stopMCP, disableAgents, resetAppearance, offerICloudMigration

    /// The actions for a plan change. A feature counts only when the old plan allowed it and the
    /// new one does not, so a source build (never gated) and a plan that holds give nothing.
    /// Travel Mode in progress is never touched: leaving it is never gated.
    public static func plan(
        old: Entitlement, new: Entitlement, sshOn: Bool, mcpOn: Bool, agentsOn: Bool,
        customAppearance: Bool, onCleonServer: Bool
    ) -> [DowngradeAction] {
        func dropped(_ feature: ProFeature) -> Bool { old.allows(feature) && !new.allows(feature) }
        var actions: [DowngradeAction] = []
        if dropped(.developerTools) {
            if sshOn { actions.append(.stopSSH) }
            if mcpOn { actions.append(.stopMCP) }
            if agentsOn { actions.append(.disableAgents) }
        }
        if customAppearance, dropped(.appearance) { actions.append(.resetAppearance) }
        if onCleonServer, dropped(.cleonServerSync) { actions.append(.offerICloudMigration) }
        return actions
    }
}
