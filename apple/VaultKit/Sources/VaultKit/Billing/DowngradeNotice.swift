import Foundation

/// What the person is told after a plan drop switched paid tools off. The notice is dismissible and
/// never blocks anything; it only says what stopped, so a failing `git push` is not a mystery.
public enum DowngradeNotice {
    public enum Item: String, CaseIterable, Sendable {
        case ssh, mcp, agents, appearance
    }

    /// The things that stopped for these actions, in a stable order. Offering the iCloud migration
    /// stops nothing, so it has no entry.
    public static func items(for actions: [DowngradeAction]) -> [Item] {
        var stopped: Set<Item> = []
        for action in actions {
            switch action {
            case .stopSSH: stopped.insert(.ssh)
            case .stopMCP: stopped.insert(.mcp)
            case .disableAgents: stopped.insert(.agents)
            case .resetAppearance: stopped.insert(.appearance)
            case .offerICloudMigration: break
            }
        }
        return Item.allCases.filter(stopped.contains)
    }
}

/// The pending notice, kept in a string default (`ssh,mcp`) so SwiftUI can observe it with
/// `@AppStorage`. Stays until the person dismisses it, across launches.
public struct DowngradeNoticeStore {
    public static let key = "cleon.downgradeNotice"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults) { self.defaults = defaults }

    /// What still waits to be shown.
    public func pending() -> [DowngradeNotice.Item] {
        Self.items(from: defaults.string(forKey: Self.key) ?? "")
    }

    /// Adds what these actions stopped to what already waits. Nothing to add leaves it as it was.
    public func record(_ actions: [DowngradeAction]) {
        let added = DowngradeNotice.items(for: actions)
        guard !added.isEmpty else { return }
        let merged = Set(pending()).union(added)
        defaults.set(Self.encode(DowngradeNotice.Item.allCases.filter(merged.contains)), forKey: Self.key)
    }

    public func dismiss() { defaults.removeObject(forKey: Self.key) }

    /// The stored text read back, ignoring anything this build does not know.
    public static func items(from text: String) -> [DowngradeNotice.Item] {
        let known = Set(text.split(separator: ",").compactMap { DowngradeNotice.Item(rawValue: String($0)) })
        return DowngradeNotice.Item.allCases.filter(known.contains)
    }

    static func encode(_ items: [DowngradeNotice.Item]) -> String {
        items.map(\.rawValue).joined(separator: ",")
    }
}
