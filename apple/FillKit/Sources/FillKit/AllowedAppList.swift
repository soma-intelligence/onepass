import Foundation

/// The list behind "Apps où les agents peuvent faire remplir": Claude first and always there,
/// then the apps the user added. Pure data and rules; the Mac app reads the signature of a picked
/// app, asks for Touch ID and writes `encoded()` under the defaults key `agentAllowedApps`, which
/// the helper reads back into `AgentAllowList(extra:)`.
public struct AllowedAppList: Sendable, Equatable {
    public enum AddError: Error, Equatable {
        /// The app has no readable signing team (unsigned or ad hoc): never allowed.
        case noSignature
        /// The bundle id is empty.
        case noBundleID
        /// Already in the list, Claude included (case-insensitive, as Launch Services compares).
        case alreadyListed
    }

    /// Claude, built in. Not part of the stored JSON.
    public static let claude = AllowedApp(
        bundleID: AgentAllowList.claudeBundleID, teamID: AgentAllowList.claudeTeamID)

    /// The apps added by the user, in the order they were added.
    public private(set) var extra: [AllowedApp]

    public init(extra: [AllowedApp] = []) {
        var seen = Set([Self.claude.bundleID.lowercased()])
        self.extra = extra.filter { seen.insert($0.bundleID.lowercased()).inserted }
    }

    /// The stored JSON of `[AllowedApp]`; a missing or malformed value adds nothing.
    public static func decoding(_ json: Data?) -> AllowedAppList {
        guard let json, let apps = try? JSONDecoder().decode([AllowedApp].self, from: json) else {
            return AllowedAppList()
        }
        return AllowedAppList(extra: apps)
    }

    /// Claude first, then the added apps: what the page lists.
    public var all: [AllowedApp] { [Self.claude] + extra }

    public func isBuiltIn(_ bundleID: String) -> Bool {
        bundleID.caseInsensitiveCompare(Self.claude.bundleID) == .orderedSame
    }

    /// The JSON the helper reads: the added apps only, never Claude.
    public func encoded() -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return (try? encoder.encode(extra)) ?? Data("[]".utf8)
    }

    /// Adds an app by its bundle id and the signing team read from its code. No team means no add.
    /// Whether the app is a browser that has the OnePass extension is not decided here: FillKit
    /// refuses such a target whatever this list holds (`KnownBrowsers`).
    public mutating func add(bundleID: String, teamID: String?) throws {
        let id = bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty else { throw AddError.noBundleID }
        guard let team = teamID?.trimmingCharacters(in: .whitespacesAndNewlines), !team.isEmpty else {
            throw AddError.noSignature
        }
        let key = id.lowercased()
        guard key != Self.claude.bundleID.lowercased(), !extra.contains(where: { $0.bundleID.lowercased() == key })
        else { throw AddError.alreadyListed }
        extra.append(AllowedApp(bundleID: id, teamID: team))
    }

    /// Removes an added app. Claude cannot be removed: returns false and changes nothing.
    @discardableResult
    public mutating func remove(bundleID: String) -> Bool {
        guard !isBuiltIn(bundleID) else { return false }
        let before = extra.count
        extra.removeAll { $0.bundleID.caseInsensitiveCompare(bundleID) == .orderedSame }
        return extra.count != before
    }
}
