import Foundation

/// The list behind "Apps où les agents peuvent faire remplir": Claude first and always there,
/// then the apps the user added. Pure data and rules; the Mac app reads the signature of a picked
/// app, asks for Touch ID and writes `encoded()` under the defaults key `agentAllowedApps`, which
/// the helper reads back into `AgentAllowList(extra:)`. `WebAppAnswers` keeps its two lists with the
/// same rules and nothing built in.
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

    /// The entry always there, nil for a list that starts empty.
    public let builtIn: AllowedApp?

    public init(extra: [AllowedApp] = [], builtIn: AllowedApp? = AllowedAppList.claude) {
        self.builtIn = builtIn
        var seen = Set([builtIn?.bundleID.lowercased()].compactMap { $0 })
        self.extra = extra.filter { seen.insert($0.bundleID.lowercased()).inserted }
    }

    /// The stored JSON of `[AllowedApp]`; a missing or malformed value adds nothing.
    public static func decoding(_ json: Data?) -> AllowedAppList {
        guard let json, let apps = try? JSONDecoder().decode([AllowedApp].self, from: json) else {
            return AllowedAppList()
        }
        return AllowedAppList(extra: apps)
    }

    /// The built in app first, then the added ones: what the page lists.
    public var all: [AllowedApp] { [builtIn].compactMap { $0 } + extra }

    public func isBuiltIn(_ bundleID: String) -> Bool {
        builtIn?.bundleID.caseInsensitiveCompare(bundleID) == .orderedSame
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
        guard !isBuiltIn(id), !extra.contains(where: { $0.bundleID.lowercased() == key })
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

/// What the person answered when an app that is no browser showed a web page: offer that page's
/// logins there, or not. Each answer is pinned to the bundle id and the signing team, so another app
/// under the same id is asked about again. The helper writes it from the picker, the Mac app's
/// "Remplir partout" page lists and removes (defaults key `fill.webApps`).
public struct WebAppAnswers: Sendable, Equatable {
    public private(set) var approved = AllowedAppList(builtIn: nil)
    public private(set) var refused = AllowedAppList(builtIn: nil)

    public init() {}

    /// True for approved, false for refused, nil when the person has not answered for this app and
    /// this team.
    public func answer(for app: AllowedApp) -> Bool? {
        // A refusal wins over a list edited by hand that holds both.
        if Self.holds(refused, app) { return false }
        return Self.holds(approved, app) ? true : nil
    }

    /// Keeps the answer, in place of an older one for the same bundle id. Throws for an app with no
    /// team, which is never approved nor asked about.
    public mutating func set(_ allowed: Bool, for app: AllowedApp) throws {
        var next = self
        next.forget(bundleID: app.bundleID)
        if allowed {
            try next.approved.add(bundleID: app.bundleID, teamID: app.teamID)
        } else {
            try next.refused.add(bundleID: app.bundleID, teamID: app.teamID)
        }
        self = next
    }

    /// Takes the answer back: the app is asked about again the next time.
    public mutating func forget(bundleID: String) {
        approved.remove(bundleID: bundleID)
        refused.remove(bundleID: bundleID)
    }

    private static func holds(_ list: AllowedAppList, _ app: AllowedApp) -> Bool {
        !app.teamID.isEmpty
            && list.extra.contains {
                $0.teamID == app.teamID && $0.bundleID.caseInsensitiveCompare(app.bundleID) == .orderedSame
            }
    }

    // MARK: Storage

    private struct Stored: Codable {
        var approved: [AllowedApp]
        var refused: [AllowedApp]
    }

    /// A missing or malformed value holds no answer.
    public static func decoding(_ json: Data?) -> WebAppAnswers {
        var answers = WebAppAnswers()
        guard let json, let stored = try? JSONDecoder().decode(Stored.self, from: json) else { return answers }
        answers.approved = AllowedAppList(extra: stored.approved.filter { !$0.teamID.isEmpty }, builtIn: nil)
        answers.refused = AllowedAppList(extra: stored.refused.filter { !$0.teamID.isEmpty }, builtIn: nil)
        return answers
    }

    public func encoded() -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return (try? encoder.encode(Stored(approved: approved.extra, refused: refused.extra))) ?? Data()
    }
}
