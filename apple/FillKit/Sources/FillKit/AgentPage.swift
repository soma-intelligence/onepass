import Foundation

/// The web area an agent fill would target, read once by the app through Accessibility. Pure
/// data: FillKit never calls Accessibility itself.
public struct WebAreaSnapshot: Codable, Sendable, Equatable {
    public var url: String?
    public var title: String
    /// Whether the focused element sits inside this web area (the tab the user is looking at).
    public var containsFocus: Bool

    public init(url: String?, title: String, containsFocus: Bool) {
        self.url = url
        self.title = title
        self.containsFocus = containsFocus
    }
}

/// One app the user allows to drive agent fills, besides the built-in Claude entry. Stored as
/// JSON under the defaults key `agentAllowedApps`.
public struct AllowedApp: Codable, Sendable, Equatable {
    public let bundleID: String
    public let teamID: String

    public init(bundleID: String, teamID: String) {
        self.bundleID = bundleID
        self.teamID = teamID
    }
}

/// Which front apps may run an agent fill. Identity is the signing team, read by the caller from
/// the process; a bundle id alone never passes.
public struct AgentAllowList: Sendable {
    /// Anthropic signing team of the Claude desktop app (bundle `com.anthropic.claudefordesktop`).
    /// Measured with: codesign -dv /Applications/Claude.app
    public static let claudeTeamID = "Q6L2SF6YDW"
    public static let claudeBundleID = "com.anthropic.claudefordesktop"

    private let entries: [AllowedApp]

    public init(extra: [AllowedApp]) {
        entries = [AllowedApp(bundleID: Self.claudeBundleID, teamID: Self.claudeTeamID)] + extra
    }

    public func allows(bundleID: String, teamID: String?) -> Bool {
        guard let teamID, !teamID.isEmpty else { return false }
        return entries.contains {
            $0.bundleID.caseInsensitiveCompare(bundleID) == .orderedSame && $0.teamID == teamID
        }
    }

    /// The entry a front app signed as `identifier` would have to match (bundle id compared
    /// ignoring case), nil when none names it. The caller then checks the running code against
    /// `codeRequirement(identifier:teamID:)` of that entry before trusting its team.
    public func entry(forIdentifier identifier: String) -> AllowedApp? {
        entries.first { $0.bundleID.caseInsensitiveCompare(identifier) == .orderedSame }
    }
}

/// The code requirement a front app must satisfy for its signing team to be trusted: signed
/// through Apple's chain (Developer ID or App Store), with this identifier and this team in its
/// leaf certificate. Nil when either value could break out of the requirement's quotes, or is
/// empty: no requirement, no trust.
public func codeRequirement(identifier: String, teamID: String) -> String? {
    let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-_"))
    guard !identifier.isEmpty, !teamID.isEmpty,
        identifier.unicodeScalars.allSatisfy({ $0.isASCII && safe.contains($0) }),
        teamID.unicodeScalars.allSatisfy({ $0.isASCII && CharacterSet.alphanumerics.contains($0) })
    else { return nil }
    return "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}

public struct AgentProbeInput: Sendable {
    public var frontBundleID: String
    public var frontTeamID: String?
    public var webArea: WebAreaSnapshot?
    public var requestedURL: String

    public init(
        frontBundleID: String, frontTeamID: String?, webArea: WebAreaSnapshot?, requestedURL: String
    ) {
        self.frontBundleID = frontBundleID
        self.frontTeamID = frontTeamID
        self.webArea = webArea
        self.requestedURL = requestedURL
    }
}

public enum AgentProbeVerdict: Equatable {
    case ok(origin: String, title: String)
    /// Carries a named error code (`app_not_allowed`, `no_page_url`, `tab_mismatch`).
    case fail(String)
}

/// HTTPS origin (`https://host[:port]`, host lowercased, default port dropped) or nil.
func httpsOrigin(_ raw: String?) -> String? {
    guard let raw, let c = URLComponents(string: raw), c.scheme?.lowercased() == "https",
        let host = c.host?.lowercased(), !host.isEmpty, c.user == nil, c.password == nil
    else { return nil }
    if let port = c.port, port != 443 { return "https://\(host):\(port)" }
    return "https://\(host)"
}

/// Decides whether an agent fill may go ahead: the front app is allowed, is not a browser with
/// its own extension, shows a focused HTTPS page, and that page is on the requested origin.
public func agentProbe(
    _ input: AgentProbeInput, allow: AgentAllowList, isExtensionBrowser: (String) -> Bool
) -> AgentProbeVerdict {
    guard allow.allows(bundleID: input.frontBundleID, teamID: input.frontTeamID),
        !isExtensionBrowser(input.frontBundleID)
    else { return .fail("app_not_allowed") }
    guard let area = input.webArea, let url = area.url, !url.isEmpty else { return .fail("no_page_url") }
    guard area.containsFocus else { return .fail("tab_mismatch") }
    guard let origin = httpsOrigin(url), origin == httpsOrigin(input.requestedURL) else {
        return .fail("tab_mismatch")
    }
    return .ok(origin: origin, title: area.title)
}

/// Whether the fields of a web area nested in the probed page (an iframe, which Chromium exposes
/// as its own `AXWebArea`) may be read for a fill: only when it is on the very HTTPS origin of the
/// page. A third-party frame, a `data:` or `about:blank` frame, or one without a URL is skipped,
/// as the extension refuses a cross-site frame.
public func nestedWebAreaMayBeFilled(pageURL: String?, frameURL: String?) -> Bool {
    guard let page = httpsOrigin(pageURL), let frame = httpsOrigin(frameURL) else { return false }
    return page == frame
}

/// Whether the page is still on the origin the fill started on (same HTTPS origin).
public func pageStillSame(original: String, now: String?) -> Bool {
    guard let a = httpsOrigin(original), let b = httpsOrigin(now) else { return false }
    return a == b
}
