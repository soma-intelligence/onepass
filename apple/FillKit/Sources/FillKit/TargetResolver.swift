import Foundation

public enum FillTarget: Equatable, Sendable {
    case url(URL)
    case app(bundleID: String, windowTitle: String?)
}

public enum TargetResolver {
    /// A page's origin (`http` or `https`) when the field is in a known browser, else the app.
    /// Any app can put a URL in `AXURL` or `AXDocument`: only a browser may claim a web origin,
    /// so a native app that names `https://accounts.google.com` still gets its own app target. The
    /// bundle id is the app's word: `access` checks the signature before a login is offered.
    public static func target(for f: FieldSnapshot) -> FillTarget {
        if KnownBrowsers.contains(f.bundleID), let url = f.url, let scheme = url.scheme?.lowercased(),
            scheme == "http" || scheme == "https"
        {
            return .url(url)
        }
        return .app(bundleID: f.bundleID, windowTitle: f.windowTitle)
    }

    /// Whose logins the field may be offered. `signer` signed the running code, nil when it is
    /// unsigned, signed ad hoc or altered; `answers` what the person said so far. A browser counts as
    /// one when its maker signed it; one whose maker is not known is asked about as any other app.
    public static func access(for f: FieldSnapshot, signer: CodeSigner?, answers: WebAppAnswers) -> WebAccess {
        if case .url(let url) = target(for: f) {
            if KnownBrowsers.isGenuine(f.bundleID, signer: signer) { return .page(url) }
            // Another app under a browser's name: no question, the person would take it for the browser.
            if KnownBrowsers.maker(of: f.bundleID) != nil { return .ownLoginsOnly }
        }
        guard f.inWebArea else { return .app }
        guard let url = f.url, let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http"
        else { return isAppsOwnPage(f) ? .app : .ownLoginsOnly }
        guard let origin = httpsOrigin(url.absoluteString), let host = URLComponents(string: origin)?.host,
            let app = signer?.app, app.bundleID.caseInsensitiveCompare(f.bundleID) == .orderedSame
        else { return .ownLoginsOnly }
        switch answers.answer(for: app) {
        case true?: return .page(url)
        case false?: return .ownLoginsOnly
        case nil: return .ask(host: host, app: app)
        }
    }

    /// Whether a page without a web address is the app's own interface: a file it was installed with,
    /// or an address of its own scheme (`app://`, `tauri://`). Any other one (a saved or attached HTML
    /// file, `data:`, `about:blank`, no address at all) may come from anywhere, and its title too.
    /// A browser has no such page with a sign-in.
    private static func isAppsOwnPage(_ f: FieldSnapshot) -> Bool {
        guard !KnownBrowsers.contains(f.bundleID), let url = f.url, let scheme = url.scheme?.lowercased() else {
            return false
        }
        if scheme == "file" { return url.standardizedFileURL.path.hasPrefix("/Applications/") }
        return !["about", "blob", "data", "filesystem", "javascript", "view-source"].contains(scheme)
    }

    /// The match target that goes with `access`.
    public static func target(for f: FieldSnapshot, access: WebAccess) -> FillTarget {
        if case .page(let url) = access { return .url(url) }
        return .app(bundleID: f.bundleID, windowTitle: f.windowTitle)
    }

    /// Whether a login chosen for `a` may go into `b`: the same origin, or the same app.
    public static func isSame(_ a: FillTarget, _ b: FillTarget) -> Bool {
        switch (a, b) {
        case (.url(let a), .url(let b)):
            a.scheme?.lowercased() == b.scheme?.lowercased() && a.host()?.lowercased() == b.host()?.lowercased()
                && a.host() != nil && port(a) == port(b)
        case (.app(let a, _), .app(let b, _)):
            a.caseInsensitiveCompare(b) == .orderedSame
        default:
            false
        }
    }

    private static func port(_ url: URL) -> Int? {
        url.port ?? ["https": 443, "http": 80][url.scheme?.lowercased() ?? ""]
    }
}

/// Whose logins a field may be offered. Any app can report any address, so the address of a page
/// counts in a browser, or in an app the person approved.
public enum WebAccess: Equatable, Sendable {
    /// No web page around the field: the app is the target.
    case app
    /// The page's logins.
    case page(URL)
    /// A web page in a signed app the person said nothing about: the app's own logins, and the
    /// question for `host`.
    case ask(host: String, app: AllowedApp)
    /// A web page in an app the person refused, or that can prove no signature: the app's own
    /// logins, no question.
    case ownLoginsOnly

    /// Whether the logins found by a title may be shown: never next to a web page the app has no
    /// right to, whose title says what it wants.
    public var mayGuessByTitle: Bool {
        switch self {
        case .app, .page: true
        case .ask, .ownLoginsOnly: false
        }
    }
}
