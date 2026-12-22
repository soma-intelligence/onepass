/// What an app draws its windows with, which decides how to ask it for its Accessibility tree. An
/// Electron or Chromium app builds the tree of its web pages only once an assistive app asks.
public enum AppEngine: Sendable, Equatable {
    case native, electron, chromium

    /// From the bundle id and the names in the app's `Contents/Frameworks`.
    public static func of(bundleID: String?, frameworks: [String]) -> AppEngine {
        if frameworks.contains("Electron Framework.framework") { return .electron }
        if BrowserFamily(bundleID: bundleID)?.isChromium == true { return .chromium }
        return frameworks.contains(where: chromiumFrameworks.contains) ? .chromium : .native
    }

    private static let chromiumFrameworks: Set<String> = [
        "Chromium Framework.framework", "Chromium Embedded Framework.framework", "Google Chrome Framework.framework",
        "Microsoft Edge Framework.framework", "Brave Browser Framework.framework", "Vivaldi Framework.framework",
        "Opera Framework.framework",
    ]

    /// The attributes to set on the app, in order. `AXEnhancedUserInterface` goes to Chromium apps
    /// alone: elsewhere it makes the windows skip or slow their own animations. An app that does not
    /// know `AXManualAccessibility` answers that it does not, and nothing changes.
    public var treeRequests: [String] {
        switch self {
        case .native, .electron: ["AXManualAccessibility"]
        case .chromium: ["AXManualAccessibility", "AXEnhancedUserInterface"]
        }
    }
}
