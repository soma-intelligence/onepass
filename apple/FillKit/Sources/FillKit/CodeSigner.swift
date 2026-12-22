import Foundation

/// Who signed the code of a running app, once its signature was checked against Apple's chain.
public struct CodeSigner: Sendable, Equatable {
    /// The code signing identifier (the bundle id for an app signed as shipped).
    public var identifier: String?
    /// The signing team. Apple's own apps carry none.
    public var team: String?
    /// Signed by Apple itself (`anchor apple`), not by a developer Apple certified.
    public var isApple: Bool

    public init(identifier: String? = nil, team: String? = nil, isApple: Bool = false) {
        self.identifier = identifier
        self.team = team
        self.isApple = isApple
    }

    /// What an approval is pinned to, nil for an app that is unsigned, signed ad hoc or Apple's.
    public var app: AllowedApp? {
        guard let identifier, let team, !identifier.isEmpty, !team.isEmpty else { return nil }
        return AllowedApp(bundleID: identifier, teamID: team)
    }
}

/// A bundle id is only what an app says of itself: any app may take a browser's. The address a
/// browser reports counts once its maker signed the running code.
extension KnownBrowsers {
    enum Maker: Equatable {
        case apple
        case team(String)
    }

    /// The maker of the browsers whose id starts with each prefix, in lower case. The teams are
    /// those of the shipped apps (`codesign -dv`), checked on 2026-12-21 against Installomator's list.
    private static let makers: [(prefix: String, maker: Maker)] = [
        ("com.apple.safari", .apple),
        ("com.google.chrome", .team("EQHXZ8M8AV")),
        ("com.microsoft.edgemac", .team("UBF8T346G9")),
        ("com.brave.browser", .team("KL8N8XSYF4")),
        ("com.operasoftware.", .team("A2P9LX4JPN")),
        ("company.thebrowser.browser", .team("S6N382Y83G")),
        ("com.kagi.kagimacos", .team("TFVG979488")),
        ("org.mozilla.", .team("43AQ936H96")),
        ("org.torproject.torbrowser", .team("MADPSAYN6T")),
        ("com.duckduckgo.macos.browser", .team("HKE973VLUW")),
    ]

    /// Nil for an app that is no known browser, and for the browsers whose team is not known
    /// (Chromium builds, Vivaldi, Zen): the person is asked about those, as for any other app.
    static func maker(of bundleID: String) -> Maker? {
        guard contains(bundleID) else { return nil }
        let id = bundleID.lowercased()
        return makers.first { id.hasPrefix($0.prefix) }?.maker
    }

    /// Whether the code of `signer` is the browser `bundleID` names, by the maker it is known for.
    static func isGenuine(_ bundleID: String, signer: CodeSigner?) -> Bool {
        guard let maker = maker(of: bundleID), let signer,
            signer.identifier?.caseInsensitiveCompare(bundleID) == .orderedSame
        else { return false }
        switch maker {
        case .apple: return signer.isApple
        case .team(let team): return signer.team == team
        }
    }
}
