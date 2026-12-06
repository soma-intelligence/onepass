import CryptoKit
import Foundation
import OnePassCore

/// The mission of one "Changer pour moi" run, in the OP-32 shape (spec 2026-12-04, 4.1): one site
/// (the item's eTLD+1), 10 minutes, and the hash of what was asked. The page may move between the
/// site and its subdomains; anything else ends the mission.
public struct ChangeMission: Sendable, Equatable {
    /// Lifetime of a mission (`MISSION_SECS` in the core).
    public static let duration: TimeInterval = 600

    /// The registrable domain (eTLD+1) the page may stay on.
    public let site: String
    /// `<scheme>://<host of the item>/.well-known/change-password`.
    public let startURL: URL
    public let expiresAt: Date
    /// SHA-256 (hex) of the request line ("change_password <site> <item id>"), for the audit.
    public let requestHash: String

    /// A mission for the login at `itemURL`. Nil when the URL has no host, is not `https` (a
    /// `scheme` other than https is for the tests' local sites only), or has no registrable domain.
    public init?(itemURL: String, itemID: String, now: Date = Date(), scheme: String = "https") {
        let text = itemURL.contains("://") ? itemURL : "https://" + itemURL
        guard let parsed = URLComponents(string: text), let host = parsed.host?.lowercased(), !host.isEmpty,
            parsed.scheme?.lowercased() == scheme
        else { return nil }
        let site = registrableDomain(host: host) ?? (scheme == "https" ? nil : host)
        guard let site else { return nil }
        var start = URLComponents()
        start.scheme = scheme
        start.host = host
        start.port = parsed.port
        start.path = "/.well-known/change-password"
        guard let url = start.url else { return nil }
        self.site = site
        self.startURL = url
        self.expiresAt = now.addingTimeInterval(Self.duration)
        self.requestHash = Self.sha256Hex("change_password \(site) \(itemID)")
    }

    /// The page at `url` is still inside the mission: same scheme, the site or a subdomain.
    public func allows(_ url: URL?) -> Bool {
        guard let url, let host = url.host?.lowercased(), url.scheme?.lowercased() == startURL.scheme else {
            return false
        }
        return host == site || host.hasSuffix("." + site)
    }

    public func expired(at now: Date = Date()) -> Bool { now >= expiresAt }

    private static func sha256Hex(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
