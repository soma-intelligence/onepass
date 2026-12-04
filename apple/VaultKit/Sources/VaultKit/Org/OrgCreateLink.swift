import Foundation

/// The `onepass://org/create?invite=...&server=...` link the landing's welcome page opens after a
/// Cleon Business payment. It pre-fills the "create an organisation" sheet. The invite is a secret:
/// never logged, never part of a description.
public struct OrgCreateLink: Equatable, Sendable {
    public let invite: String
    public let server: URL

    /// Accepts only `onepass://org/create` with an `inv-` plus 64 lowercase hex invite and a server
    /// equal to `hosted` (the hosted instance of this build); anything else is `nil`.
    public init?(url: URL, hosted: URL?) {
        guard url.scheme?.lowercased() == "onepass", url.host()?.lowercased() == "org",
              url.path() == "/create" || url.path() == "/create/",
              let hosted,
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems
        else { return nil }
        let invites = items.filter { $0.name == "invite" }
        let servers = items.filter { $0.name == "server" }
        guard invites.count == 1, servers.count == 1,
              let invite = invites[0].value, let serverText = servers[0].value,
              Self.isInvite(invite),
              let server = URL(string: serverText),
              Self.normalized(server) == Self.normalized(hosted)
        else { return nil }
        self.invite = invite
        self.server = hosted
    }

    /// Whether `url` is shaped like a create link (any content), to route it before the other links.
    public static func isCreateLink(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "onepass", url.host()?.lowercased() == "org" else { return false }
        return url.path() == "/create" || url.path() == "/create/"
    }

    private static func isInvite(_ text: String) -> Bool {
        guard text.hasPrefix("inv-"), text.utf8.count == 68 else { return false }
        return text.utf8.dropFirst(4).allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
    }

    private static func normalized(_ url: URL) -> String {
        var text = url.absoluteString
        while text.hasSuffix("/") { text.removeLast() }
        return text
    }
}
