import Foundation
import Testing
@testable import VaultKit

@Suite("Org create link")
struct OrgCreateLinkTests {
    static let hosted = URL(string: "https://mailbox.somalabs.me/functions/v1/mailbox")!
    static let invite = "inv-" + String(repeating: "ab12", count: 16)
    static let encoded = "https%3A%2F%2Fmailbox.somalabs.me%2Ffunctions%2Fv1%2Fmailbox"

    private func link(_ text: String) -> URL { URL(string: text)! }

    @Test func parses_valid_link() throws {
        let url = link("onepass://org/create?invite=\(Self.invite)&server=\(Self.encoded)")
        let parsed = try #require(OrgCreateLink(url: url, hosted: Self.hosted))
        #expect(parsed.invite == Self.invite)
        #expect(parsed.server == Self.hosted)
    }

    @Test func rejects_other_server() {
        let other = "https%3A%2F%2Fevil.example%2Ffunctions%2Fv1%2Fmailbox"
        let url = link("onepass://org/create?invite=\(Self.invite)&server=\(other)")
        #expect(OrgCreateLink(url: url, hosted: Self.hosted) == nil)
        let good = link("onepass://org/create?invite=\(Self.invite)&server=\(Self.encoded)")
        #expect(OrgCreateLink(url: good, hosted: nil) == nil)
    }

    @Test func rejects_bad_invite() {
        let short = "inv-" + String(repeating: "a", count: 63)
        let nonHex = "inv-" + String(repeating: "g", count: 64)
        let bare = String(repeating: "a", count: 64)
        let upper = "inv-" + String(repeating: "A", count: 64)
        for bad in [short, nonHex, bare, upper] {
            let url = link("onepass://org/create?invite=\(bad)&server=\(Self.encoded)")
            #expect(OrgCreateLink(url: url, hosted: Self.hosted) == nil)
        }
        #expect(OrgCreateLink(url: link("onepass://org/create?server=\(Self.encoded)"), hosted: Self.hosted) == nil)
    }

    @Test func rejects_other_path() {
        let url = link("onepass://org/join?invite=\(Self.invite)&server=\(Self.encoded)")
        #expect(OrgCreateLink(url: url, hosted: Self.hosted) == nil)
    }

    /// A refused create link is still recognised as one, so the app says so (toast) instead of
    /// dropping it; other links are not.
    @Test func refused_create_link_still_recognised() {
        let other = "https%3A%2F%2Fmailbox.somalabs.me%2Ffunctions%2Fv1%2Fmailbox%2Fextra"
        let refused = [
            link("onepass://org/create?invite=\(Self.invite)&server=\(other)"),
            link("onepass://org/create?invite=bad&server=\(Self.encoded)"),
            link("onepass://org/create"),
            link("ONEPASS://ORG/create/"),
        ]
        for url in refused {
            #expect(OrgCreateLink(url: url, hosted: Self.hosted) == nil)
            #expect(OrgCreateLink.isCreateLink(url))
        }
        for url in [
            link("onepass://org/join?invite=\(Self.invite)"), link("onepass://item/create"),
            link("https://org/create"), link("onepass://org/created"),
        ] {
            #expect(!OrgCreateLink.isCreateLink(url))
        }
    }
}
