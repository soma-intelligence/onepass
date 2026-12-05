import Foundation
import Testing

@testable import VaultKit

/// The OIDC client of an organisation's SSO (Business E5a): PKCE, the authorization request, the
/// callback checks and the IdP fetches, over a fake network.
@Suite("Org SSO")
struct OrgSsoTests {
    static let settings = FfiSsoSettings(
        provider: .google, issuer: "https://accounts.google.com", clientId: "cleon.apps.googleusercontent.com",
        domains: ["acme.com"], joinRequired: true, sessionHours: 0)

    static let discovery = OrgSso.Discovery(
        authorization: URL(string: "https://accounts.google.com/o/oauth2/v2/auth")!,
        token: URL(string: "https://oauth2.googleapis.com/token")!,
        jwks: URL(string: "https://www.googleapis.com/oauth2/v3/certs")!)

    /// Answers `documents[url]` with 200, anything else with 404.
    static func fetch(_ documents: [String: String], seen: Recorder? = nil) -> OrgSso.Fetch {
        { request in
            let url = request.url!.absoluteString
            await seen?.add(url)
            let body = documents[url]
            let response = HTTPURLResponse(
                url: request.url!, statusCode: body == nil ? 404 : 200, httpVersion: nil, headerFields: nil)!
            return (Data((body ?? "").utf8), response)
        }
    }

    actor Recorder {
        var urls: [String] = []
        func add(_ url: String) { urls.append(url) }
    }

    @Test func pkceChallengeMatchesRFC7636() {
        // RFC 7636 appendix B.
        #expect(
            OrgSso.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
                == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func requestCarriesNoncePkceAndTheGoogleDomain() throws {
        let r = OrgSso.request(Self.discovery, settings: Self.settings, nonce: "n-1")
        let items = try #require(URLComponents(url: r.url, resolvingAgainstBaseURL: false)?.queryItems)
        let value = { (name: String) in items.first { $0.name == name }?.value }
        #expect(value("response_type") == "code")
        #expect(value("client_id") == Self.settings.clientId)
        #expect(value("redirect_uri") == OrgSso.redirectURI)
        #expect(value("nonce") == "n-1")
        #expect(value("state") == r.state)
        #expect(value("code_challenge") == OrgSso.challenge(r.verifier))
        #expect(value("code_challenge_method") == "S256")
        #expect(value("hd") == "acme.com")
        #expect(value("scope")?.contains("openid") == true)
        let again = OrgSso.request(Self.discovery, settings: Self.settings, nonce: "n-1")
        #expect(again.verifier != r.verifier)
        #expect(again.state != r.state)
    }

    @Test func callbackNeedsTheSameState() throws {
        let r = OrgSso.request(Self.discovery, settings: Self.settings, nonce: "n")
        let good = URL(string: "\(OrgSso.redirectURI)?code=abc&state=\(r.state)")!
        #expect(try OrgSso.code(from: good, for: r) == "abc")
        let forged = URL(string: "\(OrgSso.redirectURI)?code=abc&state=other")!
        #expect(throws: OrgSso.Failure.cancelled) { try OrgSso.code(from: forged, for: r) }
        let denied = URL(string: "\(OrgSso.redirectURI)?error=access_denied&state=\(r.state)")!
        #expect(throws: OrgSso.Failure.refused("access_denied")) { try OrgSso.code(from: denied, for: r) }
    }

    @Test func discoveryIsHttpsOnly() async throws {
        let doc = """
            {"authorization_endpoint":"https://idp.acme.com/auth","token_endpoint":"https://idp.acme.com/token",
             "jwks_uri":"https://idp.acme.com/keys"}
            """
        let fetch = Self.fetch([
            "https://idp.acme.com/.well-known/openid-configuration": doc,
            "https://idp.acme.com/keys": #"{"keys":[]}"#,
        ])
        let d = try await OrgSso.discover(issuer: "https://idp.acme.com/", fetch: fetch)
        #expect(d.jwks.absoluteString == "https://idp.acme.com/keys")
        #expect(try await OrgSso.keys(d, fetch: fetch) == Data(#"{"keys":[]}"#.utf8))

        let plain = Self.fetch([
            "https://idp.acme.com/.well-known/openid-configuration":
                #"{"authorization_endpoint":"https://idp.acme.com/auth","token_endpoint":"https://idp.acme.com/token","jwks_uri":"http://idp.acme.com/keys"}"#
        ])
        await #expect(throws: OrgSso.Failure.idpUnavailable) {
            try await OrgSso.discover(issuer: "https://idp.acme.com", fetch: plain)
        }
        await #expect(throws: OrgSso.Failure.idpUnavailable) {
            try await OrgSso.discover(issuer: "http://idp.acme.com", fetch: plain)
        }
        let big = Self.fetch([
            "https://idp.acme.com/.well-known/openid-configuration": String(repeating: " ", count: 70_000) + "{}"
        ])
        await #expect(throws: OrgSso.Failure.idpUnavailable) {
            try await OrgSso.discover(issuer: "https://idp.acme.com", fetch: big)
        }
    }

    @Test func tokenExchangeSendsTheVerifier() async throws {
        let r = OrgSso.request(Self.discovery, settings: Self.settings, nonce: "n")
        let seen = Body()
        let fetch: OrgSso.Fetch = { request in
            await seen.set(String(decoding: request.httpBody ?? Data(), as: UTF8.self))
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (Data(#"{"id_token":"a.b.c","access_token":"x"}"#.utf8), response)
        }
        let token = try await OrgSso.idToken(
            code: "abc", request: r, discovery: Self.discovery, settings: Self.settings, fetch: fetch)
        #expect(token == "a.b.c")
        let body = await seen.value
        #expect(body.contains("grant_type=authorization_code"))
        #expect(body.contains("code_verifier=\(r.verifier)"))
        #expect(!body.contains("client_secret"))
    }

    actor Body {
        var value = ""
        func set(_ v: String) { value = v }
    }

    @Test func displayNames() {
        #expect(OrgSso.displayName(Self.settings) == "Google Workspace")
        let generic = FfiSsoSettings(
            provider: .generic, issuer: "https://login.acme.com", clientId: "c", domains: ["acme.com"],
            joinRequired: false, sessionHours: 0)
        #expect(OrgSso.displayName(generic) == "login.acme.com")
    }
}
