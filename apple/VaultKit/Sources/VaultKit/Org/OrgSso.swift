import CryptoKit
import Foundation
import OnePassCore

/// OpenID Connect for an organisation's SSO (Business E5a): the app is a public client with PKCE
/// (ruling S4), redirect `me.somalabs.onepass.sso:/callback`. It fetches the IdP's discovery document
/// and keys itself, from the issuer in the org's signed configuration, never from the org server.
/// Nothing here holds a vault key: the ID token only proves who the member is to the IdP.
public enum OrgSso {
    public static let callbackScheme = "me.somalabs.onepass.sso"
    public static let redirectURI = "me.somalabs.onepass.sso:/callback"
    /// Discovery documents and key sets above this are refused (the core's `MAX_JWKS_BYTES`).
    public static let maxDocumentBytes = 64 * 1024

    public enum Failure: Error, Equatable, Sendable {
        /// The IdP could not be reached or answered something unusable.
        case idpUnavailable
        /// The sign-in was cancelled or the IdP refused it.
        case cancelled
        case refused(String)
    }

    /// The endpoints of an issuer's discovery document.
    public struct Discovery: Equatable, Sendable {
        public let authorization: URL
        public let token: URL
        public let jwks: URL
    }

    /// One authorization request: the URL to open, and what the callback and the token exchange need.
    public struct Request: Sendable {
        public let url: URL
        public let state: String
        public let verifier: String
    }

    /// The network, injectable for tests.
    public typealias Fetch = @Sendable (URLRequest) async throws -> (Data, URLResponse)

    public static let urlSession: Fetch = { request in
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        return try await URLSession(configuration: config).data(for: request)
    }

    /// The display name of a provider ("Google Workspace", "Microsoft Entra ID", "Okta"); nil for
    /// a generic issuer, which the app names by its host.
    public static func providerName(_ provider: FfiSsoProvider) -> String? {
        switch provider {
        case .google: "Google Workspace"
        case .entra: "Microsoft Entra ID"
        case .okta: "Okta"
        case .generic: nil
        }
    }

    /// `providerName`, or the issuer's host.
    public static func displayName(_ settings: FfiSsoSettings) -> String {
        providerName(settings.provider) ?? URL(string: settings.issuer)?.host() ?? settings.issuer
    }

    public static func discover(issuer: String, fetch: Fetch = urlSession) async throws(Failure) -> Discovery {
        let trimmed = issuer.hasSuffix("/") ? String(issuer.dropLast()) : issuer
        guard let url = URL(string: trimmed + "/.well-known/openid-configuration") else { throw .idpUnavailable }
        let doc = try await json(url, fetch: fetch)
        guard let auth = https(doc["authorization_endpoint"]), let token = https(doc["token_endpoint"]),
            let jwks = https(doc["jwks_uri"])
        else { throw .idpUnavailable }
        return Discovery(authorization: auth, token: token, jwks: jwks)
    }

    /// The key set at `discovery.jwks`, as bytes for the core's verifier.
    public static func keys(_ discovery: Discovery, fetch: Fetch = urlSession) async throws(Failure) -> Data {
        let (data, _) = try await bounded(discovery.jwks, fetch: fetch)
        return data
    }

    /// An authorization code request with PKCE (S256), `nonce` bound to what the token will prove.
    public static func request(
        _ discovery: Discovery, settings: FfiSsoSettings, nonce: String, loginHint: String? = nil
    ) -> Request {
        let verifier = randomURLSafe(32)
        let state = randomURLSafe(16)
        var c = URLComponents(url: discovery.authorization, resolvingAgainstBaseURL: false)!
        var items = c.queryItems ?? []
        items += [
            URLQueryItem(name: "response_type", value: "code"),
            URLQueryItem(name: "client_id", value: settings.clientId),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "scope", value: "openid email profile"),
            URLQueryItem(name: "state", value: state),
            URLQueryItem(name: "nonce", value: nonce),
            URLQueryItem(name: "code_challenge", value: challenge(verifier)),
            URLQueryItem(name: "code_challenge_method", value: "S256"),
        ]
        if settings.provider == .google, settings.domains.count == 1 {
            items.append(URLQueryItem(name: "hd", value: settings.domains[0]))
        }
        if let loginHint { items.append(URLQueryItem(name: "login_hint", value: loginHint)) }
        c.queryItems = items
        return Request(url: c.url!, state: state, verifier: verifier)
    }

    /// The code in `callback` once its state matches `request`.
    public static func code(from callback: URL, for request: Request) throws(Failure) -> String {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let value = { (name: String) in items.first { $0.name == name }?.value }
        if let error = value("error") { throw .refused(error) }
        guard value("state") == request.state, let code = value("code"), !code.isEmpty else { throw .cancelled }
        return code
    }

    /// Exchanges `code` for the ID token (public client: the verifier stands for a secret).
    public static func idToken(
        code: String, request: Request, discovery: Discovery, settings: FfiSsoSettings, fetch: Fetch = urlSession
    ) async throws(Failure) -> String {
        var post = URLRequest(url: discovery.token)
        post.httpMethod = "POST"
        post.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        post.setValue("application/json", forHTTPHeaderField: "Accept")
        var form = URLComponents()
        form.queryItems = [
            URLQueryItem(name: "grant_type", value: "authorization_code"),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "redirect_uri", value: redirectURI),
            URLQueryItem(name: "client_id", value: settings.clientId),
            URLQueryItem(name: "code_verifier", value: request.verifier),
        ]
        post.httpBody = Data((form.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B").utf8)
        let (data, response) = try await bounded(post, fetch: fetch)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let token = object["id_token"] as? String, !token.isEmpty
        else { throw .refused("token") }
        return token
    }

    /// The PKCE S256 challenge of `verifier`.
    public static func challenge(_ verifier: String) -> String {
        base64URL(Data(SHA256.hash(data: Data(verifier.utf8))))
    }

    // MARK: - Support

    private static func https(_ value: Any?) -> URL? {
        guard let s = value as? String, let url = URL(string: s), url.scheme == "https" else { return nil }
        return url
    }

    private static func json(_ url: URL, fetch: Fetch) async throws(Failure) -> [String: Any] {
        let (data, _) = try await bounded(url, fetch: fetch)
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw .idpUnavailable
        }
        return object
    }

    private static func bounded(_ url: URL, fetch: Fetch) async throws(Failure) -> (Data, URLResponse) {
        guard url.scheme == "https" else { throw .idpUnavailable }
        var get = URLRequest(url: url)
        get.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await bounded(get, fetch: fetch)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw .idpUnavailable }
        return (data, response)
    }

    private static func bounded(_ request: URLRequest, fetch: Fetch) async throws(Failure) -> (Data, URLResponse) {
        guard request.url?.scheme == "https" else { throw .idpUnavailable }
        let answer: (Data, URLResponse)
        do {
            answer = try await fetch(request)
        } catch {
            throw .idpUnavailable
        }
        guard answer.0.count <= maxDocumentBytes else { throw .idpUnavailable }
        return answer
    }

    private static func randomURLSafe(_ count: Int) -> String {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) }
        return base64URL(Data(bytes))
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
