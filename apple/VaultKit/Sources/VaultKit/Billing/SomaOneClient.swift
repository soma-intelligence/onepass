import CryptoKit
import Foundation

/// Sends one request. `URLSessionTransport` in the app, a stub in tests.
public protocol SomaOneTransport: Sendable {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

public struct URLSessionTransport: SomaOneTransport {
    private let session: URLSession

    public init(session: URLSession = .shared) { self.session = session }

    public func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http)
    }
}

/// A session with the entitlements server: its token, and the app account token StoreKit
/// purchases carry so App Store notifications find the person.
public struct SomaOneSession: Sendable, Equatable, Codable {
    public let token: String
    public let appAccountToken: UUID

    public init(token: String, appAccountToken: UUID) {
        self.token = token
        self.appAccountToken = appAccountToken
    }
}

/// Where the session lives: the Keychain in the app, memory in tests.
public protocol SomaOneSessionStore: Sendable {
    func load() -> SomaOneSession?
    func save(_ session: SomaOneSession)
    func clear()
}

/// The client of the Soma One entitlements server. Billing only: it never sees a vault, an
/// account of the mailbox or an organisation. Every answer is verified before it is returned.
public actor SomaOneClient {
    public enum Failure: Error, Equatable {
        case notSignedIn, unauthorized, invalidAnswer, server(Int)
    }

    private let baseURL: URL
    private let publicKey: Curve25519.Signing.PublicKey
    private let transport: SomaOneTransport
    private let sessions: SomaOneSessionStore

    public init(
        baseURL: URL, publicKey: Curve25519.Signing.PublicKey, transport: SomaOneTransport,
        sessions: SomaOneSessionStore
    ) {
        self.baseURL = baseURL
        self.publicKey = publicKey
        self.transport = transport
        self.sessions = sessions
    }

    public var session: SomaOneSession? { sessions.load() }

    /// Trades a Sign in with Apple identity token (and the raw nonce whose SHA-256 the app put in
    /// the request) for a session, and keeps it.
    public func startSession(identityToken: String, nonce: String) async throws -> SomaOneSession {
        let data = try await call("v1/session", method: "POST", body: ["identity_token": identityToken, "nonce": nonce], bearer: nil)
        struct Reply: Decodable {
            let session_token: String
            let app_account_token: String
        }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
            let account = UUID(uuidString: reply.app_account_token), !reply.session_token.isEmpty
        else { throw Failure.invalidAnswer }
        let session = SomaOneSession(token: reply.session_token, appAccountToken: account)
        sessions.save(session)
        return session
    }

    public func entitlements() async throws -> SignedEntitlements {
        let session = try requireSession()
        return try verified(try await call("v1/entitlements", method: "GET", body: nil, bearer: session), for: session)
    }

    /// Sends a verified StoreKit transaction's JWS right after a purchase or restore.
    public func postTransaction(jws: String) async throws -> SignedEntitlements {
        let session = try requireSession()
        let data = try await call("v1/transactions", method: "POST", body: ["signed_transaction": jws], bearer: session)
        return try verified(data, for: session)
    }

    /// Marks the server account deleted (App Review) and forgets the session. Subscriptions stay
    /// with Apple.
    public func deleteAccount() async throws {
        let session = try requireSession()
        _ = try await call("v1/account", method: "DELETE", body: nil, bearer: session)
        sessions.clear()
    }

    public func signOut() { sessions.clear() }

    // MARK: - Private

    private func requireSession() throws -> SomaOneSession {
        guard let session = sessions.load() else { throw Failure.notSignedIn }
        return session
    }

    private func verified(_ data: Data, for session: SomaOneSession) throws -> SignedEntitlements {
        struct Reply: Decodable { let signed: String }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
            let answer = try? SignedEntitlements(compact: reply.signed, publicKey: publicKey),
            answer.account.caseInsensitiveCompare(session.appAccountToken.uuidString) == .orderedSame
        else { throw Failure.invalidAnswer }
        return answer
    }

    private func call(_ path: String, method: String, body: [String: String]?, bearer: SomaOneSession?) async throws -> Data {
        var request = URLRequest(url: baseURL.appending(path: path))
        request.httpMethod = method
        request.timeoutInterval = 20
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(body)
        }
        if let bearer { request.setValue("Bearer \(bearer.token)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await transport.send(request)
        switch response.statusCode {
        case 200..<300:
            return data
        case 401:
            sessions.clear()
            throw Failure.unauthorized
        default:
            throw Failure.server(response.statusCode)
        }
    }
}
