import CryptoKit
import Foundation
import Testing

@testable import VaultKit

/// A transport that answers from a closure and records every request.
private final class StubTransport: SomaOneTransport, @unchecked Sendable {
    var requests: [URLRequest] = []
    var reply: (URLRequest) -> (Int, Data)

    init(reply: @escaping (URLRequest) -> (Int, Data)) { self.reply = reply }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let (status, body) = reply(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
        return (body, response)
    }
}

private final class MemorySessionStore: SomaOneSessionStore, @unchecked Sendable {
    var session: SomaOneSession?
    func load() -> SomaOneSession? { session }
    func save(_ session: SomaOneSession) { self.session = session }
    func clear() { session = nil }
}

struct SomaOneClientTests {
    private let base = URL(string: "https://example.test/entitlements")!
    private let account = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    private let key = Curve25519.Signing.PrivateKey()

    private func signedBody(account: String? = nil, one: Bool = true) throws -> Data {
        let oneJSON = one ? #"{"app":"news","product_id":"me.somalabs.news.one.annual","status":"active","expires_at":"2099-01-01T00:00:00Z"}"# : "null"
        let json = #"{"account":"\#(account ?? self.account)","one":\#(oneJSON),"apps":{},"issued_at":"2026-12-04T00:00:00Z","valid_until":"2099-01-01T00:00:00Z"}"#
        let head = Data(json.utf8).base64URLEncodedString()
        let sig = try key.signature(for: Data(head.utf8)).base64URLEncodedString()
        return try JSONEncoder().encode(["signed": head + "." + sig])
    }

    private func client(_ transport: StubTransport, _ store: MemorySessionStore) -> SomaOneClient {
        SomaOneClient(baseURL: base, publicKey: key.publicKey, transport: transport, sessions: store)
    }

    @Test func startSessionStoresTheSession() async throws {
        let transport = StubTransport { _ in
            (200, Data(#"{"session_token":"s1","app_account_token":"6F9619FF-8B86-D011-B42D-00C04FC964FF"}"#.utf8))
        }
        let store = MemorySessionStore()
        let session = try await client(transport, store).startSession(identityToken: "id", nonce: "n")
        #expect(session.token == "s1")
        #expect(session.appAccountToken == UUID(uuidString: account))
        #expect(store.session == session)
        let req = try #require(transport.requests.first)
        #expect(req.url?.absoluteString == "https://example.test/entitlements/v1/session")
        #expect(req.httpMethod == "POST")
        let body = try JSONDecoder().decode([String: String].self, from: req.httpBody ?? Data())
        #expect(body == ["identity_token": "id", "nonce": "n"])
    }

    @Test func entitlementsNeedASession() async {
        let transport = StubTransport { _ in (200, Data()) }
        await #expect(throws: SomaOneClient.Failure.notSignedIn) {
            _ = try await client(transport, MemorySessionStore()).entitlements()
        }
        #expect(transport.requests.isEmpty)
    }

    @Test func entitlementsAreVerifiedAndBearerSent() async throws {
        let body = try signedBody()
        let transport = StubTransport { _ in (200, body) }
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        let answer = try await client(transport, store).entitlements()
        #expect(answer.one?.app == "news")
        #expect(transport.requests.first?.value(forHTTPHeaderField: "Authorization") == "Bearer s1")
    }

    @Test func answerForAnotherAccountIsRefused() async throws {
        let body = try signedBody(account: "00000000-0000-0000-0000-000000000000")
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        await #expect(throws: SomaOneClient.Failure.invalidAnswer) {
            _ = try await client(StubTransport { _ in (200, body) }, store).entitlements()
        }
    }

    @Test func unauthorizedClearsTheSession() async {
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        await #expect(throws: SomaOneClient.Failure.unauthorized) {
            _ = try await client(StubTransport { _ in (401, Data()) }, store).entitlements()
        }
        #expect(store.session == nil)
    }

    @Test func postTransactionSendsTheJWS() async throws {
        let body = try signedBody()
        let transport = StubTransport { _ in (200, body) }
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        _ = try await client(transport, store).postTransaction(jws: "a.b.c")
        let req = try #require(transport.requests.first)
        #expect(req.url?.path == "/entitlements/v1/transactions")
        let sent = try JSONDecoder().decode([String: String].self, from: req.httpBody ?? Data())
        #expect(sent == ["signed_transaction": "a.b.c"])
    }

    @Test func serverErrorIsReported() async {
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        await #expect(throws: SomaOneClient.Failure.server(409)) {
            _ = try await client(StubTransport { _ in (409, Data()) }, store).postTransaction(jws: "x")
        }
        #expect(store.session != nil)
    }

    @Test func deleteAccountClearsTheSession() async throws {
        let transport = StubTransport { _ in (204, Data()) }
        let store = MemorySessionStore()
        store.session = SomaOneSession(token: "s1", appAccountToken: UUID(uuidString: account)!)
        try await client(transport, store).deleteAccount()
        #expect(transport.requests.first?.httpMethod == "DELETE")
        #expect(store.session == nil)
    }
}

struct SomaOneKeychainSessionTests {
    @Test func savesLoadsAndClears() {
        let store = KeychainSomaOneSessionStore(keychain: InMemoryKeychain())
        #expect(store.load() == nil)
        let session = SomaOneSession(token: "s1", appAccountToken: UUID())
        store.save(session)
        #expect(store.load() == session)
        store.clear()
        #expect(store.load() == nil)
    }
}
