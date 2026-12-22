import Foundation
import OnePassCore

/// What the privacy service says it offers (`GET /v1/config`).
public struct PrivacyServiceConfig: Equatable, Sendable, Decodable {
    /// The email breach check is available (the server has an HIBP key and a mailer).
    public var hibp: Bool
    /// The managed service is switched on.
    public var agent: Bool
    /// Hybrid public key (base64) the managed profile is sealed to: ML-KEM-1024 encapsulation key
    /// (1568 bytes) then X25519 public key (32).
    public var agentSealKey: String?
    public var mandateVersion: String
    public var attribution: String

    enum CodingKeys: String, CodingKey {
        case hibp, agent
        case agentSealKey = "agent_seal_key"
        case mandateVersion = "mandate_version"
        case attribution
    }

    /// Length of the hybrid seal key (core `privacy::key::SEAL_PUBLIC_LEN`).
    public static let sealKeyLength = 1600

    /// The 1600-byte hybrid seal key, nil when absent or malformed. A 32-byte X25519 key alone (the
    /// old format) is refused: the profile never leaves sealed to X25519 only.
    public var sealKey: Data? {
        agentSealKey.flatMap { Data(base64Encoded: $0) }.flatMap { $0.count == Self.sealKeyLength ? $0 : nil }
    }
}

/// Why a privacy call failed: the server's error codes (spec 8.1), plus the transport.
public enum PrivacyServiceError: Error, Equatable, Sendable {
    case badRequest
    case badSignature
    case staleRequest
    case notVerified
    case badCode
    case quota(retryAfter: Int?)
    case notConfigured
    case disabled
    case notFound
    case unavailable(retryAfter: Int?)
    case network
}

/// A managed mandate as the service reports it.
public struct PrivacyMandateStatus: Equatable, Sendable, Decodable {
    public struct Request: Equatable, Sendable, Decodable {
        public var id: String
        public var brokerId: String
        public var status: String
        public var sentAt: Int64?
        public var followUps: Int
        public var updatedAt: Int64

        enum CodingKeys: String, CodingKey {
            case id, status
            case brokerId = "broker_id"
            case sentAt = "sent_at"
            case followUps = "follow_ups"
            case updatedAt = "updated_at"
        }
    }

    public var id: String
    public var starts: String
    public var ends: String
    public var revoked: Bool
    public var requests: [Request]
}

/// One broker of a mandate as the service needs it.
public struct PrivacyMandateBroker: Equatable, Sendable, Encodable {
    public var id: String
    public var name: String
    public var email: String?
    /// `gdpr`, `ccpa`, `us_state` or `iowa`.
    public var law: String
    /// `en` or `fr`.
    public var language: String

    public init(id: String, name: String, email: String?, law: String, language: String) {
        self.id = id
        self.name = name
        self.email = email
        self.law = law
        self.language = language
    }
}

/// Client of the privacy function (spec section 8): the email breach check and the managed
/// service. Every call but `config` is signed with the account's privacy key by the core
/// (`signer`); an ephemeral session keeps no cookie, cache or credential. Nothing here logs an
/// address.
public struct PrivacyServiceClient: Sendable {
    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, URLResponse)
    /// Signs `method target body` at `created` (Unix seconds): the core's `privacySignRequest`.
    public typealias Signer = @Sendable (String, String, Data, Int64) async throws -> FfiPrivacySignedRequest

    /// The privacy function next to the mailbox function of the same server.
    public static func endpoint(mailbox: URL) -> URL {
        mailbox.deletingLastPathComponent().appending(path: "privacy")
    }

    static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 30
        return URLSession(configuration: config)
    }()

    let base: URL
    let signer: Signer
    let transport: Transport
    let now: @Sendable () -> Date

    public init(
        base: URL, signer: @escaping Signer, transport: Transport? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.base = base
        self.signer = signer
        self.transport = transport ?? { try await PrivacyServiceClient.session.data(for: $0) }
        self.now = now
    }

    // MARK: Requests

    func request(_ method: String, _ target: String, body: Data?) async throws -> URLRequest {
        var request = URLRequest(url: URL(string: base.absoluteString + target)!)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 30
        let bytes = body ?? Data()
        if body != nil {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = bytes
        }
        let signed = try await signer(method, target, bytes, Int64(now().timeIntervalSince1970))
        request.setValue(signed.contentDigest, forHTTPHeaderField: "Content-Digest")
        request.setValue(signed.signatureInput, forHTTPHeaderField: "Signature-Input")
        request.setValue(signed.signature, forHTTPHeaderField: "Signature")
        request.setValue(signed.privacyKey, forHTTPHeaderField: "Privacy-Key")
        return request
    }

    static func error(_ data: Data, _ http: HTTPURLResponse) -> PrivacyServiceError {
        let code = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? String
        let after = (http.value(forHTTPHeaderField: "Retry-After")).flatMap(Int.init)
        switch code {
        case "bad_request": return .badRequest
        case "bad_signature", "replayed": return .badSignature
        case "stale_request": return .staleRequest
        case "not_verified": return .notVerified
        case "bad_code": return .badCode
        case "quota", "pending": return .quota(retryAfter: after)
        case "not_configured": return .notConfigured
        case "disabled": return .disabled
        case "not_found", "no_route": return .notFound
        default: return .unavailable(retryAfter: after)
        }
    }

    func send(_ request: URLRequest) async throws(PrivacyServiceError) -> Data {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await transport(request)
        } catch {
            throw .network
        }
        guard let http = response as? HTTPURLResponse else { throw .network }
        guard (200..<300).contains(http.statusCode) else { throw Self.error(data, http) }
        return data
    }

    func signed(_ method: String, _ target: String, _ body: [String: Any]?) async throws(PrivacyServiceError) -> Data {
        let bytes = try body.map { b throws(PrivacyServiceError) in
            do {
                return try JSONSerialization.data(withJSONObject: b, options: [.sortedKeys])
            } catch {
                throw .badRequest
            }
        }
        let req: URLRequest
        do {
            req = try await request(method, target, body: bytes)
        } catch {
            throw .badSignature
        }
        return try await send(req)
    }

    // MARK: Calls

    /// What the server offers. Unsigned.
    public func config() async throws(PrivacyServiceError) -> PrivacyServiceConfig {
        var request = URLRequest(url: URL(string: base.absoluteString + "/v1/config")!)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let data = try await send(request)
        do {
            return try JSONDecoder().decode(PrivacyServiceConfig.self, from: data)
        } catch {
            throw .unavailable(retryAfter: nil)
        }
    }

    /// Mails a 6-digit ownership code to `email`.
    public func sendCode(email: String) async throws(PrivacyServiceError) {
        _ = try await signed("POST", "/v1/emails/code", ["email": email])
    }

    /// Proves ownership of `email` with the code it received.
    public func verify(email: String, code: String) async throws(PrivacyServiceError) {
        _ = try await signed("POST", "/v1/emails/verify", ["email": email, "code": code])
    }

    /// The raw answer of a breach check, for `VaultSession.privacyBreachReport`.
    public func check(email: String) async throws(PrivacyServiceError) -> Data {
        try await signed("POST", "/v1/emails/check", ["email": email])
    }

    /// Forgets a verified address and its cached result on the server.
    public func remove(email: String) async throws(PrivacyServiceError) {
        _ = try await signed("POST", "/v1/emails/remove", ["email": email])
    }

    /// Creates a managed mandate; returns its id.
    public func createMandate(
        email: String, mandateVersion: String, textSHA256: String, starts: String, ends: String,
        signature: Data, sealedProfile: Data, brokers: [PrivacyMandateBroker], appVersion: String
    ) async throws(PrivacyServiceError) -> String {
        let list: [[String: Any]] = brokers.map {
            ["id": $0.id, "name": $0.name, "email": $0.email ?? NSNull(), "law": $0.law, "language": $0.language]
        }
        let data = try await signed(
            "POST", "/v1/agent/mandates",
            [
                "email": email, "mandate_version": mandateVersion, "text_sha256": textSHA256,
                "starts": starts, "ends": ends, "signature": signature.base64EncodedString(),
                "sealed_profile": sealedProfile.base64EncodedString(), "brokers": list,
                "app_version": appVersion,
            ])
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let id = object["id"] as? String
        else { throw .unavailable(retryAfter: nil) }
        return id
    }

    /// The service's view of a mandate this key created.
    public func mandate(id: String) async throws(PrivacyServiceError) -> PrivacyMandateStatus {
        let data = try await signed("GET", "/v1/agent/mandates/\(id)", nil)
        do {
            return try JSONDecoder().decode(PrivacyMandateStatus.self, from: data)
        } catch {
            throw .unavailable(retryAfter: nil)
        }
    }

    /// Revokes a mandate: every queued letter is cancelled at once.
    public func revoke(mandateID: String) async throws(PrivacyServiceError) {
        _ = try await signed("POST", "/v1/agent/mandates/\(mandateID)/revoke", [:])
    }
}
