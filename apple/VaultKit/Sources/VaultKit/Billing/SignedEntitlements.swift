import CryptoKit
import Foundation

/// The entitlements server's answer, verified. The server sends
/// `base64url(payload JSON) "." base64url(Ed25519 signature over the first part)`; nothing in it
/// is read before the signature checks out with the embedded public key.
public struct SignedEntitlements: Sendable, Equatable {
    public enum Failure: Error, Equatable { case malformed, badSignature }

    public struct Grant: Sendable, Equatable, Decodable {
        public let app: String
        public let productID: String
        public let status: String
        public let expiresAt: Date?

        enum CodingKeys: String, CodingKey {
            case app, status
            case productID = "product_id"
            case expiresAt = "expires_at"
        }
    }

    /// The compact form, kept so the cache can verify it again on read.
    public let compact: String
    /// The app account token of the person the answer is for.
    public let account: String
    public let one: Grant?
    public let issuedAt: Date
    public let validUntil: Date

    private struct Payload: Decodable {
        let account: String
        let one: Grant?
        let issuedAt: Date
        let validUntil: Date

        enum CodingKeys: String, CodingKey {
            case account, one
            case issuedAt = "issued_at"
            case validUntil = "valid_until"
        }
    }

    public init(compact: String, publicKey: Curve25519.Signing.PublicKey) throws(Failure) {
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2, let signature = Data(base64URL: String(parts[1])),
            let payload = Data(base64URL: String(parts[0]))
        else { throw .malformed }
        guard publicKey.isValidSignature(signature, for: Data(parts[0].utf8)) else { throw .badSignature }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let raw = try decoder.singleValueContainer().decode(String.self)
            guard let date = Self.parseDate(raw) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: raw))
            }
            return date
        }
        guard let decoded = try? decoder.decode(Payload.self, from: payload) else { throw .malformed }
        self.compact = compact
        account = decoded.account
        one = decoded.one
        issuedAt = decoded.issuedAt
        validUntil = decoded.validUntil
    }

    /// Whether Soma One counts now for `account`: the answer is still fresh, it names this person,
    /// and its bundle is active (to its expiry) or in Apple's grace period (the server bounded it).
    public func grantsSomaOne(now: Date, account: String) -> Bool {
        guard now < validUntil, self.account.caseInsensitiveCompare(account) == .orderedSame, let one else {
            return false
        }
        switch one.status {
        case "active": return one.expiresAt.map { now < $0 } ?? true
        case "grace": return true
        default: return false
        }
    }

    /// Go writes RFC 3339 with or without fractional seconds.
    private static func parseDate(_ raw: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: raw) { return date }
        return ISO8601DateFormatter().date(from: raw)
    }
}

/// The last verified answer, in the App Group so extensions see it. Read verifies it again and
/// honours it only until its `valid_until` (seven days): offline, Soma One from another app then
/// stops counting, and Cléon's own purchases are untouched.
public struct SomaOneCache {
    private static let key = "cleon.somaOne.signed"
    private let defaults: UserDefaults
    private let publicKey: Curve25519.Signing.PublicKey

    public init(defaults: UserDefaults, publicKey: Curve25519.Signing.PublicKey) {
        self.defaults = defaults
        self.publicKey = publicKey
    }

    /// Stores `compact` only if it verifies.
    public func write(compact: String) throws(SignedEntitlements.Failure) {
        _ = try SignedEntitlements(compact: compact, publicKey: publicKey)
        defaults.set(compact, forKey: Self.key)
    }

    public func read() -> SignedEntitlements? {
        guard let compact = defaults.string(forKey: Self.key) else { return nil }
        return try? SignedEntitlements(compact: compact, publicKey: publicKey)
    }

    public func grantsSomaOne(now: Date, account: String) -> Bool {
        read()?.grantsSomaOne(now: now, account: account) ?? false
    }

    public func clear() { defaults.removeObject(forKey: Self.key) }
}
