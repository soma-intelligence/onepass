import Foundation
import Security
import Synchronization

/// The copy of an account's Secret Key that iCloud Keychain carries to the user's other devices
/// (spec 2026-11-25 onboarding iCloud join, spec 2026-12-05 password-only join). A new device lists
/// every copy it finds (`entries()`, attributes only) and asks for the master password of the
/// account the user picks. The device-only copy (`SecretKeyVault`) stays the one unlocks read; this
/// one is written after an unlock or a creation on a personal device, and read only to join.
///
/// Trade-off: whoever holds the Apple ID and the passcode of one of the user's devices (which open
/// iCloud Keychain) needs only the master password.
public protocol SyncedSecretKeyStore: Sendable {
    func read(accountID: String) throws -> Data?
    /// What the new device's first screen shows about the account before any unlock (not secret).
    func label(accountID: String) throws -> SyncedSecretKeyLabel?
    /// Every copy this iCloud Keychain holds, attributes only: no Secret Key is read.
    func entries() throws -> [SyncedSecretKeyEntry]
    func write(accountID: String, _ data: Data, label: SyncedSecretKeyLabel) throws
    func delete(accountID: String) throws
}

extension SyncedSecretKeyStore {
    /// The account owner's first name, stored beside the key.
    public func owner(accountID: String) throws -> String? { try label(accountID: accountID)?.owner }
}

/// What is stored beside a Secret Key copy, readable before any unlock: who the account is and where
/// it syncs, so a new device names it and knows how to fetch it. Nothing in it is secret (the org
/// server and the org id are in every join link of the org).
///
/// Stored as JSON in `kSecAttrComment` (`v` names the version); the owner's first name also stays
/// alone in `kSecAttrGeneric`, as builds before the label read it. A copy without the JSON (written
/// before the label) reads as a personal account of unknown sync home.
public struct SyncedSecretKeyLabel: Equatable, Sendable {
    public enum Kind: String, Sendable {
        case personal
        /// A managed (organisation) account.
        case org
    }

    /// Where the account's data lives.
    public enum SyncHome: String, Sendable {
        case iCloud = "icloud"
        case mailbox
        /// A copy written before the label.
        case unknown
    }

    public static let version = 1

    public var owner: String?
    public var kind: Kind
    public var orgName: String?
    /// 32 hex characters, for an org account.
    public var orgID: String?
    /// The server of an org account or of a self-hosted mailbox. Nil: iCloud, or the Cleon server.
    public var server: String?
    public var syncHome: SyncHome

    public init(
        owner: String?, kind: Kind = .personal, orgName: String? = nil, orgID: String? = nil, server: String? = nil,
        syncHome: SyncHome = .unknown
    ) {
        self.owner = owner
        self.kind = kind
        self.orgName = orgName
        self.orgID = orgID
        self.server = server
        self.syncHome = syncHome
    }

    /// A copy written before the label: personal, the owner's name alone.
    public static func legacy(owner: String?) -> SyncedSecretKeyLabel {
        SyncedSecretKeyLabel(owner: owner, kind: .personal, syncHome: .unknown)
    }

    private struct Wire: Codable {
        var v: Int
        var owner: String?
        var kind: String
        var org: String?
        var orgID: String?
        var server: String?
        var sync: String
    }

    /// The JSON stored in `kSecAttrComment`.
    public var encoded: String {
        let wire = Wire(
            v: Self.version, owner: owner, kind: kind.rawValue, org: orgName, orgID: orgID, server: server,
            sync: syncHome.rawValue)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard let data = try? encoder.encode(wire) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    /// The label of a stored copy: the JSON when it reads (an unknown kind or sync home of a later
    /// version reads as personal and unknown), else the legacy name alone.
    public static func decode(comment: String?, generic: Data?) -> SyncedSecretKeyLabel {
        let plainOwner = generic.flatMap { data -> String? in
            let name = String(decoding: data, as: UTF8.self)
            return name.isEmpty ? nil : name
        }
        guard let comment, let data = comment.data(using: .utf8),
            let wire = try? JSONDecoder().decode(Wire.self, from: data), wire.v >= 1
        else { return .legacy(owner: plainOwner) }
        let owner = wire.owner.flatMap { $0.isEmpty ? nil : $0 } ?? plainOwner
        return SyncedSecretKeyLabel(
            owner: owner, kind: Kind(rawValue: wire.kind) ?? .personal, orgName: wire.org, orgID: wire.orgID,
            server: wire.server, syncHome: SyncHome(rawValue: wire.sync) ?? .unknown)
    }
}

/// One Secret Key copy found in iCloud Keychain, without the key.
public struct SyncedSecretKeyEntry: Equatable, Identifiable, Sendable {
    public let accountID: String
    public let label: SyncedSecretKeyLabel

    public var id: String { accountID }

    public init(accountID: String, label: SyncedSecretKeyLabel) {
        self.accountID = accountID
        self.label = label
    }

    /// The order a new device lists them in: personal accounts first, then by name.
    public static func listed(_ entries: [SyncedSecretKeyEntry]) -> [SyncedSecretKeyEntry] {
        entries.sorted {
            let a = ($0.label.kind == .personal ? 0 : 1, ($0.label.orgName ?? $0.label.owner ?? "").lowercased())
            let b = ($1.label.kind == .personal ? 0 : 1, ($1.label.orgName ?? $1.label.owner ?? "").lowercased())
            return a == b ? $0.accountID < $1.accountID : a < b
        }
    }

    /// An account id as the store writes it: 32 lowercase hex characters.
    public static func isAccountID(_ text: String) -> Bool {
        text.count == 32 && text.unicodeScalars.allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
    }
}

/// Synchronizable generic-password items in the data protection keychain, shared access group,
/// `kSecAttrAccessibleWhenUnlocked` (a synchronizable item cannot be "this device only").
public struct ICloudKeychainSecretKeys: SyncedSecretKeyStore {
    public static let service = "me.somalabs.onepass.icloud"
    static let accountPrefix = "secretkey."

    public let accessGroup: String?

    public init(accessGroup: String?) {
        self.accessGroup = accessGroup
    }

    static func account(_ accountID: String) -> String { "\(accountPrefix)\(accountID)" }

    private var baseQuery: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrSynchronizable as String: true,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    private func query(_ accountID: String) -> [String: Any] {
        var query = baseQuery
        query[kSecAttrAccount as String] = Self.account(accountID)
        return query
    }

    public func read(accountID: String) throws -> Data? {
        var query = query(accountID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        default: throw KeychainError.unexpectedStatus(status)
        }
    }

    public func label(accountID: String) throws -> SyncedSecretKeyLabel? {
        var query = query(accountID)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let attributes = result as? [String: Any] else { return nil }
            return Self.label(of: attributes)
        case errSecItemNotFound: return nil
        default: throw KeychainError.unexpectedStatus(status)
        }
    }

    public func entries() throws -> [SyncedSecretKeyEntry] {
        var query = baseQuery
        // Attributes only: the keys stay in the keychain until the user picks an account.
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            let items = (result as? [[String: Any]]) ?? []
            return items.compactMap { attributes in
                guard let account = attributes[kSecAttrAccount as String] as? String,
                    account.hasPrefix(Self.accountPrefix)
                else { return nil }
                let accountID = String(account.dropFirst(Self.accountPrefix.count))
                guard SyncedSecretKeyEntry.isAccountID(accountID) else { return nil }
                return SyncedSecretKeyEntry(accountID: accountID, label: Self.label(of: attributes))
            }
        case errSecItemNotFound: return []
        default: throw KeychainError.unexpectedStatus(status)
        }
    }

    private static func label(of attributes: [String: Any]) -> SyncedSecretKeyLabel {
        SyncedSecretKeyLabel.decode(
            comment: attributes[kSecAttrComment as String] as? String,
            generic: attributes[kSecAttrGeneric as String] as? Data)
    }

    public func write(accountID: String, _ data: Data, label: SyncedSecretKeyLabel) throws {
        let query = query(accountID)
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked,
            kSecAttrLabel as String: "OnePass Secret Key",
            kSecAttrGeneric as String: Data((label.owner ?? "").utf8),
            kSecAttrComment as String: label.encoded,
        ]
        var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add.merge(update) { _, new in new }
            status = SecItemAdd(add as CFDictionary, nil)
            if status == errSecDuplicateItem {
                status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            }
        }
        guard status == errSecSuccess else { throw KeychainError.unexpectedStatus(status) }
    }

    public func delete(accountID: String) throws {
        let status = SecItemDelete(query(accountID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }
}

/// Test double: an iCloud Keychain shared by the `VaultEnvironment`s of two simulated devices.
/// `writeLegacy` stores a copy as builds before the label did (the owner's name alone).
public final class InMemorySyncedSecretKeys: SyncedSecretKeyStore {
    private struct Item {
        var key: Data
        var comment: String?
        var generic: Data?
    }

    private let storage = Mutex<[String: Item]>([:])

    public init() {}

    public func read(accountID: String) throws -> Data? { storage.withLock { $0[accountID]?.key } }

    public func label(accountID: String) throws -> SyncedSecretKeyLabel? {
        storage.withLock { $0[accountID] }.map { SyncedSecretKeyLabel.decode(comment: $0.comment, generic: $0.generic) }
    }

    public func entries() throws -> [SyncedSecretKeyEntry] {
        storage.withLock { items in
            items.map {
                SyncedSecretKeyEntry(
                    accountID: $0.key, label: SyncedSecretKeyLabel.decode(comment: $0.value.comment, generic: $0.value.generic))
            }
        }
    }

    public func write(accountID: String, _ data: Data, label: SyncedSecretKeyLabel) throws {
        storage.withLock { $0[accountID] = Item(key: data, comment: label.encoded, generic: Data((label.owner ?? "").utf8)) }
    }

    public func writeLegacy(accountID: String, _ data: Data, owner: String?) {
        storage.withLock { $0[accountID] = Item(key: data, comment: nil, generic: Data((owner ?? "").utf8)) }
    }

    public func delete(accountID: String) throws { storage.withLock { _ = $0.removeValue(forKey: accountID) } }

    /// Tests: the account ids held.
    public var accountIDs: Set<String> { storage.withLock { Set($0.keys) } }
}

/// What a session's iCloud Keychain copy says about its account besides the owner and the sync home.
public struct SyncedKeyAccount: Equatable, Sendable {
    public var kind: SyncedSecretKeyLabel.Kind
    public var orgName: String?
    public var orgID: String?
    /// The organisation's server.
    public var server: String?

    public static let personal = SyncedKeyAccount(kind: .personal)

    public init(kind: SyncedSecretKeyLabel.Kind, orgName: String? = nil, orgID: String? = nil, server: String? = nil) {
        self.kind = kind
        self.orgName = orgName
        self.orgID = orgID
        self.server = server
    }

    /// From an account's kind and the name the user gave it.
    public init(kind: FfiAccountKind, label: String) {
        switch kind {
        case .personal, .business:
            // A business account is the user's own (no organisation behind it).
            self = .personal
        case .managed(let serverURL, let orgID):
            let name = label.trimmingCharacters(in: .whitespacesAndNewlines)
            self.init(kind: .org, orgName: name.isEmpty ? nil : name, orgID: orgID, server: serverURL)
        }
    }
}
