import Foundation
import Observation
import OnePassCore
import Security
import os

/// Where the Watch keeps what makes it an approver of its iPhone (OP-42): its approval keys, the
/// pinned host (device id and public card), `K_w` and the replay guard.
public protocol WatchApproverStore: Sendable {
    func loadKeys() throws -> FfiApproverKeys?
    func saveKeys(_ keys: FfiApproverKeys) throws
    func loadHost() throws -> (id: String, card: Data)?
    func loadShare() throws -> Data?
    /// The pairing: host and `K_w` together.
    func savePairing(hostID: String, hostCard: Data, share: Data) throws
    func loadGuard() throws -> Data
    func saveGuard(_ replayGuard: Data) throws
    /// Forgets the host, `K_w` and the guard (the keys stay: the card does not change).
    func deletePairing() throws
}

/// Generic password items in the data protection keychain (service
/// `me.somalabs.onepass.watch-approval`), `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, like
/// `SystemWatchKeyStore`: never backed up, never synced, unreadable while the Watch is locked.
public struct SystemWatchApproverStore: WatchApproverStore {
    public static let service = "me.somalabs.onepass.watch-approval"
    private enum Account: String, CaseIterable {
        case signing, kem, hostID = "host-id", hostCard = "host-card", share, replayGuard = "guard"
    }

    public init() {}

    public func loadKeys() throws -> FfiApproverKeys? {
        guard let signing = try read(.signing), let kem = try read(.kem) else { return nil }
        return FfiApproverKeys(signing: signing, kemSecret: kem)
    }

    public func saveKeys(_ keys: FfiApproverKeys) throws {
        try write(keys.signing, to: .signing)
        try write(keys.kemSecret, to: .kem)
    }

    public func loadHost() throws -> (id: String, card: Data)? {
        guard let id = try read(.hostID).flatMap({ String(data: $0, encoding: .utf8) }), let card = try read(.hostCard)
        else { return nil }
        return (id, card)
    }

    public func loadShare() throws -> Data? { try read(.share) }

    public func savePairing(hostID: String, hostCard: Data, share: Data) throws {
        try write(Data(hostID.utf8), to: .hostID)
        try write(hostCard, to: .hostCard)
        try write(share, to: .share)
    }

    public func loadGuard() throws -> Data { try read(.replayGuard) ?? Data() }
    public func saveGuard(_ replayGuard: Data) throws { try write(replayGuard, to: .replayGuard) }

    public func deletePairing() throws {
        for account in [Account.hostID, .hostCard, .share, .replayGuard] {
            let status = SecItemDelete(query(account) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw WatchKeyStoreError.keychain(status)
            }
        }
    }

    private func query(_ account: Account) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account.rawValue,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private func read(_ account: Account) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        switch status {
        case errSecSuccess: return result as? Data
        case errSecItemNotFound: return nil
        default: throw WatchKeyStoreError.keychain(status)
        }
    }

    private func write(_ data: Data, to account: Account) throws {
        let q = query(account)
        let update = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw WatchKeyStoreError.keychain(update) }
        var add = q
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDecode || status == errSecNotAvailable { throw WatchKeyStoreError.passcodeRequired }
        guard status == errSecSuccess else { throw WatchKeyStoreError.keychain(status) }
    }
}

/// A request shown on the Watch.
public struct WatchApprovalPrompt: Identifiable, Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        /// Become the approver of this iPhone.
        case pair
        /// Open the vault in the app.
        case unlock
        /// Fill on a site or an app.
        case fill
    }

    /// The request id, hex.
    public let id: String
    public let kind: Kind
    /// The device asking (its name, from the signed request).
    public let device: String?
    /// The site or app of a fill.
    public let site: String?
    public let expiresAt: Date
    let blob: Data
    let host: (id: String, card: Data)?

    public static func == (a: Self, b: Self) -> Bool { a.id == b.id && a.blob == b.blob }
}

/// Watch side of "Watch tap to approve" (OP-42). Sends its card on start, shows the pairing and the
/// requests the iPhone sends (`pending`), and answers on a tap. A request it cannot verify (another
/// phone, a replay, an expired one) is dropped without a word.
@MainActor
@Observable
public final class WatchApprovalModel {
    public private(set) var pending: WatchApprovalPrompt?
    public private(set) var isPaired = false

    /// A new prompt arrived (the app posts a local notification with Approve and Decline when it is
    /// not in front).
    @ObservationIgnored public var onPrompt: ((WatchApprovalPrompt) -> Void)?

    @ObservationIgnored private let transport: any CompanionTransport
    @ObservationIgnored private let store: any WatchApproverStore
    @ObservationIgnored private let now: @Sendable () -> Date
    /// A request that arrived while the keychain was unreadable (Watch locked): opened at `retry()`.
    @ObservationIgnored private var deferred: CompanionMessage?
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "watch-approval")

    public init(
        transport: any CompanionTransport, store: any WatchApproverStore = SystemWatchApproverStore(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.transport = transport
        self.store = store
        self.now = now
    }

    /// Loads or creates the approval keys and sends the public card to the iPhone. Called at every
    /// start, like the companion key.
    public func announce() {
        do {
            let keys: FfiApproverKeys
            if let stored = try store.loadKeys() {
                keys = stored
            } else {
                keys = try generateApproverKeys()
                try store.saveKeys(keys)
            }
            isPaired = try store.loadHost() != nil && store.loadShare() != nil
            transport.sendQueued(.approverCard(try approverPublicCard(keys: keys)))
        } catch {
            Self.log.error("watch approver keys unavailable")
        }
    }

    /// A message from the iPhone.
    public func receive(_ message: CompanionMessage) {
        switch message {
        case .watchPair(let hostID, let hostCard, let blob):
            open(blob, host: (hostID, hostCard), message: message)
        case .watchRequest(let blob):
            open(blob, host: nil, message: message)
        case .watchForget:
            try? store.deletePairing()
            isPaired = false
            pending = nil
        default:
            break
        }
    }

    /// Foreground, or the keychain readable again: opens a request that waited, drops an expired prompt.
    public func retry() {
        if let pending, pending.expiresAt <= now() { self.pending = nil }
        if let deferred {
            self.deferred = nil
            receive(deferred)
        }
    }

    /// The tap: approve (`true`) or decline the prompt `id` (from the screen or a notification action).
    public func answer(_ id: String, approve: Bool) {
        guard let prompt = pending, prompt.id == id else { return }
        pending = nil
        guard prompt.expiresAt > now() else { return }
        do {
            guard let keys = try store.loadKeys() else { return }
            switch prompt.kind {
            case .pair:
                guard let host = prompt.host else { return }
                if approve {
                    let approver = try WatchApprover(watchKeys: keys, hostId: host.id, hostCard: host.card)
                    let share = try approver.acceptPair(blob: prompt.blob)
                    try store.savePairing(hostID: host.id, hostCard: host.card, share: share)
                    isPaired = true
                }
                transport.sendNow(.watchPairResult(accepted: approve))
            case .unlock, .fill:
                guard let host = try store.loadHost() else { return }
                let approver = try WatchApprover(watchKeys: keys, hostId: host.id, hostCard: host.card)
                let share = approve ? try store.loadShare() : nil
                if approve, share == nil { return }
                let reply = try approver.answerUnlock(blob: prompt.blob, approve: approve, kW: share)
                transport.sendNow(.watchAnswer(reply))
            }
        } catch {
            Self.log.error("watch answer not sent")
        }
    }

    private func open(_ blob: Data, host pairingHost: (id: String, card: Data)?, message: CompanionMessage) {
        do {
            guard let keys = try store.loadKeys() else { return }
            let host: (id: String, card: Data)
            if let pairingHost {
                host = pairingHost
            } else if let stored = try store.loadHost() {
                host = stored
            } else {
                return
            }
            let approver = try WatchApprover(watchKeys: keys, hostId: host.id, hostCard: host.card)
            // A pairing comes before any guard of its own: a new host starts a new history.
            let replayGuard = pairingHost == nil ? try store.loadGuard() : Data()
            let opened: FfiWatchPrompt
            do {
                opened = try approver.open(blob: blob, replayGuard: replayGuard)
            } catch {
                Self.log.notice("watch request refused")
                return
            }
            if pairingHost == nil { try store.saveGuard(opened.replayGuard) }
            let prompt = Self.prompt(opened, blob: blob, host: pairingHost)
            guard prompt.expiresAt > now() else { return }
            pending = prompt
            onPrompt?(prompt)
        } catch {
            // Keychain unreadable (Watch locked): try again at the next foreground.
            deferred = message
        }
    }

    static func prompt(_ p: FfiWatchPrompt, blob: Data, host: (id: String, card: Data)?) -> WatchApprovalPrompt {
        let detail = { (label: String) in p.body.details.first { $0.label == label }?.value }
        let kind: WatchApprovalPrompt.Kind =
            switch p.kind {
            case .pair: .pair
            case .unlock: p.body.action == "fill" ? .fill : .unlock
            }
        return WatchApprovalPrompt(
            id: p.requestId.map { String(format: "%02x", $0) }.joined(),
            kind: kind, device: detail("device"), site: detail("site"),
            expiresAt: Date(timeIntervalSince1970: TimeInterval(p.expiresAt)),
            blob: blob, host: host)
    }
}
