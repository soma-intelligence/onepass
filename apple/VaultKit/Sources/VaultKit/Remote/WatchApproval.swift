import Foundation
import OnePassCore
import Observation
import os

// "Watch tap to approve" (OP-42, spec 2026-12-04-watch-presence-design section 7), iPhone side.
//
// The paired Apple Watch is an approver of this iPhone in the core (role `Watch`, under this
// phone's device id). Enrollment seals the AUK as `C_w` under a `K_w` only the Watch keeps (OP-29
// remote-unlock crypto, `remote_unlock::enroll`); an unlock sends a signed, sealed `WatchUnlock`
// request, the Watch shows it, one tap returns `K_w` sealed to the request's ephemeral key, and the
// core opens `C_w` into the AUK. A refusal, no answer within `requestTimeout` or any error leaves the
// vault locked: the caller falls back to Face ID, Touch ID or the password. The transport (the
// WatchConnectivity link) lives in the app and reaches this object through `send` and `receive`.

/// Why a Watch approval did not unlock.
public enum WatchApprovalError: Error, Equatable, Sendable {
    /// The setting is off, or no Watch is enrolled on this iPhone.
    case notEnrolled
    /// Declined on the Watch.
    case denied
    /// No answer in time (or the wait was cancelled).
    case timedOut
    /// The master password changed since the enrollment: `C_w` no longer opens. Enroll again.
    case stale
    /// Approval keys missing, or the device is not registered.
    case unavailable

    public var message: String {
        switch self {
        case .notEnrolled:
            String(localized: "watchApproval.notEnrolled", bundle: VaultKitStrings.bundle)
        case .denied:
            String(localized: "watchApproval.denied", bundle: VaultKitStrings.bundle)
        case .timedOut:
            String(localized: "watchApproval.timedOut", bundle: VaultKitStrings.bundle)
        case .stale:
            String(localized: "watchApproval.stale", bundle: VaultKitStrings.bundle)
        case .unavailable:
            String(localized: "watchApproval.unavailable", bundle: VaultKitStrings.bundle)
        }
    }
}

/// What the request shows on the Watch: the app or the site, and the device asking.
public enum WatchApprovalReason: Equatable, Sendable {
    /// Open the vault in the app.
    case unlockApp
    /// Fill on `site` (an app name or a domain).
    case fill(site: String)
}

/// What the iPhone sends to its Watch, through the app's transport.
public enum WatchApprovalOutbound: Equatable, Sendable {
    /// Enrollment: the Watch pins `hostID` and `hostCard`, shows the pairing and, on a tap, keeps `K_w`.
    case pair(hostID: String, hostCard: Data, blob: Data)
    /// A sealed `WatchUnlock` request.
    case request(Data)
    /// The enrollment was removed here: the Watch forgets `K_w` and the host.
    case forget
}

/// `C_w`, the AUK sealed under the Watch's `K_w`, with the device id it is bound to. Keychain,
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, never synchronizable, its own service in the
/// app's default access group (no extension reads it). One enrollment at a time.
public struct WatchUnlockKeyStore: Sendable {
    public struct Entry: Sendable, Equatable {
        public var device: String
        public var c: Data

        public init(device: String, c: Data) {
            self.device = device
            self.c = c
        }
    }

    static let key = "onepass.watch.unlock-envelope"
    static let service = "me.somalabs.onepass.watch-unlock"

    private let keychain: any KeychainStore

    public init() {
        self.init(keychain: SystemKeychain(service: Self.service, accessGroup: nil))
    }

    init(keychain: any KeychainStore) {
        self.keychain = keychain
    }

    /// Nil when nothing is enrolled. A record that does not decode counts as nothing (and goes).
    public func load() throws -> Entry? {
        guard let data = try keychain.read(Self.key) else { return nil }
        guard let entry = Self.decode(data) else {
            try? keychain.delete(Self.key)
            return nil
        }
        return entry
    }

    public func save(_ entry: Entry) throws {
        try keychain.write(Self.key, Self.encode(entry))
    }

    public func delete() throws {
        try keychain.delete(Self.key)
    }

    /// Two length-prefixed fields: device id, `C_w`.
    static func encode(_ entry: Entry) -> Data {
        var out = Data()
        for field in [Data(entry.device.utf8), entry.c] {
            var length = UInt32(field.count).bigEndian
            out.append(Data(bytes: &length, count: 4))
            out.append(field)
        }
        return out
    }

    static func decode(_ data: Data) -> Entry? {
        var rest = data[...]
        func field() -> Data? {
            guard rest.count >= 4 else { return nil }
            let length = rest.prefix(4).reduce(0) { $0 << 8 | Int($1) }
            rest = rest.dropFirst(4)
            guard rest.count >= length else { return nil }
            defer { rest = rest.dropFirst(length) }
            return Data(rest.prefix(length))
        }
        guard let device = field().flatMap({ String(data: $0, encoding: .utf8) }), let c = field(), rest.isEmpty
        else { return nil }
        return Entry(device: device, c: c)
    }
}

extension VaultSession {
    /// A sensitive item (anything but an ordinary login, or marked "always ask") asks Face ID,
    /// Touch ID or the password on this device when a Watch tap opened the vault.
    public func needsLocalAuthAfterWatch(_ item: FfiItem) -> Bool {
        unlockedByWatch && PresenceTier(itemType: item.itemType, reprompt: item.reprompt) == .sensitive
    }
}

/// iPhone side of "Watch tap to approve": enrollment, the request and its wait, removal.
@MainActor
@Observable
public final class WatchApprovalCoordinator {
    /// An unlock request waits this long for the Watch, then falls back.
    public static let requestTimeout: Duration = .seconds(60)

    /// `C_w` is stored here (the Watch keeps `K_w`).
    public private(set) var isEnrolled = false
    /// A request is on the Watch now (the lock screen shows "Approve on your Apple Watch").
    public private(set) var isWaiting = false

    /// Hands a message to the transport (set by the app).
    @ObservationIgnored public var send: ((WatchApprovalOutbound) -> Void)?

    @ObservationIgnored private let vault: VaultSession
    @ObservationIgnored private let approverKeys: ApproverKeyStore
    @ObservationIgnored private let store: WatchUnlockKeyStore
    @ObservationIgnored private let timeout: Duration
    @ObservationIgnored private let sleep: @Sendable (Duration) async throws -> Void
    @ObservationIgnored private var answers: AsyncStream<Data>.Continuation?
    private static let log = Logger(subsystem: "me.somalabs.onepass", category: "watch-approval")

    public init(
        vault: VaultSession, approverKeys: ApproverKeyStore = ApproverKeyStore(),
        store: WatchUnlockKeyStore = WatchUnlockKeyStore(), timeout: Duration = WatchApprovalCoordinator.requestTimeout,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) {
        self.vault = vault
        self.approverKeys = approverKeys
        self.store = store
        self.timeout = timeout
        self.sleep = sleep
        isEnrolled = (try? store.load()) != nil
    }

    /// The setting is on and a Watch is enrolled: the lock screen asks the Watch first.
    public var isActive: Bool { vault.settings.watchApproval && isEnrolled }

    // MARK: - Enrollment

    /// Réglages, unlocked: checks the master password, registers the Watch (its public card, from the
    /// link) as this iPhone's approver, keeps `C_w` and sends the pairing to the Watch. The setting
    /// goes on; the Watch's own tap completes the pairing.
    public func enroll(password: SecretBytes, watchCard: Data) async throws {
        guard let core = vault.coreSession else { throw VaultError.passwordRequired }
        let keys: FfiApproverKeys
        do { keys = try approverKeys.loadOrCreate() } catch { throw WatchApprovalError.unavailable }
        let enrollment = try await vault.withVerifiedAuk(password: password) { auk in
            try core.watchApproverEnroll(hostKeys: keys, watchCard: watchCard, auk: auk)
        }
        try store.save(WatchUnlockKeyStore.Entry(device: enrollment.hostId, c: enrollment.c))
        isEnrolled = true
        vault.settings.watchApproval = true
        send?(.pair(hostID: enrollment.hostId, hostCard: enrollment.hostCard, blob: enrollment.pairRequest.blob))
    }

    /// The Watch declined the pairing: nothing stays enrolled.
    public func pairingDeclined() {
        forget()
    }

    /// Réglages (off), or a declined pairing: removes the Watch approver (when unlocked), `C_w`, and
    /// tells the Watch to forget. The setting goes off.
    public func forget() {
        if let core = vault.coreSession {
            do { try core.watchApproverForget() } catch { Self.log.error("watch approver not removed") }
        }
        forgetLocally()
        send?(.forget)
    }

    private func forgetLocally() {
        try? store.delete()
        isEnrolled = false
        vault.settings.watchApproval = false
    }

    // MARK: - Unlock

    /// Locked screen: asks the Watch and unlocks on its tap. Throws `WatchApprovalError` (or the
    /// session's error) when it did not unlock: the caller then offers Face ID, Touch ID or the
    /// password. A stale `C_w` is erased.
    public func unlock(reason: WatchApprovalReason = .unlockApp, device: String) async throws {
        guard isActive, let entry = try? store.load() else { throw WatchApprovalError.notEnrolled }
        guard let keys = try? approverKeys.load() else { throw WatchApprovalError.unavailable }
        let unlocker: WatchUnlocker
        do {
            unlocker = try WatchUnlocker(dbPath: vault.dbPath, hostKeys: keys)
        } catch {
            throw WatchApprovalError.unavailable
        }
        do {
            try await vault.unlockWithWatch {
                try await self.ask(unlocker, body: Self.body(reason: reason, device: device), c: entry.c)
            }
        } catch WatchApprovalError.stale {
            forgetLocally()
            throw WatchApprovalError.stale
        }
    }

    /// An answer from the Watch (the transport calls it).
    public func receive(answer: Data) {
        answers?.yield(answer)
    }

    /// Stops the wait (the user picked Face ID or the password): a late tap opens nothing.
    public func cancel() {
        answers?.finish()
    }

    private func ask(_ unlocker: WatchUnlocker, body: FfiRequestBody, c: Data) async throws -> Data {
        let request: FfiSealedRequest
        do {
            request = try unlocker.begin(body: body)
        } catch OnePassError.NotFound {
            forgetLocally()
            throw WatchApprovalError.notEnrolled
        } catch {
            throw WatchApprovalError.unavailable
        }
        let (stream, continuation) = AsyncStream.makeStream(of: Data.self)
        answers?.finish()
        answers = continuation
        isWaiting = true
        let timeout = self.timeout
        let sleep = self.sleep
        let timer = Task {
            try? await sleep(timeout)
            continuation.finish()
        }
        defer {
            timer.cancel()
            unlocker.cancel()
            continuation.finish()
            answers = nil
            isWaiting = false
        }
        send?(.request(request.blob))
        for await blob in stream {
            do {
                return try unlocker.finish(responseBlob: blob, c: c)
            } catch let OnePassError.Validation(_, reason) where reason == "denied" {
                throw WatchApprovalError.denied
            } catch OnePassError.RemoteUnlockStale {
                throw WatchApprovalError.stale
            } catch {
                // Forged, misdirected or a replay: refused, the wait goes on until the timeout. An
                // expired request ends it (the core forgot it): the next answers fail the same way.
                Self.log.error("watch answer refused")
            }
        }
        throw WatchApprovalError.timedOut
    }

    static func body(reason: WatchApprovalReason, device: String) -> FfiRequestBody {
        var details = [FfiDetail(label: "device", value: device)]
        let action: String
        switch reason {
        case .unlockApp:
            action = "unlock"
        case .fill(let site):
            action = "fill"
            details.append(FfiDetail(label: "site", value: site))
        }
        return FfiRequestBody(
            client: "Cleon", clientVerified: true, action: action, details: details, targets: [],
            rememberAllowed: false, strongRequired: false, confirmCode: "", windowMinutes: nil)
    }
}
