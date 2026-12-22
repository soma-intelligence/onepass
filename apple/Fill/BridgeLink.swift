import AppKit
import FillKit
import Foundation
import OnePassCore
import Security
import os

/// The helper's link to the Mac app's bridge (spec 2026-11-23-mac-fill-anywhere-design, BridgeClient):
/// `DesktopFillClient` over `bridge.sock` in the App Group container. The Rust client checks both
/// code signatures, sends the opening frame `{"onepass_relay":1}`, pairs once without a code and
/// keeps one connection. Every FFI call blocks, so none runs on the main actor; the answer comes
/// back here. Three lanes, each a serial queue with its own client and connection: `fill` on one (it
/// may wait up to 130 s for Touch ID in the app), the reads (`status`, `unlock`, the lists and
/// the search) on another, so the picker's status never queues behind a fill, and the agent loop's
/// calls on the third (`agent_wait` holds its connection for 25 s). The Rust client holds its connection
/// under a lock for the whole request, hence a second client rather than a second queue alone.
@MainActor
final class BridgeLink {
    enum LinkError: Error, Equatable {
        /// `FieldKind.other`: no value of a login fills it.
        case unsupportedField
    }

    /// `status`, `unlock`, `listForApp`, `listForUrl`, `search`.
    private let reads: Worker
    /// `fill`, the only call that may wait for the user.
    private let fills: Worker
    /// The agent loop's calls (`agentWait` and the answers), its own client and connection:
    /// `agent_wait` holds the connection for up to 25 s, and the app takes the values of an
    /// agent fill only from the session that answered its probe.
    private let agent: Worker
    /// The last error of a call, for the log and the next tasks' UI. Never holds a value.
    private(set) var lastError: (any Error)?

    init(bundle: Bundle = .main) {
        let path = Self.socketPath(bundle: bundle)
        // One store: the read lane connects first (status at launch) and pairs if needed; the fill
        // lane connects at the first fill and finds the saved record.
        let store = KeychainFillPairingStore(bundle: bundle)
        reads = Worker(label: "me.somalabs.onepass.fill.bridge.reads", socketPath: path, store: store)
        fills = Worker(label: "me.somalabs.onepass.fill.bridge.fills", socketPath: path, store: store)
        agent = Worker(label: "me.somalabs.onepass.fill.bridge.agent", socketPath: path, store: store)
    }

    // MARK: Agent lane

    /// One value of an agent fill: the item field it goes to and the value.
    struct AgentValue: Sendable {
        let field: String
        let value: SecretBuffer
    }

    /// The next agent job, waiting up to the app's long poll (25 s); nil when none came.
    func agentWait() async throws -> FfiAgentJob? {
        try await agentCall { try $0.agentWait() }
    }

    /// The probe of `requestID` found the page.
    func agentProbeOK(
        requestID: UInt64, pageTitle: String, origin: String, pageHandle: String, appName: String
    ) async throws {
        try await agentCall {
            try $0.agentProbeOk(
                requestId: requestID, pageTitle: pageTitle, origin: origin, pageHandle: pageHandle, appName: appName)
        }
    }

    /// The probe or the fill of `requestID` failed for `code` (`tab_mismatch`, `no_page_url`,
    /// `app_not_allowed`, `no_fields`, `timeout`).
    func agentFail(requestID: UInt64, code: String) async throws {
        try await agentCall { try $0.agentFail(requestId: requestID, code: code) }
    }

    /// The values of the approved item, once. Each is copied into a `SecretBuffer` right away;
    /// the FFI objects die at the end of the closure.
    func agentValues(requestID: UInt64, itemID: String, isCard: Bool) async throws -> [AgentValue] {
        try await agentCall { client in
            try client.agentValues(requestId: requestID, itemId: itemID, isCard: isCard).map {
                AgentValue(field: $0.field, value: SecretBuffer($0.value))
            }
        }
    }

    /// The fill of `requestID` is done: the names of the fields written, and whether it was submitted.
    func agentFillDone(requestID: UInt64, filled: [String], submitted: Bool) async throws {
        try await agentCall { try $0.agentFillDone(requestId: requestID, filled: filled, submitted: submitted) }
    }

    /// Whether the app runs and its vault is unlocked. A failure to reach the app (unsigned build,
    /// helper blocked by the user, protocol error) reads as `appClosed` and is kept in `lastError`.
    func status() async -> FfiFillStatus {
        await answer(on: reads) { try $0.status() }
    }

    /// Brings the app forward to unlock; answers the state that follows (`locked` until the user
    /// unlocked there).
    func unlock() async -> FfiFillStatus {
        await answer(on: reads) { try $0.unlock() }
    }

    /// The logins for `target`: the page's, or the app's (its remembered entries first). `front` and
    /// `shown`, the address the page names, only order them. All in one turn of the lane: the app
    /// knows the profile before the question, and the address is hashed with the session's salt.
    func candidates(
        for target: FillTarget, front: FrontContext = FrontContext(), shown: String? = nil
    ) async throws -> [FfiFillCandidate] {
        try await call(on: reads) { client in
            Self.tell(front, to: client)
            // No hash (an app too old to give a salt, an address it refuses): the order alone suffers.
            let hash = shown.flatMap { try? client.usernameHash(username: $0) }
            switch target {
            case .url(let url):
                return try client.listForUrl(url: url.absoluteString, typedUsernameHash: hash)
            case .app(let bundleID, let windowTitle):
                return try client.listForApp(bundleId: bundleID, windowTitle: windowTitle, typedUsernameHash: hash)
            }
        }
    }

    /// Tells the app which browser and profile the next request comes from. The client says it again
    /// only when it changed or the session is new. A failure is left to the request that follows.
    nonisolated private static func tell(_ front: FrontContext, to client: DesktopFillClient) {
        try? client.clientInfo(
            browser: ffiBrowser(front.browser), profileId: front.profileID, profileName: nil, preferredVault: nil)
    }

    nonisolated static func ffiBrowser(_ family: BrowserFamily?) -> FfiFillClientKind {
        switch family {
        case nil: .desktopApp
        case .safari: .safari
        case .chrome: .chrome
        case .edge: .edge
        case .brave: .brave
        case .firefox: .firefox
        case .arc: .arc
        case .opera: .opera
        case .vivaldi: .vivaldi
        case .chromium: .chromium
        case .other: .otherBrowser
        }
    }

    /// Free search over the logins (title, username, URLs), on the read lane.
    func search(_ query: String) async throws -> [FfiFillCandidate] {
        try await call(on: reads) { try $0.search(query: query) }
    }

    /// The one value of `field` for the picked login. `appName` names the app in the remembered
    /// entry and the key usage log (`appName(pid:)` gives it from the field's process); the bundle
    /// id or the page's host stands in when nil. `remember` applies to an app target only. The app
    /// files the pick under `front`, told on this lane too: the profile belongs to a session.
    func value(
        target: FillTarget, itemID: String, field: FieldKind, remember: Bool, appName: String? = nil,
        front: FrontContext = FrontContext()
    ) async throws -> SecretBuffer {
        let ffiTarget = Self.ffiTarget(target, appName: appName)
        guard let ffiField = Self.ffiField(field) else {
            lastError = LinkError.unsupportedField
            throw LinkError.unsupportedField
        }
        return try await call(on: fills) { client in
            Self.tell(front, to: client)
            // The FFI object holds the value in `Zeroizing`; it dies at the end of this closure,
            // right after the copy into the buffer.
            let secret = try client.fill(target: ffiTarget, itemId: itemID, field: ffiField, remember: remember)
            return SecretBuffer(secret)
        }
    }

    /// The localized name of the app running as `pid`.
    static func appName(pid: pid_t) -> String? {
        NSRunningApplication(processIdentifier: pid)?.localizedName
    }

    nonisolated static func ffiTarget(_ target: FillTarget, appName: String?) -> FfiFillTarget {
        switch target {
        case .url(let url): .url(url: url.absoluteString, appName: appName)
        case .app(let bundleID, _): .app(bundleId: bundleID, appName: appName)
        }
    }

    nonisolated static func ffiField(_ kind: FieldKind) -> FfiFillField? {
        switch kind {
        case .password: .password
        case .username: .username
        case .oneTimeCode: .totp
        case .other: nil
        }
    }

    /// `<App Group container>/bridge.sock`, the group from the `OnePassAppGroup` Info.plist key
    /// (`$(ONEPASS_APP_GROUP)`, the group of the entitlements, as in the app's `SharedContainer`).
    nonisolated static func socketPath(bundle: Bundle) -> String? {
        guard let raw = bundle.object(forInfoDictionaryKey: "OnePassAppGroup") as? String else { return nil }
        let group = raw.trimmingCharacters(in: .whitespaces)
        guard !group.isEmpty, !group.contains("$("),
            let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { return nil }
        return dir.appendingPathComponent("bridge.sock").path
    }

    private func answer(
        on worker: Worker, _ body: @escaping @Sendable (DesktopFillClient) throws -> FfiFillStatus
    ) async -> FfiFillStatus {
        do {
            return try await call(on: worker, body)
        } catch {
            return .appClosed
        }
    }

    /// A call on the agent lane. Its failures are the loop's (it backs off and logs), never
    /// `lastError`, which speaks for the picker's calls.
    private func agentCall<T: Sendable>(
        _ body: @escaping @Sendable (DesktopFillClient) throws -> T
    ) async throws -> T {
        try await agent.run(body)
    }

    private func call<T: Sendable>(
        on worker: Worker, _ body: @escaping @Sendable (DesktopFillClient) throws -> T
    ) async throws -> T {
        do {
            let result = try await worker.run(body)
            lastError = nil
            return result
        } catch {
            lastError = error
            // A closed app and a locked vault are ordinary states, asked about at every field.
            let ordinary = [.AppClosed, .Locked].contains(error as? OnePassError)
            Self.log.log(
                level: ordinary ? .debug : .error,
                "bridge call failed: \(String(describing: error), privacy: .public)")
            throw error
        }
    }

    private static let log = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "bridge")

    /// One lane: a client and the serial queue its FFI calls run on. The client is touched on
    /// that queue only, which is what makes the unchecked conformance hold.
    private final class Worker: @unchecked Sendable {
        private let queue: DispatchQueue
        private let socketPath: String?
        private let store: any FillPairingStore
        private var client: DesktopFillClient?

        init(label: String, socketPath: String?, store: any FillPairingStore) {
            queue = DispatchQueue(label: label, qos: .userInitiated)
            self.socketPath = socketPath
            self.store = store
        }

        func run<T: Sendable>(_ body: @escaping @Sendable (DesktopFillClient) throws -> T) async throws -> T {
            try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    do {
                        continuation.resume(returning: try body(self.connected()))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            }
        }

        /// The client, connected on first use. A failed connect (helper blocked, unsigned build) is
        /// tried again on the next call: the user may allow the helper meanwhile.
        private func connected() throws -> DesktopFillClient {
            if let client { return client }
            guard let socketPath else { throw OnePassError.AppClosed }
            let made = try DesktopFillClient.connect(socketPath: socketPath, store: store)
            client = made
            return made
        }
    }
}

/// One filled value, copied out of `FfiSecretValue` into memory this object owns and overwrites
/// with `memset_s` when it is released. Not Codable, and nothing prints it.
final class SecretBuffer: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    // Written once in `init`, zeroed and freed in `deinit`, read only through `withValue`.
    private let bytes: UnsafeMutableRawBufferPointer

    init(_ secret: FfiSecretValue) {
        // `value()` hands over a Swift String, a copy that cannot be zeroed: it lives only for this
        // statement.
        var utf8 = Array(secret.value().utf8)
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: max(utf8.count, 1), alignment: 1)
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
        utf8.withUnsafeBytes { buffer.copyMemory(from: $0) }
        // The staging array is wiped too.
        utf8.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress { _ = memset_s(base, raw.count, 0, raw.count) }
        }
        bytes = buffer
        count = utf8.count
    }

    /// The value's length in UTF-8 bytes.
    let count: Int

    /// Runs `body` with the value. The `String` is a temporary copy: Accessibility and `CGEvent`
    /// take a `String`, so this copy is unavoidable and Swift cannot zero it. Keep it inside `body`.
    func withValue<T>(_ body: (String) throws -> T) rethrows -> T {
        let view = UnsafeRawBufferPointer(rebasing: bytes[0..<count])
        return try body(String(decoding: view, as: UTF8.self))
    }

    var description: String { "SecretBuffer(redacted)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [], displayStyle: .class) }

    deinit {
        if let base = bytes.baseAddress { _ = memset_s(base, bytes.count, 0, bytes.count) }
        bytes.deallocate()
    }
}

/// The helper's pairing record (pairing id and key), in one keychain item of its own: service
/// `<bundle id>.pairing`, in the shared access group the entitlements name, readable after the
/// first unlock and never leaving this Mac. A save overwrites the item.
final class KeychainFillPairingStore: FillPairingStore, @unchecked Sendable {
    private let service: String
    private let accessGroup: String?
    private static let account = "pairing"
    private static let log = Logger(
        subsystem: Bundle.main.bundleIdentifier ?? "me.somalabs.onepass.fill", category: "pairing")

    init(bundle: Bundle = .main) {
        service = (bundle.bundleIdentifier ?? "me.somalabs.onepass.fill") + ".pairing"
        accessGroup = Self.sharedAccessGroup(bundle: bundle)
    }

    func load() -> Data? {
        var query = base()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            if status != errSecItemNotFound { report(status, "pairing record not read") }
            return nil
        }
        return result as? Data
    }

    func save(record: Data) {
        let update: [String: Any] = [
            kSecValueData as String: record,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(base() as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = base()
            add.merge(update) { $1 }
            status = SecItemAdd(add as CFDictionary, nil)
        }
        if status != errSecSuccess { report(status, "pairing record not saved") }
    }

    private func report(_ status: OSStatus, _ what: String) {
        // An ad hoc build (Debug, Release) carries no keychain-access-groups entitlement and no
        // access group: the data protection keychain then answers errSecMissingEntitlement
        // (-34018). Expected there (such a helper reaches no bridge either), so it is debug noise,
        // not an error.
        if status == errSecMissingEntitlement, accessGroup == nil {
            Self.log.debug("\(what, privacy: .public), status \(status, privacy: .public) (ad hoc build, no access group)")
        } else {
            Self.log.error("\(what, privacy: .public), status \(status, privacy: .public)")
        }
    }

    private func base() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        return query
    }

    /// `<AppIdentifierPrefix><OnePassKeychainGroup>` from the Info.plist keys, as the app's
    /// `VaultEnvironment.sharedAccessGroup`; nil in an unsigned build (no prefix).
    static func sharedAccessGroup(bundle: Bundle) -> String? {
        func key(_ name: String) -> String? {
            guard let raw = bundle.object(forInfoDictionaryKey: name) as? String else { return nil }
            let value = raw.trimmingCharacters(in: .whitespaces)
            return value.isEmpty || value.contains("$(") ? nil : value
        }
        guard let prefix = key("AppIdentifierPrefix"), let group = key("OnePassKeychainGroup") else { return nil }
        return (prefix.hasSuffix(".") ? prefix : prefix + ".") + group
    }
}
