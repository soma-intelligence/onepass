import Foundation
import Network
import OnePassCore
import Security

/// Watchtower check 18, transport encryption (spec 2026-12-04, Part A): which key exchange each site
/// of the vault negotiates, from this device, straight to the site. No domain goes through a Soma
/// server.
///
/// Apple exposes no API for the negotiated key exchange group, so the core builds a TLS 1.3
/// ClientHello that offers `X25519MLKEM768` first and reads the server's answer; this file only
/// moves the bytes over a plain TCP connection and cancels it once the ServerHello is in (the
/// handshake is never finished). A second, ordinary `HEAD` request gives the certificate key, the
/// TLS version and HSTS. Opt-in: nothing runs unless the user turned the check on.

/// What the device's own TLS connection saw.
public struct TransportHeadFacts: Sendable, Equatable {
    public var tlsVersion: String?
    /// `("rsa", 2048)`, `("ec", 256)`, `("ed25519", 0)`.
    public var certKey: (kind: String, bits: Int)?
    public var hsts: (maxAge: UInt64, includeSubdomains: Bool)?

    public init(
        tlsVersion: String? = nil, certKey: (kind: String, bits: Int)? = nil,
        hsts: (maxAge: UInt64, includeSubdomains: Bool)? = nil
    ) {
        self.tlsVersion = tlsVersion
        self.certKey = certKey
        self.hsts = hsts
    }

    public static func == (a: Self, b: Self) -> Bool {
        a.tlsVersion == b.tlsVersion && a.certKey?.kind == b.certKey?.kind && a.certKey?.bits == b.certKey?.bits
            && a.hsts?.maxAge == b.hsts?.maxAge && a.hsts?.includeSubdomains == b.hsts?.includeSubdomains
    }
}

/// The network side of the probe, swappable in tests.
public protocol TransportWire: Sendable {
    /// Sends `hello` to `host:port` over plain TCP and returns everything received until
    /// `isComplete` says the answer is whole, 16 KiB, the peer closes, or 5 seconds pass. Nil when
    /// the connection failed before any byte.
    func exchange(host: String, port: UInt16, hello: Data, isComplete: @escaping @Sendable (Data) -> Bool) async -> Data?
    /// One `HEAD https://host:port/`: no cookie, no cache, no redirect followed.
    func head(host: String, port: UInt16) async -> TransportHeadFacts?
}

/// The sealed history on disk: `Application Support/Cleon/transport-history.bin`, complete file
/// protection, excluded from backups. Sealed by the core for the account: the file never shows the
/// sites.
public struct TransportHistoryFile: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public static var standard: TransportHistoryFile {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return TransportHistoryFile(url: base.appendingPathComponent("Cleon/transport-history.bin"))
    }

    public func read() -> Data? {
        try? Data(contentsOf: url)
    }

    public func write(_ data: Data) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        #if os(iOS) || os(visionOS)
        try? data.write(to: url, options: [.atomic, .completeFileProtection])
        #else
        try? data.write(to: url, options: [.atomic])
        #endif
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var u = url
        try? u.setResourceValues(values)
    }

    /// Travel Mode and sign-out: the history goes with the vault.
    public func erase() {
        try? FileManager.default.removeItem(at: url)
    }
}

/// Runs the probe over the vault's sites and folds the results into the sealed history.
public actor TransportProbe {
    /// Probes at a time, and the cap of one whole run (spec 3.5).
    public static let concurrency = 4
    public static let runLimit: Duration = .seconds(180)

    private let wire: TransportWire
    private let file: TransportHistoryFile

    public init(wire: TransportWire = NetworkTransportWire(), file: TransportHistoryFile = .standard) {
        self.wire = wire
        self.file = file
    }

    /// The sealed history as it is on disk (nil before the first run).
    public func history() -> Data? {
        file.read()
    }

    /// Probes every site of the visible vaults not probed in the last 7 days, then saves the new
    /// sealed history. Returns it.
    @discardableResult
    public func run(session: VaultSession, now: Date = Date()) async throws -> Data? {
        let sealed = file.read()
        let targets = try await session.transportProbeTargets()
        let due = Set(try await session.transportDue(
            sealed: sealed, hosts: targets.map(\.host), now: Int64(now.timeIntervalSince1970)))
        let todo = targets.filter { due.contains($0.host) }
        guard !todo.isEmpty else { return sealed }

        let wire = wire
        let deadline = ContinuousClock.now.advanced(by: Self.runLimit)
        var observations: [ProbeObservation] = []
        await withTaskGroup(of: ProbeObservation?.self) { group in
            var next = 0
            func add() {
                guard next < todo.count, ContinuousClock.now < deadline else { return }
                let target = todo[next]
                next += 1
                group.addTask { await Self.observe(target: target, wire: wire, at: now) }
            }
            for _ in 0..<Self.concurrency { add() }
            while let result = await group.next() {
                if let result { observations.append(result) }
                add()
            }
        }
        guard !observations.isEmpty else { return sealed }
        let json = try JSONEncoder().encode(observations)
        let updated = try await session.transportRecord(sealed: sealed, observationsJSON: json)
        file.write(updated)
        return updated
    }

    /// One site: the ClientHello exchange (with the classic fallback), then the `HEAD`.
    static func observe(target: FfiProbeTarget, wire: TransportWire, at now: Date) async -> ProbeObservation? {
        let isComplete: @Sendable (Data) -> Bool = { transportParse(bytes: $0).complete }
        var verdict: FfiServerHello? = nil
        if let hello = try? transportClientHello(host: target.host, offerPq: true),
            let bytes = await wire.exchange(host: target.host, port: target.port, hello: hello, isComplete: isComplete)
        {
            verdict = transportParse(bytes: bytes)
        }
        // No usable answer to the large first flight: a reply to the classic one means the site
        // is classic (it could not take the hybrid share).
        if verdict == nil || verdict?.kexState == "unknown",
            let hello = try? transportClientHello(host: target.host, offerPq: false),
            let bytes = await wire.exchange(host: target.host, port: target.port, hello: hello, isComplete: isComplete)
        {
            let classic = transportParse(bytes: bytes)
            if classic.kexState != "unknown" { verdict = classic }
        }
        let facts = await wire.head(host: target.host, port: target.port)

        let kex: ProbeObservation.Kex = switch verdict?.kexState {
        case "pq": .init(state: "pq", group: verdict?.group ?? "")
        case "classic": .init(state: "classic", group: verdict?.group ?? "")
        default: .init(state: "unknown", reason: verdict?.reason ?? "no_answer")
        }
        return ProbeObservation(
            host: target.host, port: target.port, observedAt: Int64(now.timeIntervalSince1970),
            tlsVersion: facts?.tlsVersion ?? verdict?.tlsVersion, kex: kex,
            certKey: facts?.certKey.map { .init(kind: $0.kind, bits: $0.bits) },
            hsts: facts?.hsts.map { .init(maxAge: $0.maxAge, includeSubdomains: $0.includeSubdomains) })
    }

    /// `max-age=31536000; includeSubDomains; preload` -> (31536000, true). Nil without `max-age`.
    nonisolated static func parseHSTS(_ header: String) -> (maxAge: UInt64, includeSubdomains: Bool)? {
        var maxAge: UInt64?
        var sub = false
        for part in header.split(separator: ";") {
            let p = part.trimmingCharacters(in: .whitespaces).lowercased()
            if p.hasPrefix("max-age=") {
                maxAge = UInt64(p.dropFirst("max-age=".count).trimmingCharacters(in: CharacterSet(charactersIn: "\"")))
            } else if p == "includesubdomains" {
                sub = true
            }
        }
        return maxAge.map { ($0, sub) }
    }
}

/// One observation as the core reads it (`watchtower::transport::observe::Observation`).
struct ProbeObservation: Encodable, Sendable {
    struct Kex: Encodable, Sendable {
        var state: String
        var group: String? = nil
        var reason: String? = nil
    }

    struct CertKey: Encodable, Sendable {
        var kind: String
        var bits: Int
    }

    struct Hsts: Encodable, Sendable {
        var maxAge: UInt64
        var includeSubdomains: Bool

        enum CodingKeys: String, CodingKey {
            case maxAge = "max_age"
            case includeSubdomains = "include_subdomains"
        }
    }

    var host: String
    var port: UInt16
    var observedAt: Int64
    var tlsVersion: String?
    var kex: Kex
    var certKey: CertKey?
    var hsts: Hsts?

    enum CodingKeys: String, CodingKey {
        case host, port, kex, hsts
        case observedAt = "observed_at"
        case tlsVersion = "tls_version"
        case certKey = "cert_key"
    }
}

extension VaultSession {
    /// The `(host, port)` pairs of the visible vaults' Logins the probe may contact.
    public func transportProbeTargets() async throws -> [FfiProbeTarget] {
        let hidden = hiddenVaultIDs.sorted()
        return try await read { try $0.transportProbeTargets(excludedVaultIds: hidden) }
    }

    public func transportDue(sealed: Data?, hosts: [String], now: Int64) async throws -> [String] {
        try await read { try $0.transportDue(sealed: sealed, hosts: hosts, now: now) }
    }

    public func transportRecord(sealed: Data?, observationsJSON: Data) async throws -> Data {
        try await read { try $0.transportRecord(sealed: sealed, observationsJson: observationsJSON) }
    }
}

/// The real wire: `NWConnection` over TCP for the ClientHello, an ephemeral `URLSession` for the
/// `HEAD`.
public struct NetworkTransportWire: TransportWire {
    public static let timeout: TimeInterval = 5
    public static let maxBytes = 16 * 1024

    public init() {}

    public func exchange(
        host: String, port: UInt16, hello: Data, isComplete: @escaping @Sendable (Data) -> Bool
    ) async -> Data? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let queue = DispatchQueue(label: "me.somalabs.onepass.transport-probe")
        let box = ExchangeBox()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
                box.set(continuation)
                queue.asyncAfter(deadline: .now() + Self.timeout) {
                    box.finish(connection)
                }
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        connection.send(content: hello, completion: .contentProcessed { error in
                            if error != nil { box.finish(connection); return }
                            Self.receive(connection, box: box, isComplete: isComplete)
                        })
                    case .failed, .cancelled:
                        box.finish(connection)
                    case .waiting:
                        // No route or refused: no answer will come.
                        box.finish(connection)
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: {
            box.finish(connection)
        }
    }

    private static func receive(_ connection: NWConnection, box: ExchangeBox, isComplete: @escaping @Sendable (Data) -> Bool) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, done, error in
            if let data { box.append(data) }
            let bytes = box.bytes
            if isComplete(bytes) || bytes.count >= maxBytes || done || error != nil {
                box.finish(connection)
            } else {
                receive(connection, box: box, isComplete: isComplete)
            }
        }
    }

    public func head(host: String, port: UInt16) async -> TransportHeadFacts? {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.port = port == 443 ? nil : Int(port)
        components.path = "/"
        guard let url = components.url else { return nil }
        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"
        request.timeoutInterval = Self.timeout
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = Self.timeout * 2
        let delegate = HeadDelegate()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        guard let (_, response) = try? await session.data(for: request), let http = response as? HTTPURLResponse
        else {
            // A trust failure or no answer: the key seen, if any, is still worth nothing here.
            return nil
        }
        var facts = TransportHeadFacts()
        facts.certKey = delegate.certKey
        facts.tlsVersion = delegate.tlsVersion
        if let value = http.value(forHTTPHeaderField: "Strict-Transport-Security") {
            facts.hsts = TransportProbe.parseHSTS(value)
        }
        return facts
    }
}

/// Bytes and the single resume of one exchange, shared by the network callbacks.
private final class ExchangeBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private var continuation: CheckedContinuation<Data?, Never>?
    private var finished = false

    func set(_ c: CheckedContinuation<Data?, Never>) {
        lock.lock()
        defer { lock.unlock() }
        if finished { c.resume(returning: data.isEmpty ? nil : data) } else { continuation = c }
    }

    func append(_ d: Data) {
        lock.lock()
        data.append(d)
        lock.unlock()
    }

    var bytes: Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }

    func finish(_ connection: NWConnection) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let c = continuation
        continuation = nil
        let out = data.isEmpty ? nil : data
        lock.unlock()
        connection.cancel()
        c?.resume(returning: out)
    }
}

/// Reads the leaf key before the default trust evaluation, and the negotiated TLS version.
private final class HeadDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var _certKey: (kind: String, bits: Int)?
    private var _tlsVersion: String?

    var certKey: (kind: String, bits: Int)? {
        lock.lock()
        defer { lock.unlock() }
        return _certKey
    }

    var tlsVersion: String? {
        lock.lock()
        defer { lock.unlock() }
        return _tlsVersion
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
            let trust = challenge.protectionSpace.serverTrust,
            let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
            let leaf = chain.first,
            let key = SecCertificateCopyKey(leaf),
            let attrs = SecKeyCopyAttributes(key) as? [CFString: Any]
        {
            let type = attrs[kSecAttrKeyType] as? String
            let bits = (attrs[kSecAttrKeySizeInBits] as? Int) ?? 0
            let kind: String? = switch type {
            case String(kSecAttrKeyTypeRSA): "rsa"
            case String(kSecAttrKeyTypeECSECPrimeRandom): "ec"
            default: nil
            }
            if let kind {
                lock.withLock { _certKey = (kind, bits) }
            }
        }
        // The system decides: a bad certificate stays an error.
        return (.performDefaultHandling, nil)
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest
    ) async -> URLRequest? {
        nil
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard let version = metrics.transactionMetrics.last?.negotiatedTLSProtocolVersion else { return }
        let label: String? = switch version {
        case .TLSv13: "1.3"
        case .TLSv12: "1.2"
        case .TLSv11: "1.1"
        case .TLSv10: "1.0"
        default: nil
        }
        lock.withLock { _tlsVersion = label }
    }
}
