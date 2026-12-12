import Foundation
import Observation

/// Whether the paid offer is switched on, as the hosted Cleon server says (`GET <hosted>/v1/offer`,
/// `{"proEnabled":bool}`, the row `pro_enabled` of `onepass_mailbox.app_config`). Read at launch and
/// on each return to the foreground, kept in memory only.
///
/// Off by default, and off again after any error, timeout or unexpected answer: an unreachable
/// server never gates anything. Off reads as the full plan (`Entitlement.resolve(... offerOn:)`), so
/// switching the offer off, or a failed read, never stops or removes anything. Only store builds
/// look at it; builds from source are never gated whatever it says.
@MainActor @Observable
public final class RemoteOfferConfig {
    /// One read of the switch. Throws on any failure; the caller turns that into off.
    public typealias Fetch = @Sendable () async throws -> Bool

    /// The offer is on: a store build gates paid features and shows the paywall and plan rows.
    public private(set) var proEnabled: Bool
    /// True once a read finished this launch (whatever its outcome), or when the value is forced.
    /// Until then nothing may be switched off because of the offer (`AppModel.planSettled`).
    public private(set) var settled: Bool

    @ObservationIgnored private let fetch: Fetch?
    @ObservationIgnored private let forced: Bool
    @ObservationIgnored private let timeout: Duration
    @ObservationIgnored private var inFlight: Task<Void, Never>?

    /// `fetch` nil: no server to ask (no hosted URL, UI tests), the offer stays off unless forced.
    /// `forced`: on whatever the server says, and the server is not asked.
    public init(fetch: Fetch?, forced: Bool = false, timeout: Duration = .seconds(10)) {
        self.fetch = fetch
        self.forced = forced
        self.timeout = timeout
        proEnabled = forced
        settled = forced
    }

    /// Debug builds only: the launch argument `-CleonProForce YES` turns the offer on without the
    /// server (screenshots, UI tests of the paywall). Always false in Release.
    public nonisolated static var forcedByLaunchArgument: Bool {
        #if DEBUG
        UserDefaults.standard.bool(forKey: "CleonProForce")
        #else
        false
        #endif
    }

    /// Reads the switch again. A read already running is joined, not doubled.
    public func refresh() async {
        if let inFlight {
            await inFlight.value
            return
        }
        guard !forced, let fetch else {
            settled = true
            return
        }
        let timeout = timeout
        let task = Task { [weak self] in
            let value = await Self.read(fetch, timeout: timeout)
            self?.proEnabled = value
            self?.settled = true
        }
        inFlight = task
        await task.value
        inFlight = nil
    }

    /// One read bounded by `timeout`: true only when the fetch answered true in time.
    nonisolated static func read(_ fetch: @escaping Fetch, timeout: Duration) async -> Bool {
        enum Outcome: Sendable { case answer(Bool), timedOut }
        return await withTaskGroup(of: Outcome.self) { group in
            group.addTask { .answer((try? await fetch()) ?? false) }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return .timedOut
            }
            let first = await group.next() ?? .timedOut
            group.cancelAll()
            if case .answer(let value) = first { return value }
            return false
        }
    }

    // MARK: - The hosted server

    /// The read of `GET <base>/v1/offer`, where `base` is the hosted mailbox function
    /// (`MailboxEndpoints.hosted()`). Anything but a 200 with `{"proEnabled":bool}` throws.
    public nonisolated static func hostedFetch(base: URL, session: URLSession = .shared) -> Fetch {
        let url = base.appending(path: "v1/offer")
        return {
            var request = URLRequest(url: url, cachePolicy: .useProtocolCachePolicy, timeoutInterval: 10)
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            let (data, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            return try decode(data)
        }
    }

    /// The body of `GET /v1/offer`. Throws unless `proEnabled` is a JSON boolean.
    public nonisolated static func decode(_ data: Data) throws -> Bool {
        struct Body: Decodable { let proEnabled: Bool }
        return try JSONDecoder().decode(Body.self, from: data).proEnabled
    }
}
