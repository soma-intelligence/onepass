import Foundation
import Synchronization
import Testing

@testable import VaultKit

/// Watchtower check 18: the probe with a fake wire that replays recorded server answers.
@MainActor
@Suite("TransportProbe", .serialized)
struct TransportProbeTests {
    /// Recorded first flights (core/onepass-core/tests/fixtures/transport).
    static func fixture(_ name: String) -> Data {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("core/onepass-core/tests/fixtures/transport/\(name)")
        return (try? Data(contentsOf: url)) ?? Data()
    }

    /// Answers by host; counts calls; hands the bytes over in small chunks through `isComplete`
    /// like the network does.
    final class FakeWire: TransportWire, @unchecked Sendable {
        let answers: [String: Data]
        let classicAnswers: [String: Data]
        let calls = Mutex(0)
        let heads = Mutex(0)

        init(answers: [String: Data], classicAnswers: [String: Data] = [:]) {
            self.answers = answers
            self.classicAnswers = classicAnswers
        }

        func exchange(host: String, port: UInt16, hello: Data, isComplete: @escaping @Sendable (Data) -> Bool) async -> Data? {
            calls.withLock { $0 += 1 }
            // The classic fallback hello is small; the hybrid one is over 1300 bytes.
            let source = hello.count < 400 ? classicAnswers[host] : answers[host]
            guard let source else { return nil }
            var got = Data()
            var rest = source[...]
            while !rest.isEmpty {
                got.append(contentsOf: rest.prefix(7))
                rest = rest.dropFirst(7)
                if isComplete(got) { break }
            }
            return got
        }

        func head(host: String, port: UInt16) async -> TransportHeadFacts? {
            heads.withLock { $0 += 1 }
            return TransportHeadFacts(tlsVersion: "1.3", certKey: ("rsa", 2048), hsts: (31_536_000, true))
        }
    }

    private func session(_ h: SessionHarness, sites: [String]) async throws -> VaultSession {
        let session = h.makeSession()
        _ = try await session.createAccount(password: testPassword, displayName: "", mode: .personal)
        for site in sites {
            var item = try session.newItem(type: .login, vaultID: session.allVaults[0].id)
            item.title = site
            item.urls = [FfiUrl(label: "", url: "https://\(site)/", rule: .domain, primary: true)]
            fillRequired(&item)
            _ = try await session.save(item)
        }
        return session
    }

    private func file() -> TransportHistoryFile {
        TransportHistoryFile(url: FileManager.default.temporaryDirectory
            .appendingPathComponent("transport-\(UUID().uuidString).bin"))
    }

    @Test func recordsPqAndClassic() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let s = try await session(h, sites: ["cloudflare.com", "github.com"])
        let wire = FakeWire(answers: [
            "cloudflare.com": Self.fixture("cloudflare_pq.bin"),
            "github.com": Self.fixture("github_x25519.bin"),
        ])
        let f = file()
        defer { f.erase() }
        let probe = TransportProbe(wire: wire, file: f)
        let sealed = try await probe.run(session: s)
        #expect(sealed != nil)
        #expect(f.read() == sealed)
        let report = try await s.watchtowerReport(ranges: nil, sitePack: nil, transportHistory: sealed)
        #expect(report.transportChecked)
        let rows = report.checks.first { $0.check == "transport" }?.transportRows ?? []
        // Cloudflare is post-quantum from the first probe: nothing to say. GitHub is classic.
        #expect(rows.map(\.host) == ["github.com"])
        #expect(rows.first?.group == "x25519")
        #expect(rows.first?.cert == "RSA 2048")
        #expect(rows.first?.hsts == true)
        #expect(wire.heads.withLock { $0 } == 2)
    }

    @Test func respectsTheSevenDayWindow() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let s = try await session(h, sites: ["github.com"])
        let wire = FakeWire(answers: ["github.com": Self.fixture("github_x25519.bin")])
        let f = file()
        defer { f.erase() }
        let probe = TransportProbe(wire: wire, file: f)
        let now = Date()
        try await probe.run(session: s, now: now)
        #expect(wire.calls.withLock { $0 } == 1)
        try await probe.run(session: s, now: now.addingTimeInterval(6 * 86_400))
        #expect(wire.calls.withLock { $0 } == 1)
        try await probe.run(session: s, now: now.addingTimeInterval(7 * 86_400))
        #expect(wire.calls.withLock { $0 } == 2)
    }

    @Test func classicFallbackWhenTheLargeHelloGetsNothing() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let s = try await session(h, sites: ["bank.example"])
        let wire = FakeWire(answers: [:], classicAnswers: ["bank.example": Self.fixture("tls12.bin")])
        let f = file()
        defer { f.erase() }
        let sealed = try await TransportProbe(wire: wire, file: f).run(session: s)
        #expect(wire.calls.withLock { $0 } == 2)
        let report = try await s.watchtowerReport(ranges: nil, sitePack: nil, transportHistory: sealed)
        let rows = report.checks.first { $0.check == "transport" }?.transportRows ?? []
        #expect(rows.first?.group == "tls1.2")
    }

    @Test func unknownOnNoAnswer() async throws {
        let h = try SessionHarness()
        defer { h.cleanUp() }
        let s = try await session(h, sites: ["down.example"])
        let wire = FakeWire(answers: [:])
        let f = file()
        defer { f.erase() }
        let sealed = try await TransportProbe(wire: wire, file: f).run(session: s)
        let report = try await s.watchtowerReport(ranges: nil, sitePack: nil, transportHistory: sealed)
        // Unknown is never reported as classic.
        #expect(report.checks.first { $0.check == "transport" }?.findings == 0)
    }

    @Test func hstsHeaderParsing() {
        let a = TransportProbe.parseHSTS("max-age=31536000; includeSubDomains; preload")
        #expect(a?.maxAge == 31_536_000)
        #expect(a?.includeSubdomains == true)
        let b = TransportProbe.parseHSTS("max-age=\"600\"")
        #expect(b?.maxAge == 600)
        #expect(b?.includeSubdomains == false)
        #expect(TransportProbe.parseHSTS("includeSubDomains") == nil)
    }
}
