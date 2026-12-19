import Foundation
import OnePassCore
import Synchronization
import Testing
@testable import VaultKit

/// The privacy suite's VaultKit side: the service client against a fake transport (no request
/// ever reaches a server), the reminders, the bundled broker pack.
@Suite("PrivacySuite")
struct PrivacySuiteTests {
    static let base = URL(string: "https://example.test/functions/v1/privacy")!

    static let signer: PrivacyServiceClient.Signer = { method, target, _, created in
        FfiPrivacySignedRequest(
            contentDigest: "sha-256=:x:", signatureInput: "sig1=();created=\(created)",
            signature: "sig1=:\(method) \(target):", privacyKey: "PK")
    }

    static func response(_ status: Int, headers: [String: String] = [:]) -> HTTPURLResponse {
        HTTPURLResponse(url: base, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
    }

    final class Recorder: Sendable {
        let requests = Mutex<[URLRequest]>([])
        let answer: Mutex<(Int, Data, [String: String])>

        init(_ status: Int, _ body: String, headers: [String: String] = [:]) {
            answer = Mutex((status, Data(body.utf8), headers))
        }

        var transport: PrivacyServiceClient.Transport {
            { request in
                self.requests.withLock { $0.append(request) }
                let (status, data, headers) = self.answer.withLock { $0 }
                return (data, PrivacySuiteTests.response(status, headers: headers))
            }
        }
    }

    func client(_ r: Recorder) -> PrivacyServiceClient {
        PrivacyServiceClient(
            base: Self.base, signer: Self.signer, transport: r.transport,
            now: { Date(timeIntervalSince1970: 1_800_000_000) })
    }

    @Test func endpointSitsNextToTheMailbox() {
        let mailbox = URL(string: "https://mailbox.example/functions/v1/mailbox")!
        #expect(PrivacyServiceClient.endpoint(mailbox: mailbox).absoluteString
            == "https://mailbox.example/functions/v1/privacy")
    }

    @Test func checkIsSignedAndCarriesOnlyTheAddress() async throws {
        let r = Recorder(200, #"{"status":"ok","checked_at":1,"cached":false,"new_breaches":[],"breaches":[]}"#)
        let data = try await client(r).check(email: "a@b.com")
        #expect(!data.isEmpty)
        let req = try #require(r.requests.withLock { $0.first })
        #expect(req.httpMethod == "POST")
        #expect(req.url?.absoluteString == "https://example.test/functions/v1/privacy/v1/emails/check")
        #expect(req.value(forHTTPHeaderField: "Signature") == "sig1=:POST /v1/emails/check:")
        #expect(req.value(forHTTPHeaderField: "Privacy-Key") == "PK")
        #expect(req.value(forHTTPHeaderField: "Signature-Input") == "sig1=();created=1800000000")
        let raw = try #require(req.httpBody)
        let body = try JSONSerialization.jsonObject(with: raw) as? [String: String]
        #expect(body == ["email": "a@b.com"])
    }

    @Test func configIsUnsignedAndDecodes() async throws {
        let r = Recorder(
            200,
            #"{"hibp":true,"agent":false,"agent_seal_key":"\#(Data(repeating: 7, count: 1600).base64EncodedString())","mandate_version":"mandate_v1","attribution":"https://haveibeenpwned.com"}"#
        )
        let c = try await client(r).config()
        #expect(c.hibp && !c.agent)
        #expect(c.sealKey?.count == 1600)
        let req = try #require(r.requests.withLock { $0.first })
        #expect(req.value(forHTTPHeaderField: "Signature") == nil)
    }

    @Test func x25519OnlySealKeyIsRefused() throws {
        // The old 32-byte X25519 key: the app turns the managed service off rather than seal to it.
        let json = #"{"hibp":true,"agent":true,"agent_seal_key":"\#(Data(repeating: 7, count: 32).base64EncodedString())","mandate_version":"mandate_v1","attribution":"x"}"#
        let c = try JSONDecoder().decode(PrivacyServiceConfig.self, from: Data(json.utf8))
        #expect(c.sealKey == nil)
    }

    @Test func mapsServerErrors() async {
        let cases: [(Int, String, PrivacyServiceError)] = [
            (403, #"{"error":"not_verified"}"#, .notVerified),
            (403, #"{"error":"bad_code"}"#, .badCode),
            (401, #"{"error":"replayed"}"#, .badSignature),
            (429, #"{"error":"quota"}"#, .quota(retryAfter: 3600)),
            (503, #"{"error":"disabled"}"#, .disabled),
            (404, #"{"error":"not_found"}"#, .notFound),
            (500, "nope", .unavailable(retryAfter: 3600)),
        ]
        for (status, body, expected) in cases {
            let r = Recorder(status, body, headers: ["Retry-After": "3600"])
            await #expect(throws: expected) { try await client(r).sendCode(email: "a@b.com") }
        }
    }

    @Test func transportFailureIsNetwork() async {
        let c = PrivacyServiceClient(base: Self.base, signer: Self.signer, transport: { _ in throw URLError(.timedOut) })
        await #expect(throws: PrivacyServiceError.network) { try await c.remove(email: "a@b.com") }
    }

    @Test func mandateBodyNamesEveryBroker() async throws {
        let r = Recorder(200, #"{"id":"11111111-2222-3333-4444-555555555555"}"#)
        let id = try await client(r).createMandate(
            email: "a@b.com", mandateVersion: "mandate_v1", textSHA256: String(repeating: "a", count: 64),
            starts: "2026-12-04", ends: "2027-12-03", signature: Data(repeating: 1, count: 64),
            sealedProfile: Data([1, 2, 3]),
            brokers: [PrivacyMandateBroker(id: "acme-com", name: "Acme", email: nil, law: "gdpr", language: "en")],
            appVersion: "1.0")
        #expect(id == "11111111-2222-3333-4444-555555555555")
        let req = try #require(r.requests.withLock { $0.first })
        let raw = try #require(req.httpBody)
        let body = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
        let brokers = try #require(body["brokers"] as? [[String: Any]])
        #expect(brokers.first?["id"] as? String == "acme-com")
        #expect(brokers.first?["email"] is NSNull)
        #expect(body["sealed_profile"] as? String == Data([1, 2, 3]).base64EncodedString())
    }

    // MARK: Reminders

    static func request(status: FfiPrivacyStatus, law: String = "gdpr", sentAt: Int64?) -> FfiPrivacyRequest {
        FfiPrivacyRequest(
            id: String(repeating: "a", count: 32), targetId: "acme-com", targetName: "Acme", law: law,
            channel: .email, to: "privacy@acme.example", template: "gdpr_en", mode: .selfSent, sentAt: sentAt,
            status: status, statusAt: 0, followUps: 0, managedRef: nil, note: "")
    }

    @Test func remindersFollowTheLegalDeadlines() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "Europe/Paris")!
        let sent = calendar.date(from: DateComponents(year: 2026, month: 1, day: 31, hour: 9))!
        let r = Self.request(status: .sent, sentAt: Int64(sent.timeIntervalSince1970))
        let list = PrivacyReminders.reminders(for: r, now: sent, calendar: calendar)
        #expect(list.map(\.kind) == [.replyDue, .outerLimit])
        let first = calendar.dateComponents([.year, .month, .day, .hour], from: list[0].fire)
        #expect(first == DateComponents(year: 2026, month: 2, day: 28, hour: 10))
        #expect(list[0].id == "privacy.request.\(r.id).reply_due")
    }

    @Test func closedOrDraftRequestsHaveNoReminder() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(PrivacyReminders.reminders(for: Self.request(status: .completed, sentAt: 1_800_000_000), now: now, calendar: .current).isEmpty)
        #expect(PrivacyReminders.reminders(for: Self.request(status: .draft, sentAt: nil), now: now, calendar: .current).isEmpty)
    }

    @Test func idsCoverEveryKind() {
        #expect(PrivacyReminders.ids(for: "x") == [
            "privacy.request.x.opt_out_due", "privacy.request.x.reply_due", "privacy.request.x.outer_limit",
        ])
    }

    // MARK: Broker pack

    @Test func bundledPackListsBrokersAndNoKeyMeansNoDownload() async throws {
        #expect(BrokerPackStore.publicKey == nil)
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appending(path: "PrivacyPack/cleon-brokers.json")
        let store = BrokerPackStore(baseline: url)
        let us = await store.brokers(region: .us)
        #expect(us.count > 500)
        #expect(await store.version() != nil)
        let empty = BrokerPackStore(baseline: nil)
        #expect(await empty.brokers(region: .eu).isEmpty)
    }

    @Test func requestIDsAreThirtyTwoHex() {
        let id = VaultSession.newPrivacyRequestID()
        #expect(id.count == 32)
        #expect(id.allSatisfy { $0.isHexDigit && !$0.isUppercase })
    }
}
