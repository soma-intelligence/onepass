import Foundation
import OnePassCore
import Synchronization
import Testing

@testable import CompanionLink

/// The Watch's approver store in memory.
final class InMemoryWatchApproverStore: WatchApproverStore {
    private struct State {
        var keys: FfiApproverKeys?
        var host: (id: String, card: Data)?
        var share: Data?
        var replayGuard = Data()
        var unreadable = false
    }
    private let state = Mutex(State())

    var unreadable: Bool {
        get { state.withLock { $0.unreadable } }
        set { state.withLock { $0.unreadable = newValue } }
    }

    private func check() throws {
        if state.withLock({ $0.unreadable }) { throw WatchKeyStoreError.keychain(-25308) }
    }

    func loadKeys() throws -> FfiApproverKeys? { try check(); return state.withLock { $0.keys } }
    func saveKeys(_ keys: FfiApproverKeys) throws { state.withLock { $0.keys = keys } }
    func loadHost() throws -> (id: String, card: Data)? { try check(); return state.withLock { $0.host } }
    func loadShare() throws -> Data? { try check(); return state.withLock { $0.share } }
    func savePairing(hostID: String, hostCard: Data, share: Data) throws {
        state.withLock {
            $0.host = (hostID, hostCard)
            $0.share = share
        }
    }
    func loadGuard() throws -> Data { try check(); return state.withLock { $0.replayGuard } }
    func saveGuard(_ replayGuard: Data) throws { state.withLock { $0.replayGuard = replayGuard } }
    func deletePairing() throws {
        state.withLock {
            $0.host = nil
            $0.share = nil
            $0.replayGuard = Data()
        }
    }
}

struct WatchApprovalMessageTests {
    @Test(arguments: [
        CompanionMessage.approverCard(Data([1, 2])),
        .watchPair(hostID: "d-1", hostCard: Data([3]), blob: Data([4, 5])),
        .watchPairResult(accepted: true),
        .watchPairResult(accepted: false),
        .watchRequest(Data([6])),
        .watchAnswer(Data([7])),
        .watchForget,
    ])
    func roundTrips(message: CompanionMessage) {
        #expect(CompanionMessage(dictionary: message.dictionary) == message)
        #expect(message.isApproval)
    }

    @Test func companionMessagesAreNotApprovals() {
        #expect(!CompanionMessage.watchKey(Data()).isApproval)
        #expect(!CompanionMessage.wipe.isApproval)
    }

    @Test func malformedPairIsRefused() {
        #expect(CompanionMessage(dictionary: ["kind": "watchPair", "data": Data([1])]) == nil)
        #expect(CompanionMessage(dictionary: ["kind": "watchPairResult"]) == nil)
        #expect(CompanionMessage(dictionary: ["kind": "watchAnswer"]) == nil)
    }
}

/// The Watch model against a real phone core (test XCFramework, fast KDF).
@MainActor
struct WatchApprovalModelTests {
    struct Phone {
        let dir: URL
        let dbPath: String
        let session: Session
        let keys: FfiApproverKeys
        let auk: Data
    }

    /// Account creation off the main actor on a 16 MiB stack thread (SLH-DSA in the debug core).
    static func phone() async throws -> Phone {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dbPath = dir.appendingPathComponent("vault.db").path
        let password = "correct horse battery staple"
        let (session, auk) = try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<(Session, Data), Error>) in
            let thread = Thread {
                continuation.resume(with: Result {
                    let created = try createAccountWithKdf(
                        dbPath: dbPath, password: password, kdf: FfiKdfParams(mKib: 8192, t: 1, p: 1))
                    try created.session.registerThisDevice(name: "iPhone de Camille", kind: .phone, mode: .personal)
                    let auk = try verifyPassword(dbPath: dbPath, password: password, secretKey: created.secretKey)
                    return (created.session, auk)
                })
            }
            thread.stackSize = 16 << 20
            thread.start()
        }
        return Phone(dir: dir, dbPath: dbPath, session: session, keys: try generateApproverKeys(), auk: auk)
    }

    @Test func pairThenApproveOnTheWatch() async throws {
        let phone = try await Self.phone()
        defer { try? FileManager.default.removeItem(at: phone.dir) }
        let (phoneLink, watchLink) = InMemoryTransport.pair()
        let store = InMemoryWatchApproverStore()
        let model = WatchApprovalModel(transport: watchLink, store: store)
        var fromWatch: [CompanionMessage] = []
        phoneLink.onMessage = { fromWatch.append($0) }
        watchLink.onMessage = { model.receive($0) }
        var prompts = 0
        model.onPrompt = { _ in prompts += 1 }

        model.announce()
        guard case .approverCard(let card) = try #require(fromWatch.first) else {
            Issue.record("no card")
            return
        }
        let enrollment = try phone.session.watchApproverEnroll(hostKeys: phone.keys, watchCard: card, auk: phone.auk)
        phoneLink.sendNow(
            .watchPair(hostID: enrollment.hostId, hostCard: enrollment.hostCard, blob: enrollment.pairRequest.blob))
        let pairing = try #require(model.pending)
        #expect(pairing.kind == .pair)
        #expect(!model.isPaired)
        model.answer(pairing.id, approve: true)
        #expect(model.isPaired)
        #expect(fromWatch.last == .watchPairResult(accepted: true))

        let unlocker = try WatchUnlocker(dbPath: phone.dbPath, hostKeys: phone.keys)
        let body = FfiRequestBody(
            client: "Cleon", clientVerified: true, action: "fill",
            details: [FfiDetail(label: "device", value: "iPhone de Camille"), FfiDetail(label: "site", value: "example.com")],
            targets: [], rememberAllowed: false, strongRequired: false, confirmCode: "", windowMinutes: nil)
        let request = try unlocker.begin(body: body)
        phoneLink.sendNow(.watchRequest(request.blob))
        let prompt = try #require(model.pending)
        #expect(prompt.kind == .fill)
        #expect(prompt.site == "example.com")
        #expect(prompt.device == "iPhone de Camille")
        #expect(prompts == 2)
        model.answer(prompt.id, approve: true)
        guard case .watchAnswer(let reply) = try #require(fromWatch.last) else {
            Issue.record("no answer")
            return
        }
        #expect(try unlocker.finish(responseBlob: reply, c: enrollment.c) == phone.auk)

        // The same request again is dropped (replay guard).
        phoneLink.sendNow(.watchRequest(request.blob))
        #expect(model.pending == nil)
    }

    @Test func aDeclinedPairingKeepsNothing() async throws {
        let phone = try await Self.phone()
        defer { try? FileManager.default.removeItem(at: phone.dir) }
        let (phoneLink, watchLink) = InMemoryTransport.pair()
        let model = WatchApprovalModel(transport: watchLink, store: InMemoryWatchApproverStore())
        var fromWatch: [CompanionMessage] = []
        phoneLink.onMessage = { fromWatch.append($0) }
        watchLink.onMessage = { model.receive($0) }
        model.announce()
        guard case .approverCard(let card) = fromWatch.first else { return }
        let e = try phone.session.watchApproverEnroll(hostKeys: phone.keys, watchCard: card, auk: phone.auk)
        phoneLink.sendNow(.watchPair(hostID: e.hostId, hostCard: e.hostCard, blob: e.pairRequest.blob))
        let pairing = try #require(model.pending)
        model.answer(pairing.id, approve: false)
        #expect(!model.isPaired)
        #expect(fromWatch.last == .watchPairResult(accepted: false))
    }

    @Test func aRequestWithoutPairingIsDropped() async throws {
        let (_, watchLink) = InMemoryTransport.pair()
        let model = WatchApprovalModel(transport: watchLink, store: InMemoryWatchApproverStore())
        model.announce()
        model.receive(.watchRequest(Data([1, 2, 3])))
        #expect(model.pending == nil)
    }

    @Test func forgetUnpairs() {
        let store = InMemoryWatchApproverStore()
        try? store.savePairing(hostID: "d", hostCard: Data([1]), share: Data([2]))
        let (_, watchLink) = InMemoryTransport.pair()
        let model = WatchApprovalModel(transport: watchLink, store: store)
        model.announce()
        #expect(model.isPaired)
        model.receive(.watchForget)
        #expect(!model.isPaired)
        #expect((try? store.loadShare()) == nil)
    }
}
