import Foundation

/// What the iPhone and the watch say to each other. Travels as a property-list dictionary
/// (`updateApplicationContext`, `transferUserInfo` or `sendMessage`): `"kind"` names the case,
/// `"data"` carries the bytes of `watchKey`, `payload` and the approval blobs.
public enum CompanionMessage: Hashable, Sendable {
    /// Watch to iPhone: the watch public key (ML-KEM-1024 + X25519, 1600 bytes). Sent on every watch start.
    case watchKey(Data)
    /// iPhone to watch: the sealed payload (`Session.companionPayload`).
    case payload(Data)
    /// iPhone to watch: forget the payload, the key and the generation, then rekey.
    case wipe
    /// Watch to iPhone: the last payload was refused, send a fresh one.
    case refreshRequest

    // "Watch tap to approve" (OP-42). The blobs are OP-29 remote messages, signed and sealed by
    // the core: the link only carries them.

    /// Watch to iPhone: the Watch's public approver card (signing and KEM public keys). Sent on
    /// every watch start, so Réglages can enroll it.
    case approverCard(Data)
    /// iPhone to watch: pin `hostID` and `hostCard`, show the pairing, keep the key share on a tap.
    case watchPair(hostID: String, hostCard: Data, blob: Data)
    /// Watch to iPhone: the pairing was accepted (the Watch kept the key share) or declined.
    case watchPairResult(accepted: Bool)
    /// iPhone to watch: a sealed unlock request to show.
    case watchRequest(Data)
    /// Watch to iPhone: the signed answer to a request (approve or decline).
    case watchAnswer(Data)
    /// iPhone to watch: the approval was turned off, forget the key share and the host.
    case watchForget

    private enum Kind: String {
        case watchKey, payload, wipe, refresh
        case approverCard, watchPair, watchPairResult, watchRequest, watchAnswer, watchForget
    }

    public init?(dictionary: [String: Any]) {
        guard let raw = dictionary["kind"] as? String, let kind = Kind(rawValue: raw) else { return nil }
        let data = dictionary["data"] as? Data
        switch kind {
        case .watchKey, .payload, .approverCard, .watchRequest, .watchAnswer:
            guard let data else { return nil }
            switch kind {
            case .watchKey: self = .watchKey(data)
            case .payload: self = .payload(data)
            case .approverCard: self = .approverCard(data)
            case .watchRequest: self = .watchRequest(data)
            default: self = .watchAnswer(data)
            }
        case .watchPair:
            guard let data, let host = dictionary["host"] as? String, let card = dictionary["card"] as? Data
            else { return nil }
            self = .watchPair(hostID: host, hostCard: card, blob: data)
        case .watchPairResult:
            guard let accepted = dictionary["accepted"] as? Bool else { return nil }
            self = .watchPairResult(accepted: accepted)
        case .wipe:
            self = .wipe
        case .refresh:
            self = .refreshRequest
        case .watchForget:
            self = .watchForget
        }
    }

    public var dictionary: [String: Any] {
        switch self {
        case .watchKey(let data): ["kind": Kind.watchKey.rawValue, "data": data]
        case .payload(let data): ["kind": Kind.payload.rawValue, "data": data]
        // The nonce keeps two wipes distinct: WatchConnectivity drops an application context
        // equal to the previous one.
        case .wipe: ["kind": Kind.wipe.rawValue, "nonce": UUID().uuidString]
        case .refreshRequest: ["kind": Kind.refresh.rawValue]
        case .approverCard(let data): ["kind": Kind.approverCard.rawValue, "data": data]
        case .watchPair(let host, let card, let blob):
            ["kind": Kind.watchPair.rawValue, "host": host, "card": card, "data": blob]
        case .watchPairResult(let accepted): ["kind": Kind.watchPairResult.rawValue, "accepted": accepted]
        case .watchRequest(let data): ["kind": Kind.watchRequest.rawValue, "data": data]
        case .watchAnswer(let data): ["kind": Kind.watchAnswer.rawValue, "data": data]
        case .watchForget: ["kind": Kind.watchForget.rawValue, "nonce": UUID().uuidString]
        }
    }

    /// The approval messages (OP-42): routed to the approval models, not to the companion vault.
    public var isApproval: Bool {
        switch self {
        case .watchKey, .payload, .wipe, .refreshRequest: false
        case .approverCard, .watchPair, .watchPairResult, .watchRequest, .watchAnswer, .watchForget: true
        }
    }
}
