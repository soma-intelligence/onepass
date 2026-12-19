import Foundation
import OnePassCore

/// The data broker catalog of the privacy suite (spec section 5).
///
/// The catalog is read whole on the device: picking brokers never tells anyone which ones. This
/// version uses only the pack shipped in the app (`cleon-brokers.json`, built by
/// `scripts/broker_pack.py`). Downloads wait for the signing key: `publicKey` stays nil until the
/// founder creates it (OP-9), and then a refresh like `SitePackStore` can verify signed packs
/// with `verifyBrokerPack`.
public actor BrokerPackStore {
    /// Resource name of the bundled pack.
    public static let bundledName = "cleon-brokers"
    /// The hybrid ML-DSA-87 + Ed25519 key (raw 2624 bytes) published packs must be signed with.
    /// Deliberately nil (spec 5.2 ruling).
    public static let publicKey: Data? = nil

    private let baseline: URL?
    private var loaded: Data?
    private var didLoad = false

    public init(baseline: URL?) {
        self.baseline = baseline
    }

    /// The pack in the app's resources, when it parses.
    public func pack() -> Data? {
        if !didLoad {
            didLoad = true
            if let baseline, let data = try? Data(contentsOf: baseline),
                (try? brokerPackVersion(pack: data)) != nil
            {
                loaded = data
            }
        }
        return loaded
    }

    public func version() -> UInt64? {
        pack().flatMap { try? brokerPackVersion(pack: $0) }
    }

    /// The brokers of `region`, people-search first, then by name.
    public func brokers(region: FfiBrokerRegion) -> [FfiBroker] {
        guard let pack = pack() else { return [] }
        return (try? brokerPackBrokers(pack: pack, region: region)) ?? []
    }
}
