import Foundation

/// Keeps the Soma One session in the Keychain, under its own key: it is a billing credential,
/// unrelated to any vault or account.
public struct KeychainSomaOneSessionStore: SomaOneSessionStore {
    static let key = "somaone.session"
    private let keychain: KeychainStore

    public init(keychain: KeychainStore) { self.keychain = keychain }

    public func load() -> SomaOneSession? {
        guard let data = try? keychain.read(Self.key) else { return nil }
        return try? JSONDecoder().decode(SomaOneSession.self, from: data)
    }

    public func save(_ session: SomaOneSession) {
        guard let data = try? JSONEncoder().encode(session) else { return }
        try? keychain.write(Self.key, data)
    }

    public func clear() { try? keychain.delete(Self.key) }
}
